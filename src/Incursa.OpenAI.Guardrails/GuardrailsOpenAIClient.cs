// Copyright (c) Incursa
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

using System.Runtime.CompilerServices;
using System.Text.Json.Nodes;

namespace Incursa.OpenAI.Guardrails;

/// <summary>Check outcomes grouped by pipeline stage.</summary>
public sealed record GuardrailResults(
    IReadOnlyList<GuardrailResult> PreFlight,
    IReadOnlyList<GuardrailResult> Input,
    IReadOnlyList<GuardrailResult> Output);

/// <summary>A completed API response with its pipeline outcomes.</summary>
public sealed record GuardrailsResponse<T>(T Response, GuardrailResults GuardrailResults);

/// <summary>A provider event or final summary. Text contains the accumulated, restored output.</summary>
public sealed record GuardrailsStreamEvent<T>(T? Event, string Text, bool IsFinal, GuardrailResults GuardrailResults);

/// <summary>Applies one compiled pipeline to both supported OpenAI APIs.</summary>
public sealed class GuardrailsOpenAIClient
{
    /// <summary>Initializes a new instance of the <see cref="GuardrailsOpenAIClient"/> class with request-local masking.</summary>
    public GuardrailsOpenAIClient(
        GuardrailRuntime runtime,
        IGuardrailsOpenAITransport transport,
        GuardrailErrorPolicy errorPolicy = GuardrailErrorPolicy.Throw,
        IPiiDetector? piiDetector = null,
        IKnowledgeSource? knowledgeSource = null)
    {
        var services = new GuardrailContext(transport, PiiDetector: piiDetector, KnowledgeSource: knowledgeSource);
        Chat = new("chat/completions", runtime, services, errorPolicy);
        Responses = new("responses", runtime, services, errorPolicy);
    }

    /// <summary>Gets the Chat Completions resource.</summary>
    public GuardedResource Chat { get; }

    /// <summary>Gets the Responses resource.</summary>
    public GuardedResource Responses { get; }
}

/// <summary>A guarded JSON resource with standard and streaming creation methods.</summary>
public sealed class GuardedResource
{
    private readonly string endpoint;
    private readonly GuardrailRuntime runtime;
    private readonly GuardrailContext services;
    private readonly GuardrailErrorPolicy policy;

    internal GuardedResource(string endpoint, GuardrailRuntime runtime, GuardrailContext services, GuardrailErrorPolicy policy)
    {
        this.endpoint = endpoint;
        this.runtime = runtime;
        this.services = services;
        this.policy = policy;
    }

    /// <summary>Checks a copy of the request, invokes the provider, checks the output and restores masked text.</summary>
    public async Task<GuardrailsResponse<JsonObject>> CreateAsync(JsonObject request, CancellationToken cancellationToken = default)
    {
        var state = await PrepareAsync(request, false, cancellationToken).ConfigureAwait(false);
        var response = await services.RequireTransport().SendAsync(endpoint, state.Request, cancellationToken).ConfigureAwait(false);
        var messages = Conversation.OutputMessages(response);
        var results = await CheckOutputAsync(state, messages, cancellationToken).ConfigureAwait(false);
        var restored = (JsonObject)response.DeepClone();
        Restore(restored, state.Context.Anonymizer);
        return new(restored, results);
    }

    /// <summary>Yields raw events after each checked batch and a final summary. Earlier batches may precede a later violation.</summary>
    public async IAsyncEnumerable<GuardrailsStreamEvent<JsonObject>> CreateStreamingAsync(
        JsonObject request,
        int checkInterval = 100,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(checkInterval);
        var state = await PrepareAsync(request, true, cancellationToken).ConfigureAwait(false);
        var output = new StreamingOutput();
        var batch = new List<JsonObject>();
        GuardrailResults? lastBatch = null;
        await foreach (var item in services.RequireTransport().StreamAsync(endpoint, state.Request, cancellationToken).ConfigureAwait(false))
        {
            output.Add(item);
            batch.Add(item);
            if (batch.Count >= checkInterval)
            {
                lastBatch = await CheckOutputAsync(state, output.Messages(), cancellationToken).ConfigureAwait(false);
                var text = state.Context.Anonymizer.Unmask(output.Text);
                foreach (var chunk in batch)
                {
                    yield return new(chunk, text, false, lastBatch);
                }

                batch.Clear();
            }
        }

        var final = batch.Count == 0 && lastBatch != null
            ? lastBatch
            : await CheckOutputAsync(state, output.Messages(), cancellationToken).ConfigureAwait(false);
        var restored = state.Context.Anonymizer.Unmask(output.Text);
        foreach (var chunk in batch)
        {
            yield return new(chunk, restored, false, final);
        }

        yield return new(null, restored, true, final);
    }

    private async Task<RequestState> PrepareAsync(JsonObject request, bool streaming, CancellationToken token)
    {
        var payload = (JsonObject)request.DeepClone();
        payload["stream"] = streaming;
        var key = endpoint == "responses" ? "input" : "messages";
        var source = payload[key] ?? throw new ArgumentException($"Missing {key}.", nameof(request));
        var history = Conversation.Normalize(source);
        var context = services with { ConversationHistory = history, Anonymizer = new() };
        var latest = history.LastOrDefault(m => m.Role == "user")?.Text ?? history.LastOrDefault()?.Text ?? string.Empty;
        var preflight = await runtime.RunStageAsync(GuardrailStage.PreFlight, latest, context, policy, cancellationToken: token).ConfigureAwait(false);
        var ranges = preflight.SelectMany(r => r.SensitiveRanges).ToArray();
        var replacement = ranges.Length > 0
            ? context.Anonymizer.Mask(latest, ranges)
            : preflight.FirstOrDefault(r => r.CheckedText != null && !r.ExecutionFailed)?.CheckedText;
        if (replacement != null && replacement != latest)
        {
            Rewrite(payload, key, latest, replacement);
            context = context with { ConversationHistory = Conversation.Normalize(payload[key]) };
        }

        var input = await runtime.RunStageAsync(GuardrailStage.Input, replacement ?? latest, context, policy, cancellationToken: token).ConfigureAwait(false);
        return new(payload, context, new(preflight, input, []));
    }

    private async Task<GuardrailResults> CheckOutputAsync(RequestState state, IReadOnlyList<ConversationMessage> output, CancellationToken token)
    {
        var context = state.Context with { ConversationHistory = [.. state.Context.ConversationHistory ?? [], .. output] };
        var text = string.Join("\n", output.Select(m => m.Text));
        var results = await runtime.RunStageAsync(GuardrailStage.Output, text, context, policy, cancellationToken: token).ConfigureAwait(false);
        return state.Results with { Output = results };
    }

    private static void Rewrite(JsonObject payload, string key, string latest, string replacement)
    {
        if (payload[key] is JsonValue)
        {
            payload[key] = replacement;
            return;
        }

        var messages = payload[key]!.AsArray().OfType<JsonObject>().ToArray();
        var item = messages.LastOrDefault(m => m["role"]?.ToString() == "user") ?? messages.Last();
        var field = item.ContainsKey("output") ? "output" : item.ContainsKey("arguments") ? "arguments" : "content";
        if (Conversation.Content(item[field]) != latest)
        {
            throw new InvalidOperationException("Cannot safely replace this input shape.");
        }

        if (item[field] is JsonArray parts)
        {
            var written = false;
            foreach (var part in parts.OfType<JsonObject>().Where(p => p["text"] != null))
            {
                part["text"] = written ? string.Empty : replacement;
                written = true;
            }

            if (!written || Conversation.Content(parts) != replacement)
            {
                throw new InvalidOperationException("Cannot safely replace these content parts.");
            }
        }
        else
        {
            item[field] = replacement;
        }
    }

    private static void Restore(JsonObject response, PiiAnonymizer map)
    {
        RestoreField(response, "output_text");
        foreach (var choice in response["choices"]?.AsArray().OfType<JsonObject>() ?? [])
        {
            if (choice["message"] is JsonObject message)
            {
                RestoreMessage(message);
            }
        }

        foreach (var item in response["output"]?.AsArray().OfType<JsonObject>() ?? [])
        {
            RestoreMessage(item);
        }

        void RestoreMessage(JsonObject item)
        {
            RestoreField(item, "content");
            RestoreField(item, "refusal");
            if (item["content"] is JsonArray parts)
            {
                foreach (var part in parts.OfType<JsonObject>())
                {
                    RestoreField(part, "text");
                    RestoreField(part, "refusal");
                }
            }
        }

        void RestoreField(JsonObject item, string key)
        {
            if (item[key] is JsonValue value && value.TryGetValue<string>(out var text))
            {
                item[key] = map.Unmask(text);
            }
        }
    }

    private sealed record RequestState(JsonObject Request, GuardrailContext Context, GuardrailResults Results);
}

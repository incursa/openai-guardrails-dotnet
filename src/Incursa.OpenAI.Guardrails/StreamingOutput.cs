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

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Incursa.OpenAI.Guardrails;

internal sealed class StreamingOutput
{
    private readonly SortedDictionary<(int Output, int Part), StringBuilder> parts = [];
    private readonly SortedDictionary<(int Output, int Index), ToolCall> calls = [];
    private readonly List<ConversationMessage> snapshots = [];

    internal string Text => string.Join("\n", Messages().Where(m => m.Content != null).Select(m => m.Content));

    internal void Add(JsonObject item)
    {
        var type = item["type"]?.ToString();
        if (item["error"] != null || type is "error" or "response.failed")
        {
            throw new JsonException("The provider reported a stream failure.");
        }

        if (item["choices"] is JsonArray choices)
        {
            foreach (var choice in choices.OfType<JsonObject>())
            {
                var index = choice["index"]?.GetValue<int>() ?? choices.IndexOf(choice);
                if (choice["delta"] is JsonObject delta)
                {
                    Append((index, 0), Conversation.Content(delta["content"] ?? delta["refusal"]));
                    if (delta["function_call"] is JsonObject legacy)
                    {
                        AddCall(index, 0, legacy);
                    }

                    foreach (var call in delta["tool_calls"]?.AsArray().OfType<JsonObject>() ?? [])
                    {
                        AddCall(index, call["index"]?.GetValue<int>() ?? 0, call);
                    }
                }

                if (choice["message"] != null)
                {
                    snapshots.AddRange(Conversation.Normalize(choice["message"]));
                }
            }

            return;
        }

        var output = item["output_index"]?.GetValue<int>() ?? 0;
        var part = item["content_index"]?.GetValue<int>() ?? 0;
        switch (type)
        {
            case "response.output_text.delta":
            case "response.refusal.delta":
                Append((output, part), item["delta"]?.ToString() ?? string.Empty);
                break;
            case "response.output_text.done":
            case "response.refusal.done":
                Snapshot((output, part), item["text"] ?? item["refusal"]);
                break;
            case "response.content_part.done":
                Snapshot((output, part), item["part"]?["text"] ?? item["part"]?["refusal"]);
                break;
            case "response.output_item.added":
                if (item["item"] is JsonObject added && added["type"]?.ToString() is "function_call" or "custom_tool_call")
                {
                    AddCall(output, 0, added);
                }

                break;
            case "response.function_call_arguments.delta":
            case "response.custom_tool_call_input.delta":
                Call(output, 0).Arguments.Append(item["delta"]?.ToString());
                break;
            case "response.function_call_arguments.done":
            case "response.custom_tool_call_input.done":
                var completedCall = Call(output, 0);
                var arguments = (item["arguments"] ?? item["input"])?.ToString();
                if (arguments != null && completedCall.Arguments.Length > 0 && !completedCall.Arguments.Equals(arguments.AsSpan()))
                {
                    snapshots.Add(new(Type: "function_call", ToolName: completedCall.Name, Arguments: completedCall.Arguments.ToString(), CallId: completedCall.Id));
                }

                if (arguments != null)
                {
                    completedCall.Arguments.Clear().Append(arguments);
                }

                break;
            case "response.output_item.done":
                snapshots.AddRange(Conversation.Normalize(item["item"]));
                break;
            case "response.completed":
            case "response.incomplete":
                if (item["response"] is JsonObject response)
                {
                    snapshots.AddRange(Conversation.OutputMessages(response));
                }

                break;
        }
    }

    internal IReadOnlyList<ConversationMessage> Messages()
    {
        var messages = parts.GroupBy(p => p.Key.Output).Select(g => new ConversationMessage("assistant", string.Concat(g.Select(p => p.Value.ToString())))).ToList();
        messages.AddRange(calls.Values.Select(c => new ConversationMessage(Type: "function_call", ToolName: c.Name, Arguments: c.Arguments.ToString(), CallId: c.Id)));
        foreach (var message in snapshots)
        {
            if (!messages.Contains(message))
            {
                messages.Add(message);
            }
        }

        return messages;
    }

    private void Append((int Output, int Part) key, string text)
    {
        if (text.Length > 0)
        {
            if (!parts.TryGetValue(key, out var buffer))
            {
                parts[key] = buffer = new();
            }

            buffer.Append(text);
        }
    }

    private void Snapshot((int Output, int Part) key, JsonNode? value)
    {
        if (value != null)
        {
            // A final snapshot must never erase unchecked content from earlier deltas.
            if (parts.TryGetValue(key, out var current) && !current.Equals(value.ToString().AsSpan()))
            {
                snapshots.Add(new("assistant", current.ToString()));
            }

            parts[key] = new(value.ToString());
        }
    }

    private void AddCall(int output, int index, JsonObject item)
    {
        var call = Call(output, index);
        var function = item["function"] ?? item;
        call.Id ??= (item["call_id"] ?? item["id"])?.ToString();
        call.Name ??= function["name"]?.ToString();
        call.Arguments.Append((function["arguments"] ?? function["input"])?.ToString());
    }

    private ToolCall Call(int output, int index)
    {
        if (!calls.TryGetValue((output, index), out var call))
        {
            calls[(output, index)] = call = new();
        }

        return call;
    }

    private sealed class ToolCall
    {
        internal string? Id { get; set; }

        internal string? Name { get; set; }

        internal StringBuilder Arguments { get; } = new();
    }
}

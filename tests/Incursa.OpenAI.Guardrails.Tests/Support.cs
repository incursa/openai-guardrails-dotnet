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

global using System.Text.Json.Nodes;
global using Shouldly;
global using Xunit;
global using static Incursa.OpenAI.Guardrails.Tests.Support;
using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Text.Json;

namespace Incursa.OpenAI.Guardrails.Tests;

internal static class Support
{
    internal static CancellationToken Token => TestContext.Current.CancellationToken;

    internal static JsonObject Json(string input) => JsonNode.Parse(input)!.AsObject();

    internal static GuardrailRuntime Pipeline(string name, object settings) =>
        new(new PipelineConfig(Input: new([GuardrailConfig.Create(name, settings)])));

    internal static async Task<GuardrailResult> Check(string name, object settings, string text, GuardrailContext? context = null)
    {
        var results = await Pipeline(name, settings).CheckPlainTextAsync(text, context, suppressTripwire: true, cancellationToken: Token);
        return results.Single();
    }

    internal static JsonObject ChatResult(string text) =>
        JsonSerializer.SerializeToNode(new { choices = new[] { new { message = new { role = "assistant", content = text } } } })!.AsObject();

    internal static JsonObject ResponsesResult(string text) =>
        JsonSerializer.SerializeToNode(new { output = new[] { new { role = "assistant", content = new[] { new { type = "output_text", text } } } } })!.AsObject();
}

internal sealed class FakeTransport : IGuardrailsOpenAITransport
{
    internal ConcurrentQueue<(string Endpoint, JsonObject Request)> Requests { get; } = new();

    internal Func<string, JsonObject, JsonObject> Reply { get; init; } = (_, _) => throw new InvalidOperationException("Unexpected call.");

    internal Func<JsonObject, IEnumerable<JsonObject>> Events { get; init; } = _ => [];

    public Task<JsonObject> SendAsync(string endpoint, JsonObject request, CancellationToken cancellationToken = default)
    {
        Requests.Enqueue((endpoint, request));
        return Task.FromResult(Reply(endpoint, request));
    }

    public async IAsyncEnumerable<JsonObject> StreamAsync(string endpoint, JsonObject request, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        Requests.Enqueue((endpoint, request));
        await Task.Yield();
        foreach (var item in Events(request))
        {
            cancellationToken.ThrowIfCancellationRequested();
            yield return item;
        }
    }
}

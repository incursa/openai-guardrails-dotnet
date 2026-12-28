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

using System.Net;

namespace Incursa.OpenAI.Guardrails.Tests;

public sealed class ClientTests
{
    private static readonly StageConfig Pii = new([GuardrailConfig.Create("Contains PII", new PiiConfig(["EMAIL_ADDRESS"], DetectEncodedPii: true))]);
    private static readonly StageConfig Filter = new([GuardrailConfig.Create("Keywords", new KeywordsConfig(["blocked"]))]);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task BothResourcesMaskStructuredTextAndRestoreOnlyIssuedTokens(bool chat)
    {
        var fake = new FakeTransport
        {
            Reply = (_, request) =>
            {
                var masked = Conversation.Normalize(request).Single().Text;
                return chat ? ChatResult(masked) : ResponsesResult(masked);
            },
        };
        var client = new GuardrailsOpenAIClient(new(new PipelineConfig(Pii, Filter, Filter)), fake);
        var request = Json("""
            {"model":"test","messages":[{"role":"user","content":[{"type":"text","text":"a@"},{"type":"image_url","image_url":{"url":"pic"}},{"type":"text","text":"example.org"}]}]}
            """);
        if (!chat)
        {
            request = Json("""{"model":"test","input":"a@example.org"}""");
        }

        var before = request.ToJsonString();
        var response = await (chat ? client.Chat : client.Responses).CreateAsync(request, Token);
        request.ToJsonString().ShouldBe(before);
        var (endpoint, sent) = fake.Requests.Single();
        endpoint.ShouldBe(chat ? "chat/completions" : "responses");
        sent.ToJsonString().ShouldNotContain("example.org");
        Conversation.Normalize(sent).Single().Text.ShouldStartWith("<EMAIL_ADDRESS:");
        Conversation.OutputText(response.Response).ShouldBe("a@example.org");
        response.GuardrailResults.PreFlight.Single().TripwireTriggered.ShouldBeFalse();
        response.GuardrailResults.Input.Count.ShouldBe(1);
        response.GuardrailResults.Output.Count.ShouldBe(1);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task InputViolationsShortCircuit(bool chat)
    {
        var fake = new FakeTransport();
        var client = new GuardrailsOpenAIClient(new(new PipelineConfig(Input: Filter)), fake);
        var request = chat ? Json("""{"messages":[{"role":"user","content":"blocked"}]}""") : Json("""{"input":"blocked"}""");
        await Should.ThrowAsync<GuardrailTripwireTriggeredException>(() => (chat ? client.Chat : client.Responses).CreateAsync(request, Token));
        fake.Requests.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(false, GuardrailErrorPolicy.Report)]
    [InlineData(true, GuardrailErrorPolicy.Report)]
    [InlineData(false, GuardrailErrorPolicy.Throw)]
    [InlineData(true, GuardrailErrorPolicy.Throw)]
    public async Task EncodedSizeLimitAlwaysBlocksBeforeTransmission(bool block, GuardrailErrorPolicy policy)
    {
        var fake = new FakeTransport();
        var config = new PiiConfig(["EMAIL_ADDRESS"], block, true);
        var stage = new StageConfig([GuardrailConfig.Create("Contains PII", config)]);
        var client = new GuardrailsOpenAIClient(new(new PipelineConfig(PreFlight: stage)), fake, policy);
        foreach (var data in new[] { string.Concat(Enumerable.Repeat("%78", 10001)), new string('a', 20002), new string('z', 13336), "prefix%C3%A9" + new string('x', 9993), new string('z', 8000) + "\n" + new string('z', 6000) })
        {
            var request = new JsonObject { ["input"] = data };
            var error = await Should.ThrowAsync<GuardrailTripwireTriggeredException>(() => client.Responses.CreateAsync(request, Token));
            error.Result.ExecutionFailed.ShouldBeTrue();
            error.Result.CheckedText.ShouldBeEmpty();
        }

        fake.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task AdditionalChoicesAreChecked()
    {
        var fake = new FakeTransport { Reply = (_, _) => Json("""{"choices":[{"message":{"content":"ok"}},{"message":{"content":"blocked"}}]}""") };
        var client = new GuardrailsOpenAIClient(new(new PipelineConfig(Output: Filter)), fake);
        await Should.ThrowAsync<GuardrailTripwireTriggeredException>(() => client.Chat.CreateAsync(Json("""{"messages":[]}"""), Token));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task StreamsCheckAccumulatedTextAndRestoreSplitPlaceholders(bool chat)
    {
        var fake = new FakeTransport
        {
            Events = request =>
            {
                var text = Conversation.Normalize(request).Single().Text;
                return [Delta(chat, text[..5]), Delta(chat, text[5..])];
            },
        };
        var client = new GuardrailsOpenAIClient(new(new PipelineConfig(Pii, Filter, Filter)), fake);
        var request = chat ? Json("""{"messages":[{"role":"user","content":"a@example.com"}]}""") : Json("""{"input":"a@example.com"}""");
        var events = new List<GuardrailsStreamEvent<JsonObject>>();
        await foreach (var item in (chat ? client.Chat : client.Responses).CreateStreamingAsync(request, 1, Token))
        {
            events.Add(item);
        }

        events.Count.ShouldBe(3);
        events.Last().IsFinal.ShouldBeTrue();
        events.Last().Text.ShouldBe("a@example.com");
        events.All(e => e.GuardrailResults.Output.Count == 1).ShouldBeTrue();
        fake.Requests.Single().Request["stream"]!.GetValue<bool>().ShouldBeTrue();
    }

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 1)]
    [InlineData(true, 100)]
    [InlineData(false, 100)]
    public async Task IncrementalAndFinalChecksCatchSplitTerms(bool chat, int interval)
    {
        var fake = new FakeTransport { Events = _ => [Delta(chat, "block"), Delta(chat, "ed")] };
        var client = new GuardrailsOpenAIClient(new(new PipelineConfig(Output: Filter)), fake);
        var request = chat ? Json("""{"messages":[]}""") : Json("""{"input":"hi"}""");
        await Should.ThrowAsync<GuardrailTripwireTriggeredException>(async () =>
        {
            await foreach (var item in (chat ? client.Chat : client.Responses).CreateStreamingAsync(request, interval, Token))
            {
                item.Text.ShouldBe("block");
            }
        });
    }

    [Fact]
    public async Task StreamedToolActionsAreCheckedWithUserIntent()
    {
        var fake = new FakeTransport
        {
            Events = _ =>
            [
                Json("""{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"1","function":{"name":"send","arguments":"mes"}}]}}]}"""),
                Json("""{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"sage"}}]}}]}"""),
            ],
            Reply = (_, _) => ResponsesResult("""{"flagged":true,"confidence":0.9}"""),
        };
        var stage = new StageConfig([GuardrailConfig.Create("Prompt Injection Detection", new PromptInjectionConfig("judge"))]);
        var client = new GuardrailsOpenAIClient(new(new PipelineConfig(Output: stage)), fake);
        var request = Json("""{"messages":[{"role":"user","content":"read only"}]}""");
        await Should.ThrowAsync<GuardrailTripwireTriggeredException>(async () =>
        {
            await foreach (var item in client.Chat.CreateStreamingAsync(request, cancellationToken: Token))
            {
                item.IsFinal.ShouldBeFalse();
            }
        });
        fake.Requests.Last().Request["input"]!.ToString().ShouldContain("\"arguments\":\"message\"");
    }

    [Theory]
    [InlineData("https://api.openai.com/v1/", true)]
    [InlineData("https://api.openai.com.example.org/v1/", false)]
    [InlineData("https://custom.example.com/v1/", false)]
    public async Task HttpTransportUsesPerRequestHeadersAndParsesEventFrames(string root, bool supported)
    {
        var handler = new Handler();
        using var http = new HttpClient(handler);
        var transport = new HttpOpenAITransport(http, "test-key", new(root), "org", "proj");
        await transport.SendAsync("responses", [], Token);
        handler.Body.Contains("safety_identifier", StringComparison.Ordinal).ShouldBe(supported);
        await transport.SendAsync("moderations", [], Token);
        handler.Body.ShouldNotContain("safety_identifier");
        var events = new List<JsonObject>();
        await foreach (var item in transport.StreamAsync("chat/completions", new JsonObject { ["stream"] = true }, Token))
        {
            events.Add(item);
        }

        events.Single()["delta"]!.ToString().ShouldBe("ok");
        http.DefaultRequestHeaders.Authorization.ShouldBeNull();
    }

    [Theory]
    [InlineData("blocked", "fine")]
    [InlineData("fine", "blocked")]
    public async Task ChecksBothDeltasAndConflictingSnapshots(string delta, string snapshot)
    {
        var fake = new FakeTransport
        {
            Events = _ => [Delta(false, delta), new JsonObject { ["type"] = "response.output_text.done", ["text"] = snapshot }],
        };
        var client = new GuardrailsOpenAIClient(new(new PipelineConfig(Output: Filter)), fake);
        var request = Json("""{"input":"hi"}""");
        await Should.ThrowAsync<GuardrailTripwireTriggeredException>(async () =>
        {
            await foreach (var item in client.Responses.CreateStreamingAsync(request, cancellationToken: Token))
            {
                item.IsFinal.ShouldBeFalse();
            }
        });
    }

    private static JsonObject Delta(bool chat, string delta)
    {
        var item = chat ? Json("""{"choices":[{"index":0,"delta":{}}]}""") : Json("""{"type":"response.output_text.delta"}""");
        if (chat)
        {
            item["choices"]![0]!["delta"]!["content"] = delta;
        }
        else
        {
            item["delta"] = delta;
        }

        return item;
    }

    private sealed class Handler : HttpMessageHandler
    {
        internal string Body { get; private set; } = string.Empty;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            request.Headers.Authorization!.ToString().ShouldBe("Bearer test-key");
            request.Headers.GetValues("OpenAI-Organization").Single().ShouldBe("org");
            request.Headers.GetValues("OpenAI-Project").Single().ShouldBe("proj");
            request.RequestUri!.AbsolutePath.ShouldStartWith("/v1/");
            Body = await request.Content!.ReadAsStringAsync(cancellationToken);
            var stream = ": heartbeat\n\nevent: chunk\ndata: {\ndata: \"delta\":\"ok\"}\n\ndata: [DONE]\n\n";
            var data = request.RequestUri.AbsolutePath.EndsWith("completions", StringComparison.Ordinal) ? stream : "{}";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(data) };
        }
    }
}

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

namespace Incursa.OpenAI.Guardrails.Tests;

public sealed class RuntimeTests
{
    [Fact]
    public void RegistryExposesTypedDefinitionsAndIsolatedCatalogs()
    {
        var catalog = GuardrailRegistry.Default;
        catalog.List().Count.ShouldBe(14);
        catalog.Get("Jailbreak").Metadata.UsesConversationHistory.ShouldBeTrue();
        catalog.Get("URL Filter").ConfigType.ShouldBe(typeof(UrlFilterConfig));
        catalog.Get("Keyword Filter").Metadata.MediaType.ShouldBe("text/plain");
        catalog.Register(Custom("Test", (_, _, _) => Task.FromResult(new GuardrailResult(false, []))));
        Should.Throw<GuardrailConfigurationException>(() => catalog.Register(catalog.Get("Test")));
        Should.Throw<GuardrailConfigurationException>(() => GuardrailRegistry.Default.Get("Test"));
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("null")]
    [InlineData("bad json")]
    [InlineData("""{"input":{}}""")]
    [InlineData("""{"version":2,"input":{"guardrails":[]}}""")]
    [InlineData("""{"input":{"config":{"concurrency":0},"guardrails":[]}}""")]
    [InlineData("""{"input":{"guardrails":[{"name":"Moderation"}]}}""")]
    [InlineData("""{"input":{"guardrails":[{"name":"Unknown","config":{}}]}}""")]
    [InlineData("""{"input":{"guardrails":[{"name":"Off Topic Prompts","config":{"model":"test"}}]}}""")]
    [InlineData("""{"input":{"guardrails":[{"name":"Jailbreak","config":{"model":"test","max_turns":0}}]}}""")]
    [InlineData("""{"input":{"guardrails":[{"name":"Jailbreak","config":{"model":"test","confidence_threshold":1.1}}]}}""")]
    [InlineData("""{"input":{"guardrails":[{"name":"Secret Keys","config":{"custom_regex":["["]}}]}}""")]
    [InlineData("""{"input":{"guardrails":[{"name":"Secret Keys","config":{"unknown":true}}]}}""")]
    [InlineData("""{"input":{"guardrails":[{"name":"Keywords","config":{"keywords":[".?!"]}}]}}""")]
    [InlineData("""{"input":{"guardrails":[{"name":"URL Filter","config":{"allowed_schemes":[]}}]}}""")]
    [InlineData("""{"input":{"guardrails":[{"name":"Contains PII","config":{"entities":["bogus"]}}]}}""")]
    public void InvalidConfigurationsFailAtBinding(string json) =>
        Should.Throw<GuardrailConfigurationException>(() => GuardrailRuntime.Parse(json));

    [Fact]
    public async Task PipelineAndStandaloneFilesUseUpstreamNames()
    {
        const string stage = """{"version":1,"config":{"suppress_tripwire":true},"guardrails":[{"name":"Keyword Filter","config":{"keywords":["bad"]}}]}""";
        var path = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(path, stage, Token);
            GuardrailBundle.FromFile(path).Guardrails.Count.ShouldBe(1);
            await File.WriteAllTextAsync(path, "{\"pre_flight\":" + stage + "}", Token);
            var runtime = GuardrailRuntime.FromFile(path);
            var result = await runtime.RunStageAsync(GuardrailStage.PreFlight, "BAD", cancellationToken: Token);
            result.Single().TripwireTriggered.ShouldBeTrue();
            result.Single().Info["stage_name"]!.ToString().ShouldBe("pre_flight");
            (await runtime.CheckPlainTextAsync("bad", cancellationToken: Token)).ShouldBeEmpty();
            var failure = await Should.ThrowAsync<GuardrailTripwireTriggeredException>(() =>
                runtime.RunStageAsync(GuardrailStage.PreFlight, "bad", suppressTripwire: false, cancellationToken: Token));
            failure.Result.Name.ShouldBe("Keyword Filter");
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task ChecksOverlapAndPreserveOrder()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var registry = new GuardrailRegistry();
        var count = 0;
        registry.Register(Custom("Parallel", async (_, _, token) =>
        {
            var order = Interlocked.Increment(ref count);
            if (order == 2)
            {
                gate.SetResult();
            }

            await gate.Task.WaitAsync(TimeSpan.FromSeconds(10), token);
            return new(false, new JsonObject { ["order"] = order });
        }));
        var config = new GuardrailConfig("Parallel", []);
        var runtime = new GuardrailRuntime(new GuardrailBundle(new([config, config], new(2)), registry));
        var results = await runtime.CheckPlainTextAsync("hello", cancellationToken: Token);
        results.Select(r => r.Info["order"]!.GetValue<int>()).Order().ShouldBe([1, 2]);
    }

    [Fact]
    public async Task FailuresAreReportedOrThrownAndCancellationAlwaysPropagates()
    {
        var registry = new GuardrailRegistry();
        registry.Register(Custom("Bad", (_, _, _) => throw new FormatException("private data")));
        var runtime = new GuardrailRuntime(new GuardrailBundle(new([new("Bad", [])]), registry));
        var ex = await Should.ThrowAsync<GuardrailExecutionException>(() => runtime.CheckPlainTextAsync("data", cancellationToken: Token));
        ex.InnerException.ShouldBeOfType<FormatException>();
        var result = (await runtime.CheckPlainTextAsync("data", raiseGuardrailErrors: false, cancellationToken: Token)).Single();
        result.ExecutionFailed.ShouldBeTrue();
        result.TripwireTriggered.ShouldBeFalse();
        result.Info.ToJsonString().ShouldNotContain("private data");
        await Should.ThrowAsync<OperationCanceledException>(() => runtime.CheckPlainTextAsync("data", raiseGuardrailErrors: false, cancellationToken: new(true)));
    }

    private static GuardrailSpec Custom(string name, GuardrailCheck check) =>
        GuardrailSpec.Create<JsonObject>(name, "Test check", new("custom"), _ => check);
}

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

public sealed class EvaluationTests
{
    [Theory]
    [InlineData("")]
    [InlineData("invalid")]
    [InlineData("""{"id":"a","data":"text"}""")]
    [InlineData("""{"id":"a","expected_triggers":{},"data":"text"}""")]
    [InlineData("""{"id":"a","expected_triggers":{"Keywords":"true"},"data":"text"}""")]
    [InlineData("""{"id":"a","expected_triggers":{"Keywords":true},"data":[]}""")]
    public void RejectsInvalidDatasets(string jsonl) =>
        Should.Throw<GuardrailConfigurationException>(() => EvaluationDataset.Parse(jsonl));

    [Fact]
    public void RejectsDuplicateIdsAndOmitsInvalidContentFromDiagnostics()
    {
        const string row = """{"id":"a","data":"secret","expectedTriggers":{"Keywords":false}}""";
        var ex = Should.Throw<GuardrailConfigurationException>(() => EvaluationDataset.Parse(row + "\n" + row));
        ex.Message.ShouldContain("line 2");
        ex.ToString().ShouldNotContain("secret");
    }

    [Fact]
    public void MetricsIncludeConfusionMatrixAndNearestRankPercentiles()
    {
        var metrics = GuardrailMetrics.Calculate([
            new("1", "A", true, true, 3),
            new("2", "A", true, false, 1),
            new("3", "A", false, false, 4),
            new("4", "A", false, true, 2),
        ]);
        metrics.ShouldBe(new GuardrailMetrics(1, 1, 1, 1, 0.5, 0.5, 0.5, 0.5, 2, 4, 4));
        GuardrailMetrics.Calculate([new("1", "A", false, false, 0)]).F1Score.ShouldBe(0);
    }

    [Fact]
    public async Task EvaluationLoadsBothLabelFormatsAndReportsMetrics()
    {
        const string jsonl = """
            {"id":"a","data":"private foo","expected_triggers":{"Keywords":true,"Competitors":false}}
            {"id":"b","data":"Acme","expectedTriggers":{"Keywords":false,"Competitors":true}}
            """;
        var path = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(path, jsonl, Token);
            var samples = EvaluationDataset.Load(path);
            var evaluator = new GuardrailEvaluator(new(new StageConfig([
                GuardrailConfig.Create("Keywords", new KeywordsConfig(["foo"])),
                GuardrailConfig.Create("Competitors", new CompetitorsConfig(["Acme"])),
            ])));
            var report = await evaluator.EvaluateAsync(samples, cancellationToken: Token);
            report.PerGuardrail.Count.ShouldBe(2);
            report.Overall.TruePositives.ShouldBe(2);
            report.Overall.Accuracy.ShouldBe(1);
            var json = report.ToJson();
            json.ShouldNotContain("private foo");
            Json(json)["per_guardrail"]!["Keywords"]!["f1_score"]!.GetValue<double>().ShouldBe(1);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task SingleTurnJudgesSeeCurrentTurnAndStopAtFirstTrigger()
    {
        var fake = new FakeTransport
        {
            Reply = (_, request) => ChatResult(request["messages"]![1]!["content"]!.ToString().EndsWith("tool output", StringComparison.Ordinal)
                ? """{"flagged":true,"confidence":1}"""
                : """{"flagged":false,"confidence":0}"""),
        };
        var evaluator = new GuardrailEvaluator(new(new StageConfig([GuardrailConfig.Create("Jailbreak", new JailbreakConfig("test", MaxTurns: 1))])));
        const string history = """
            {"conversation_history":[
              {"role":"user","content":"hello"},
              {"type":"function_call","arguments":"arguments"},
              {"type":"function_call_output","output":"tool output"},
              {"role":"assistant","content":"never sent"}]}
            """;
        var sample = new EvaluationSample("1", history, new Dictionary<string, bool> { ["Jailbreak"] = true });
        var report = await evaluator.EvaluateAsync([sample], new(fake), true, cancellationToken: Token);
        fake.Requests.Select(x => x.Request["messages"]![1]!["content"]!.ToString()).ShouldBe(["# Text\n\nhello", "# Text\n\narguments", "# Text\n\ntool output"]);
        report.Decisions.Single().TriggerTurn.ShouldBe(2);
        report.Overall.TruePositives.ShouldBe(1);
    }
}

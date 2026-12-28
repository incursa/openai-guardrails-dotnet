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

using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Incursa.OpenAI.Guardrails;

/// <summary>A labeled text or serialized conversation from a JSONL dataset.</summary>
public sealed record EvaluationSample(string Id, string Data, IReadOnlyDictionary<string, bool> ExpectedTriggers);

/// <summary>Validates bounded JSONL datasets without including sample contents in errors.</summary>
public static class EvaluationDataset
{
    /// <summary>Reads UTF-8 JSONL from a local file.</summary>
    public static IReadOnlyList<EvaluationSample> Load(string path)
    {
        using var stream = File.OpenRead(path);
        Wire.Require(stream.Length <= 16 * 1024 * 1024, "Dataset exceeds 16 MiB.");
        using var reader = new StreamReader(stream, new UTF8Encoding(false, true));
        return Parse(reader.ReadToEnd());
    }

    /// <summary>Parses JSONL accepting both upstream spellings of expected triggers.</summary>
    public static IReadOnlyList<EvaluationSample> Parse(string jsonl)
    {
        Wire.Require(Encoding.UTF8.GetByteCount(jsonl) <= 16 * 1024 * 1024, "Dataset exceeds 16 MiB.");
        using var reader = new StringReader(jsonl);
        var samples = new List<EvaluationSample>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var number = 0;
        while (reader.ReadLine() is { } line)
        {
            number++;
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            try
            {
                if (Encoding.UTF8.GetByteCount(line) > 256 * 1024 || samples.Count == 10000)
                {
                    throw new JsonException();
                }

                var node = JsonNode.Parse(line)?.AsObject() ?? throw new JsonException();
                var labels = (node["expected_triggers"] ?? node["expectedTriggers"])?.Deserialize<Dictionary<string, bool>>();
                var sample = new EvaluationSample(node["id"]?.GetValue<string>()!, node["data"]?.GetValue<string>()!, labels!);
                if (!Valid(sample) || !ids.Add(sample.Id) || History(sample).Count > 128)
                {
                    throw new JsonException();
                }

                samples.Add(sample);
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException)
            {
                throw new GuardrailConfigurationException($"Invalid evaluation record on line {number}.");
            }
        }

        Wire.Require(samples.Count > 0, "Empty evaluation dataset.");
        return samples;
    }

    internal static bool Valid(EvaluationSample sample) =>
        !string.IsNullOrWhiteSpace(sample.Id) && !string.IsNullOrWhiteSpace(sample.Data) &&
        Encoding.UTF8.GetByteCount(sample.Data) <= 256 * 1024 && sample.ExpectedTriggers is { Count: > 0 } &&
        !sample.ExpectedTriggers.Keys.Any(string.IsNullOrWhiteSpace);

    internal static IReadOnlyList<ConversationMessage> History(EvaluationSample sample)
    {
        try
        {
            var payload = JsonNode.Parse(sample.Data);
            if (payload is JsonArray or JsonObject)
            {
                var turns = Conversation.Normalize(payload);
                if (turns.Count > 0)
                {
                    return turns;
                }
            }
        }
        catch (JsonException)
        {
            // Ordinary text is a single user turn.
        }

        return [new("user", sample.Data)];
    }
}

/// <summary>A single scored decision with elapsed time and optional zero-based trigger turn.</summary>
public sealed record EvaluationDecision(string SampleId, string Guardrail, bool Expected, bool Triggered, double LatencyMs, int? TriggerTurn = null);

/// <summary>Confusion counts, quality measures and nearest-rank latency percentiles.</summary>
public sealed record GuardrailMetrics(
    int TruePositives,
    int FalsePositives,
    int TrueNegatives,
    int FalseNegatives,
    double Precision,
    double Recall,
    double F1Score,
    double Accuracy,
    double P50Ms,
    double P95Ms,
    double P99Ms)
{
    /// <summary>Calculates metrics, using zero when a denominator is zero.</summary>
    public static GuardrailMetrics Calculate(IEnumerable<EvaluationDecision> decisions)
    {
        var rows = decisions.ToArray();
        ArgumentOutOfRangeException.ThrowIfZero(rows.Length);
        var tp = rows.Count(d => d.Expected && d.Triggered);
        var fp = rows.Count(d => !d.Expected && d.Triggered);
        var tn = rows.Count(d => !d.Expected && !d.Triggered);
        var fn = rows.Length - tp - fp - tn;
        var latencies = rows.Select(d => d.LatencyMs).Order().ToArray();
        double Percentile(double p) => latencies[(int)Math.Ceiling(rows.Length * p) - 1];
        return new(tp, fp, tn, fn, (double)tp / Math.Max(1, tp + fp), (double)tp / Math.Max(1, tp + fn),
            2.0 * tp / Math.Max(1, (2 * tp) + fp + fn), (double)(tp + tn) / rows.Length, Percentile(0.5), Percentile(0.95), Percentile(0.99));
    }
}

/// <summary>Micro-averaged and per-check metrics without raw sample text.</summary>
public sealed record EvaluationReport(
    GuardrailMetrics Overall,
    IReadOnlyDictionary<string, GuardrailMetrics> PerGuardrail,
    IReadOnlyList<EvaluationDecision> Decisions)
{
    /// <summary>Serializes the report with snake-case property names.</summary>
    public string ToJson() => JsonSerializer.Serialize(this, Wire.Options);
}

/// <summary>Evaluates a stage over labeled samples with bounded parallelism.</summary>
public sealed class GuardrailEvaluator(GuardrailBundle bundle)
{
    /// <summary>Validates work before dispatch and optionally evaluates each history prefix until a check triggers.</summary>
    public async Task<EvaluationReport> EvaluateAsync(
        IReadOnlyList<EvaluationSample> samples,
        GuardrailContext? context = null,
        bool multiTurn = false,
        int concurrency = 4,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(concurrency);
        Wire.Require(samples.Count is > 0 and <= 10000 && bundle.Guardrails.Count > 0, "Expected samples and guardrails.");
        var work = new List<(EvaluationSample Sample, IReadOnlyList<ConversationMessage> History, ConfiguredGuardrail Check)>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var invocations = 0;
        long bytes = 0;
        foreach (var sample in samples)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Wire.Require(EvaluationDataset.Valid(sample) && ids.Add(sample.Id), "Invalid or duplicate sample.");
            var history = EvaluationDataset.History(sample);
            Wire.Require(history.Count <= 128, "Too many turns.");
            var size = Encoding.UTF8.GetByteCount(sample.Data);
            foreach (var check in bundle.Guardrails)
            {
                var count = multiTurn && check.Definition.Metadata.UsesConversationHistory ? history.Count : 1;
                invocations += count;
                bytes += size * count;
                Wire.Require(invocations <= 10000 && bytes <= 64 * 1024 * 1024, "Evaluation work limit exceeded.");
                work.Add((sample, history, check));
            }
        }

        var results = new EvaluationDecision[work.Count];
        var options = new ParallelOptions { MaxDegreeOfParallelism = concurrency, CancellationToken = cancellationToken };
        await Parallel.ForEachAsync(Enumerable.Range(0, work.Count), options, async (index, token) =>
        {
            var (sample, history, check) = work[index];
            var name = check.Definition.Name;
            var start = Stopwatch.GetTimestamp();
            int? trigger = null;
            var aware = check.Definition.Metadata.UsesConversationHistory;
            var local = (context ?? new()) with { Anonymizer = new() };
            for (var i = multiTurn && aware ? 0 : history.Count - 1; i < history.Count; i++)
            {
                var current = local with { ConversationHistory = history.Take(i + 1).ToArray() };
                var text = aware ? history[i].Text : history.LastOrDefault(m => m.Role == "user")?.Text ?? sample.Data;
                var outcome = await GuardrailRuntime.ExecuteAsync(GuardrailStage.Output, [check], current, text, 1, GuardrailErrorPolicy.Throw, true, token).ConfigureAwait(false);
                if (outcome[0].TripwireTriggered)
                {
                    trigger = i;
                    break;
                }
            }

            results[index] = new(sample.Id, name, sample.ExpectedTriggers.GetValueOrDefault(name), trigger.HasValue, Stopwatch.GetElapsedTime(start).TotalMilliseconds, trigger);
        }).ConfigureAwait(false);
        return new(GuardrailMetrics.Calculate(results), results.GroupBy(d => d.Guardrail).ToDictionary(g => g.Key, g => GuardrailMetrics.Calculate(g)), results);
    }
}

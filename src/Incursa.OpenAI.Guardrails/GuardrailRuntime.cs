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

using System.Text.Json;
using System.Text.Json.Nodes;

namespace Incursa.OpenAI.Guardrails;

/// <summary>Compiles a pipeline once and runs its stages with bounded concurrency.</summary>
public sealed class GuardrailRuntime
{
    private readonly Dictionary<GuardrailStage, GuardrailBundle> bundles = [];

    /// <summary>Initializes a new instance of the <see cref="GuardrailRuntime"/> class. Validates the entire object model before any request can run.</summary>
    public GuardrailRuntime(PipelineConfig config, GuardrailRegistry? registry = null)
    {
        config.Validate();
        registry ??= GuardrailRegistry.Default;
        Add(GuardrailStage.PreFlight, config.PreFlight);
        Add(GuardrailStage.Input, config.Input);
        Add(GuardrailStage.Output, config.Output);

        void Add(GuardrailStage stage, StageConfig? settings)
        {
            if (settings != null)
            {
                bundles.Add(stage, new(settings, registry));
            }
        }
    }

    /// <summary>Initializes a new instance of the <see cref="GuardrailRuntime"/> class containing a single prepared bundle.</summary>
    public GuardrailRuntime(GuardrailBundle bundle, GuardrailStage stage = GuardrailStage.Input) => bundles.Add(stage, bundle);

    /// <summary>Compiles pipeline JSON.</summary>
    public static GuardrailRuntime Parse(string json, GuardrailRegistry? registry = null) => new(PipelineConfig.Parse(json), registry);

    /// <summary>Compiles a local pipeline file.</summary>
    public static GuardrailRuntime FromFile(string path, GuardrailRegistry? registry = null) => new(PipelineConfig.FromFile(path), registry);

    /// <summary>Gets the configured bundle, or null for an absent stage.</summary>
    public GuardrailBundle? GetBundle(GuardrailStage stage) => bundles.GetValueOrDefault(stage);

    /// <summary>Checks plain input text, optionally returning execution errors as results.</summary>
    public Task<IReadOnlyList<GuardrailResult>> CheckPlainTextAsync(
        string text,
        GuardrailContext? context = null,
        bool raiseGuardrailErrors = true,
        bool? suppressTripwire = null,
        CancellationToken cancellationToken = default) =>
        RunStageAsync(GuardrailStage.Input, text, context, raiseGuardrailErrors ? GuardrailErrorPolicy.Throw : GuardrailErrorPolicy.Report, suppressTripwire, cancellationToken);

    /// <summary>Executes checks concurrently and applies policies in declaration order.</summary>
    public Task<IReadOnlyList<GuardrailResult>> RunStageAsync(
        GuardrailStage stage,
        string text,
        GuardrailContext? context = null,
        GuardrailErrorPolicy errorPolicy = GuardrailErrorPolicy.Throw,
        bool? suppressTripwire = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(text);
        cancellationToken.ThrowIfCancellationRequested();
        var bundle = GetBundle(stage);
        return bundle == null
            ? Task.FromResult<IReadOnlyList<GuardrailResult>>([])
            : ExecuteAsync(stage, bundle.Guardrails, context ?? new(), text, bundle.Options.Concurrency,
                errorPolicy, suppressTripwire ?? bundle.Options.SuppressTripwire, cancellationToken);
    }

    internal static async Task<IReadOnlyList<GuardrailResult>> ExecuteAsync(
        GuardrailStage stage,
        IReadOnlyList<ConfiguredGuardrail> checks,
        GuardrailContext context,
        string text,
        int concurrency,
        GuardrailErrorPolicy policy,
        bool suppress,
        CancellationToken cancellationToken)
    {
        var results = new GuardrailResult[checks.Count];
        var options = new ParallelOptions { MaxDegreeOfParallelism = concurrency, CancellationToken = cancellationToken };
        await Parallel.ForEachAsync(Enumerable.Range(0, checks.Count), options, async (index, token) =>
        {
            var check = checks[index];
            try
            {
                results[index] = await check.RunAsync(context, text, token).ConfigureAwait(false);
            }
            catch (Exception ex) when (!token.IsCancellationRequested)
            {
                results[index] = new(false, new JsonObject
                {
                    ["guardrail_name"] = check.Definition.Name,
                    ["error"] = ex.GetType().Name,
                }, true, ex);
            }

            results[index].Info["stage_name"] = JsonNamingPolicy.SnakeCaseLower.ConvertName(stage.ToString());
        }).ConfigureAwait(false);

        if (!suppress && results.FirstOrDefault(x => x.TripwireTriggered) is { } violation)
        {
            throw new GuardrailTripwireTriggeredException(violation);
        }

        if (policy == GuardrailErrorPolicy.Throw && results.FirstOrDefault(x => x.ExecutionFailed) is { } failed)
        {
            throw new GuardrailExecutionException(failed);
        }

        return results;
    }
}

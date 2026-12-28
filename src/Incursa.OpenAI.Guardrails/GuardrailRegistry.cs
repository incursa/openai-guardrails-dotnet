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

using System.Collections.Concurrent;
using System.Text.Json.Nodes;

namespace Incursa.OpenAI.Guardrails;

/// <summary>Describes a check's implementation and history requirements.</summary>
public sealed record GuardrailSpecMetadata(string Engine, bool UsesConversationHistory = false, string MediaType = "text/plain");

/// <summary>Evaluates one input with already validated settings.</summary>
public delegate Task<GuardrailResult> GuardrailCheck(GuardrailContext context, string text, CancellationToken cancellationToken);

/// <summary>Describes a guardrail and binds settings to its implementation.</summary>
public sealed class GuardrailSpec
{
    private readonly Func<JsonObject, GuardrailCheck> bind;

    private GuardrailSpec(string name, string description, GuardrailSpecMetadata metadata, Type configType, Func<JsonObject, GuardrailCheck> bind)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        Name = name;
        Description = description;
        Metadata = metadata;
        ConfigType = configType;
        this.bind = bind;
    }

    /// <summary>Gets the case-sensitive registry key.</summary>
    public string Name { get; }

    /// <summary>Gets the purpose of this check.</summary>
    public string Description { get; }

    /// <summary>Gets execution characteristics.</summary>
    public GuardrailSpecMetadata Metadata { get; }

    /// <summary>Gets the validated configuration model type.</summary>
    public Type ConfigType { get; }

    /// <summary>Creates a specification whose factory validates and compiles each configuration once.</summary>
    public static GuardrailSpec Create<T>(string name, string description, GuardrailSpecMetadata metadata, Func<T, GuardrailCheck> factory)
        where T : class =>
        new(name, description, metadata, typeof(T), json => factory(Wire.Parse<T>(json.ToJsonString())));

    /// <summary>Validates a JSON object and prepares a reusable check.</summary>
    public ConfiguredGuardrail Instantiate(JsonObject config)
    {
        try
        {
            return new(this, bind(config));
        }
        catch (Exception ex) when (ex is ArgumentException or GuardrailConfigurationException or FormatException)
        {
            throw new GuardrailConfigurationException($"Invalid configuration for '{Name}'. {ex.Message}", ex);
        }
    }
}

/// <summary>A reusable check bound to a validated configuration.</summary>
public sealed class ConfiguredGuardrail(GuardrailSpec definition, GuardrailCheck check)
{
    /// <summary>Gets the specification used to create the check.</summary>
    public GuardrailSpec Definition { get; } = definition;

    /// <summary>Runs this check directly without applying stage policies.</summary>
    public async Task<GuardrailResult> RunAsync(GuardrailContext context, string text, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var result = await check(context, text, cancellationToken).ConfigureAwait(false);
        var info = (JsonObject)result.Info.DeepClone();
        info["guardrail_name"] = Definition.Name;
        return result with { Info = info };
    }
}

/// <summary>Thread-safe catalog of built-in or application-defined checks.</summary>
public sealed class GuardrailRegistry
{
    private readonly ConcurrentDictionary<string, GuardrailSpec> entries = new(StringComparer.Ordinal);

    /// <summary>Gets a fresh catalog containing the built-in checks.</summary>
    public static GuardrailRegistry Default
    {
        get
        {
            var registry = new GuardrailRegistry();
            TextChecks.Register(registry);
            ModelChecks.Register(registry);
            return registry;
        }
    }

    /// <summary>Adds a definition, rejecting duplicate keys.</summary>
    public void Register(GuardrailSpec spec) =>
        Wire.Require(entries.TryAdd(spec.Name, spec), $"Duplicate guardrail '{spec.Name}'.");

    /// <summary>Gets a check or raises a configuration exception.</summary>
    public GuardrailSpec Get(string name) =>
        entries.TryGetValue(name, out var spec) ? spec : throw new GuardrailConfigurationException($"Unknown guardrail '{name}'.");

    /// <summary>Lists definitions in ordinal name order.</summary>
    public IReadOnlyList<GuardrailSpec> List() => entries.Values.OrderBy(s => s.Name, StringComparer.Ordinal).ToArray();
}

/// <summary>A stage compiled against a registry.</summary>
public sealed class GuardrailBundle
{
    /// <summary>Initializes a new instance of the <see cref="GuardrailBundle"/> class. Binds all entries in declaration order.</summary>
    public GuardrailBundle(StageConfig config, GuardrailRegistry? registry = null)
    {
        config.Validate();
        registry ??= GuardrailRegistry.Default;
        Options = config.Config ?? new();
        Guardrails = Array.AsReadOnly(config.Guardrails.Select(g => registry.Get(g.Name).Instantiate(g.Config)).ToArray());
    }

    /// <summary>Gets the stage execution settings.</summary>
    public StageOptions Options { get; }

    /// <summary>Gets the executable checks.</summary>
    public IReadOnlyList<ConfiguredGuardrail> Guardrails { get; }

    /// <summary>Builds a bundle from a serialized stage.</summary>
    public static GuardrailBundle Parse(string json, GuardrailRegistry? registry = null) => new(StageConfig.Parse(json), registry);

    /// <summary>Builds a bundle from a local stage file.</summary>
    public static GuardrailBundle FromFile(string path, GuardrailRegistry? registry = null) => new(StageConfig.FromFile(path), registry);
}

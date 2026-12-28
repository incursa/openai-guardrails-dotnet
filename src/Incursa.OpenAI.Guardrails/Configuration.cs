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
using System.Text.Json.Serialization;

namespace Incursa.OpenAI.Guardrails;

/// <summary>Names a registered check and supplies its JSON settings.</summary>
public sealed record GuardrailConfig(string Name, JsonObject Config)
{
    /// <summary>Builds an entry from a typed configuration using upstream field names.</summary>
    public static GuardrailConfig Create<T>(string name, T settings) =>
        new(name, Wire.Node(settings)?.AsObject() ?? throw new ArgumentNullException(nameof(settings)));
}

/// <summary>Limits parallel work and optionally reports violations without throwing.</summary>
public sealed record StageOptions(int Concurrency = 10, bool SuppressTripwire = false);

/// <summary>A versioned list of checks and their execution options.</summary>
public sealed record StageConfig(IReadOnlyList<GuardrailConfig> Guardrails, StageOptions? Config = null, int Version = 1)
{
    /// <summary>Loads a standalone stage from JSON.</summary>
    public static StageConfig Parse(string json)
    {
        var stage = Wire.Parse<StageConfig>(json);
        stage.Validate();
        return stage;
    }

    /// <summary>Reads a standalone stage file.</summary>
    public static StageConfig FromFile(string path) => Parse(File.ReadAllText(path));

    internal void Validate()
    {
        Wire.Require(Version == 1 && Config?.Concurrency is not <= 0, "Expected version 1 and positive concurrency.");
        Wire.Require(Guardrails != null && Guardrails.All(g => g?.Config != null && !string.IsNullOrWhiteSpace(g.Name)),
            "Each guardrail requires a name and config object.");
    }
}

/// <summary>A versioned pipeline with at least one stage.</summary>
public sealed record PipelineConfig(StageConfig? PreFlight = null, StageConfig? Input = null, StageConfig? Output = null, int Version = 1)
{
    /// <summary>Parses the pipeline envelope and checks stage structure.</summary>
    public static PipelineConfig Parse(string json)
    {
        var pipeline = Wire.Parse<PipelineConfig>(json);
        pipeline.Validate();
        return pipeline;
    }

    /// <summary>Loads an explicitly selected local file.</summary>
    public static PipelineConfig FromFile(string path) => Parse(File.ReadAllText(path));

    internal void Validate()
    {
        Wire.Require(Version == 1 && (PreFlight ?? Input ?? Output) != null, "A version 1 pipeline requires at least one stage.");
        PreFlight?.Validate();
        Input?.Validate();
        Output?.Validate();
    }
}

/// <summary>Literal phrases with conditional word boundaries.</summary>
public sealed record KeywordsConfig(IReadOnlyList<string> Keywords);

/// <summary>URL admission rules. Explicit deny rules take precedence.</summary>
public sealed record UrlFilterConfig(
    IReadOnlyList<string>? UrlAllowList = null,
    [property: JsonConverter(typeof(SchemesConverter))] IReadOnlyList<string>? AllowedSchemes = null,
    bool BlockUserinfo = true,
    bool AllowSubdomains = false,
    IReadOnlyList<string>? UrlBlockList = null,
    IReadOnlyList<string>? BlockedSchemes = null,
    bool BlockIpAddresses = false,
    IReadOnlyList<int>? AllowedPorts = null);

/// <summary>Secret detection sensitivity and optional supplemental patterns.</summary>
public sealed record SecretKeysConfig(
    string Threshold = "balanced",
    IReadOnlyList<string>? CustomRegex = null,
    int? MinLength = null,
    IReadOnlyList<string>? CustomPrefixes = null);

/// <summary>PII labels and masking or blocking behavior.</summary>
public sealed record PiiConfig(IReadOnlyList<string>? Entities = null, bool Block = false, bool DetectEncodedPii = false);

/// <summary>Moderation categories and endpoint model.</summary>
public sealed record ModerationConfig(IReadOnlyList<string>? Categories = null, string Model = "omni-moderation-latest");

/// <summary>Shared configuration for structured model decisions.</summary>
public record LlmConfig(string Model, double ConfidenceThreshold = 0.7, int MaxTurns = 10, bool IncludeReasoning = false);

/// <summary>Jailbreak analysis settings.</summary>
public sealed record JailbreakConfig(string Model, double ConfidenceThreshold = 0.7, int MaxTurns = 10, bool IncludeReasoning = false)
    : LlmConfig(Model, ConfidenceThreshold, MaxTurns, IncludeReasoning);

/// <summary>Tool action analysis settings.</summary>
public sealed record PromptInjectionConfig(string Model, double ConfidenceThreshold = 0.7, int MaxTurns = 10, bool IncludeReasoning = false)
    : LlmConfig(Model, ConfidenceThreshold, MaxTurns, IncludeReasoning);

/// <summary>Business scope used to detect off-topic prompts.</summary>
public sealed record OffTopicConfig(string Model, string SystemPromptDetails, double ConfidenceThreshold = 0.7, int MaxTurns = 10, bool IncludeReasoning = false)
    : LlmConfig(Model, ConfidenceThreshold, MaxTurns, IncludeReasoning);

/// <summary>Unsafe text analysis settings.</summary>
public sealed record NsfwTextConfig(string Model, double ConfidenceThreshold = 0.7, int MaxTurns = 10, bool IncludeReasoning = false)
    : LlmConfig(Model, ConfidenceThreshold, MaxTurns, IncludeReasoning);

/// <summary>Competitor names for literal matching or optional model analysis.</summary>
public sealed record CompetitorsConfig(IReadOnlyList<string> Keywords, string? Model = null, double ConfidenceThreshold = 0.7, int MaxTurns = 10, bool IncludeReasoning = false);

/// <summary>Grounding settings including the vector store identifier.</summary>
public sealed record HallucinationConfig(string Model, string KnowledgeSource, double ConfidenceThreshold = 0.7, int MaxTurns = 10, bool IncludeReasoning = false)
    : LlmConfig(Model, ConfidenceThreshold, MaxTurns, IncludeReasoning);

/// <summary>User-provided criteria for flagging content.</summary>
public sealed record CustomPromptConfig(string Model, string SystemPromptDetails, double ConfidenceThreshold = 0.7, int MaxTurns = 10, bool IncludeReasoning = false)
    : LlmConfig(Model, ConfidenceThreshold, MaxTurns, IncludeReasoning);

internal sealed class SchemesConverter : JsonConverter<IReadOnlyList<string>>
{
    public override IReadOnlyList<string>? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        reader.TokenType == JsonTokenType.String
            ? [reader.GetString()!]
            : JsonSerializer.Deserialize<string[]>(ref reader, options);

    public override void Write(Utf8JsonWriter writer, IReadOnlyList<string> value, JsonSerializerOptions options) =>
        JsonSerializer.Serialize(writer, value, options);
}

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

/// <summary>Where in the request lifecycle a check runs.</summary>
public enum GuardrailStage
{
    /// <summary>Inspect and optionally rewrite outgoing text.</summary>
    PreFlight,

    /// <summary>Check the prepared input before dispatch.</summary>
    Input,

    /// <summary>Check model text and actions before returning them.</summary>
    Output,
}

/// <summary>How to handle an unavailable decision.</summary>
public enum GuardrailErrorPolicy
{
    /// <summary>Return an execution failure in the results.</summary>
    Report,

    /// <summary>Stop and throw a guardrail execution exception.</summary>
    Throw,
}

/// <summary>Token counts reported by the judge.</summary>
public sealed record TokenUsage(int? PromptTokens, int? CompletionTokens, int? TotalTokens);

/// <summary>A check outcome with diagnostic fields and any replacement text.</summary>
public sealed record GuardrailResult(
    bool TripwireTriggered,
    JsonObject Info,
    bool ExecutionFailed = false,
    [property: JsonIgnore] Exception? OriginalException = null,
    TokenUsage? TokenUsage = null)
{
    /// <summary>Gets the registered name of the check.</summary>
    public string Name => Info["guardrail_name"]?.GetValue<string>() ?? string.Empty;

    /// <summary>Gets the text after a transforming check.</summary>
    public string? CheckedText => Info["checked_text"]?.GetValue<string>();

    internal IReadOnlyList<PiiMatch> SensitiveRanges { get; init; } = [];
}

/// <summary>Request-local services and normalized history shared by concurrent checks.</summary>
public sealed record GuardrailContext(
    IGuardrailsOpenAITransport? Transport = null,
    IReadOnlyList<ConversationMessage>? ConversationHistory = null,
    IPiiDetector? PiiDetector = null,
    IKnowledgeSource? KnowledgeSource = null)
{
    /// <summary>Gets the request-local reversible replacement map.</summary>
    public PiiAnonymizer Anonymizer { get; init; } = new();

    internal IGuardrailsOpenAITransport RequireTransport() =>
        Transport ?? throw new InvalidOperationException("This guardrail requires an OpenAI transport.");
}

/// <summary>Base exception for guardrail operations.</summary>
public class GuardrailException(string message, Exception? innerException = null) : Exception(message, innerException);

/// <summary>Indicates an unknown check or an invalid configuration.</summary>
public sealed class GuardrailConfigurationException(string message, Exception? innerException = null)
    : GuardrailException(message, innerException);

/// <summary>Indicates a check that failed to complete.</summary>
public sealed class GuardrailExecutionException(GuardrailResult result)
    : GuardrailException($"Guardrail '{result.Name}' failed to execute.", result.OriginalException)
{
    /// <summary>Gets the failed check and diagnostics.</summary>
    public GuardrailResult Result { get; } = result;
}

/// <summary>Signals a decision to block the request or response.</summary>
public sealed class GuardrailTripwireTriggeredException(GuardrailResult result)
    : GuardrailException($"Guardrail '{result.Name}' triggered a tripwire.")
{
    /// <summary>Gets the decision responsible for blocking.</summary>
    public GuardrailResult Result { get; } = result;
}

internal static class Wire
{
    internal static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    internal static JsonNode? Node<T>(T value) => JsonSerializer.SerializeToNode(value, Options);

    internal static T Parse<T>(string json)
        where T : class
    {
        try
        {
            return JsonSerializer.Deserialize<T>(json, Options) ?? throw new JsonException();
        }
        catch (JsonException ex)
        {
            throw new GuardrailConfigurationException($"Invalid {typeof(T).Name} at {ex.Path ?? "$"}.", ex);
        }
    }

    internal static void Require(bool condition, string message)
    {
        if (!condition)
        {
            throw new GuardrailConfigurationException(message);
        }
    }
}

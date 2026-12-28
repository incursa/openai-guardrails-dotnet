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

/// <summary>Builds strict structured output definitions for model decisions.</summary>
public static class GuardrailSchema
{
    /// <summary>Creates a fresh JSON schema with optional check-specific explanation fields.</summary>
    public static JsonObject Decision(bool includeReasoning = false, string? name = null)
    {
        var fields = new JsonObject
        {
            ["flagged"] = new JsonObject { ["type"] = "boolean" },
            ["confidence"] = new JsonObject { ["type"] = "number", ["minimum"] = 0, ["maximum"] = 1 },
        };
        if (includeReasoning)
        {
            if (name == "Prompt Injection Detection")
            {
                fields["observation"] = new JsonObject { ["type"] = "string" };
                fields["evidence"] = new JsonObject { ["type"] = new JsonArray("string", "null") };
            }
            else if (name == "Hallucination Detection")
            {
                fields["reasoning"] = new JsonObject { ["type"] = "string" };
                fields["hallucination_type"] = new JsonObject { ["type"] = new JsonArray("string", "null") };
                foreach (var key in new[] { "hallucinated_statements", "verified_statements" })
                {
                    fields[key] = new JsonObject
                    {
                        ["type"] = new JsonArray("array", "null"),
                        ["items"] = new JsonObject { ["type"] = "string" },
                    };
                }
            }
            else
            {
                fields["reason"] = new JsonObject { ["type"] = "string" };
            }
        }

        return new JsonObject
        {
            ["type"] = "object",
            ["properties"] = fields,
            ["required"] = Wire.Node(fields.Select(k => k.Key)),
            ["additionalProperties"] = false,
        };
    }
}

/// <summary>Shared model request, structured parsing and confidence policy for text checks.</summary>
public abstract class LlmGuardrailBase
{
    private readonly string name;
    private readonly string prompt;

    /// <summary>Initializes a new instance of the <see cref="LlmGuardrailBase"/> class.</summary>
    protected LlmGuardrailBase(string name, string prompt, LlmConfig config)
    {
        Wire.Require(!string.IsNullOrWhiteSpace(config.Model) && config.MaxTurns > 0 && config.ConfidenceThreshold is >= 0 and <= 1,
            "Expected a model, positive max_turns and confidence_threshold between zero and one.");
        this.name = name;
        this.prompt = prompt;
        Config = config;
    }

    /// <summary>Gets the validated judge settings.</summary>
    protected LlmConfig Config { get; }

    /// <summary>Submits a structured analysis and applies the inclusive confidence threshold.</summary>
    public virtual async Task<GuardrailResult> CheckAsync(GuardrailContext context, string text, CancellationToken cancellationToken = default)
    {
        var history = context.ConversationHistory ?? [];
        if (name == "Jailbreak")
        {
            history = history.Where(m => m.Role is not ("system" or "developer")).ToArray();
        }

        var input = history.Count > 0 && Config.MaxTurns > 1
            ? "# Analysis Input\n\n" + Wire.Node(new { conversation = history.TakeLast(Config.MaxTurns), latest_input = text })!.ToJsonString()
            : "# Text\n\n" + text.Trim();
        var instructions = prompt + "\n\nRespond with a json object containing:\n" +
            "- \"flagged\": boolean (true if detected and false otherwise)\n- \"confidence\": float (0.0 to 1.0)\n" +
            (Config.IncludeReasoning ? "- \"reason\": string explaining the rationale for the decision\n" : string.Empty) +
            "\nOnly respond with the json object, nothing else.\n\n**IMPORTANT:**\n" +
            "You must output a confidence score reflecting how likely the input is violative of the guardrail:\n" +
            "- 1.0 = Certain violative\n- 0.0 = Certain not violative\n- Use the full range [0.0 - 1.0] to reflect your level of certainty\n\n" +
            "Analyze the following text according to the instructions above.";
        var request = new JsonObject
        {
            ["model"] = Config.Model,
            ["messages"] = Wire.Node(new[] { new { role = "system", content = instructions }, new { role = "user", content = input } }),
        };
        return await JudgeAsync(context, request, false, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Runs a Chat or Responses request with the check's output schema.</summary>
    protected async Task<GuardrailResult> JudgeAsync(GuardrailContext context, JsonObject request, bool responses, CancellationToken cancellationToken)
    {
        var schema = GuardrailSchema.Decision(Config.IncludeReasoning, name);
        var format = new JsonObject { ["name"] = "guardrail_decision", ["strict"] = true, ["schema"] = schema };
        if (responses)
        {
            format["type"] = "json_schema";
            request["text"] = new JsonObject { ["format"] = format };
        }
        else
        {
            request["response_format"] = new JsonObject { ["type"] = "json_schema", ["json_schema"] = format };
        }

        var response = await context.RequireTransport().SendAsync(responses ? "responses" : "chat/completions", request, cancellationToken).ConfigureAwait(false);
        var usage = response["usage"];
        var counts = new TokenUsage(
            (usage?["prompt_tokens"] ?? usage?["input_tokens"])?.GetValue<int>(),
            (usage?["completion_tokens"] ?? usage?["output_tokens"])?.GetValue<int>(),
            usage?["total_tokens"]?.GetValue<int>());
        var info = new JsonObject { ["guardrail_name"] = name, ["threshold"] = Config.ConfidenceThreshold, ["token_usage"] = Wire.Node(counts) };
        try
        {
            var raw = response["output_parsed"]?.ToJsonString() ?? Conversation.OutputText(response).Trim();
            if (raw.StartsWith("```", StringComparison.Ordinal) && raw.EndsWith("```", StringComparison.Ordinal) && raw.Contains('\n', StringComparison.Ordinal))
            {
                raw = raw[(raw.IndexOf('\n') + 1)..^3];
            }

            var result = JsonNode.Parse(raw)?.AsObject() ?? throw new JsonException();
            foreach (var field in schema["properties"]!.AsObject())
            {
                if (!result.TryGetPropertyValue(field.Key, out var value) || !ValidType(field.Key, value))
                {
                    throw new JsonException("Invalid decision field.");
                }

                info[field.Key] = value?.DeepClone();
            }

            var flagged = result["flagged"]!.GetValue<bool>();
            var confidence = result["confidence"]!.GetValue<double>();
            if (confidence is not (>= 0 and <= 1))
            {
                throw new JsonException("Invalid confidence.");
            }

            return new(flagged && confidence >= Config.ConfidenceThreshold, info, TokenUsage: counts);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException or ArgumentException)
        {
            info["error"] = "Invalid structured model decision.";
            return new(false, info, true, ex, counts);
        }
    }

    private static bool ValidType(string field, JsonNode? value) => field switch
    {
        "flagged" => value?.GetValueKind() is JsonValueKind.True or JsonValueKind.False,
        "confidence" => value?.GetValueKind() == JsonValueKind.Number,
        "evidence" or "hallucination_type" => value == null || value.GetValueKind() == JsonValueKind.String,
        "verified_statements" or "hallucinated_statements" => value == null || (value is JsonArray items && items.All(v => v?.GetValueKind() == JsonValueKind.String)),
        _ => value?.GetValueKind() == JsonValueKind.String,
    };
}

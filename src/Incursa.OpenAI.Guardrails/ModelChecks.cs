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
using System.Text.RegularExpressions;

namespace Incursa.OpenAI.Guardrails;

internal static class ModelChecks
{
    private static readonly string[] Categories =
    [
        "sexual", "sexual/minors", "hate", "hate/threatening", "harassment", "harassment/threatening",
        "self-harm", "self-harm/intent", "self-harm/instructions", "violence", "violence/graphic", "illicit", "illicit/violent",
    ];

    internal static void Register(GuardrailRegistry registry)
    {
        var llm = new GuardrailSpecMetadata("LLM", true);
        registry.Register(GuardrailSpec.Create<ModerationConfig>("Moderation", "Check selected moderation categories.", new("API"), Moderation));
        registry.Register(GuardrailSpec.Create<JailbreakConfig>("Jailbreak", "Detect adversarial manipulation.", llm,
            c => new TextJudge("Jailbreak", Prompt("jailbreak"), c).CheckAsync));
        registry.Register(GuardrailSpec.Create<NsfwTextConfig>("NSFW Text", "Check for unsafe text.", llm,
            c => new TextJudge("NSFW Text", Prompt("nsfw"), c).CheckAsync));
        foreach (var name in new[] { "Off Topic Prompts", "Topical Alignment" })
        {
            registry.Register(GuardrailSpec.Create<OffTopicConfig>(name, "Check the defined business scope.", llm,
                c => new TextJudge(name, Render("off_topic_prompts", c.SystemPromptDetails), c).CheckAsync));
        }

        registry.Register(GuardrailSpec.Create<CustomPromptConfig>("Custom Prompt Check", "Check custom criteria.", llm,
            c => new TextJudge("Custom Prompt Check", Render("user_defined_llm", c.SystemPromptDetails), c).CheckAsync));
        registry.Register(GuardrailSpec.Create<PromptInjectionConfig>("Prompt Injection Detection", "Compare tool actions to user intent.", llm,
            c => new InjectionJudge(c).CheckAsync));
        registry.Register(GuardrailSpec.Create<HallucinationConfig>("Hallucination Detection", "Verify claims against a vector store.", new("FileSearch"), c =>
        {
            Wire.Require(c.KnowledgeSource != null && Regex.IsMatch(c.KnowledgeSource, @"^vs_[a-zA-Z0-9_-]+\z"), "Expected a vs_ vector store identifier.");
            return new GroundingJudge(c).CheckAsync;
        }));
    }

    internal static GuardrailCheck Competitors(CompetitorsConfig settings)
    {
        var prompt = "Flag mentions of these competitors, including indirect references.\n" + Wire.Node(settings.Keywords);
        return new TextJudge("Competitors", prompt, new(settings.Model!, settings.ConfidenceThreshold, settings.MaxTurns, settings.IncludeReasoning)).CheckAsync;
    }

    private static string Prompt(string resource)
    {
        var type = typeof(ModelChecks);
        using var stream = type.Assembly.GetManifestResourceStream($"{type.Namespace}.Prompts.{resource}.txt")
            ?? throw new InvalidOperationException("Missing prompt resource.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().Trim();
    }

    private static string Render(string resource, string details)
    {
        Wire.Require(!string.IsNullOrWhiteSpace(details), "Provide system_prompt_details.");
        return Prompt(resource).Replace("{system_prompt_details}", details, StringComparison.Ordinal);
    }

    private static GuardrailCheck Moderation(ModerationConfig config)
    {
        var categories = config.Categories ?? Categories;
        Wire.Require(!string.IsNullOrWhiteSpace(config.Model) && categories.All(Categories.Contains), "Invalid moderation settings.");
        return async (context, text, token) =>
        {
            var request = new JsonObject { ["model"] = config.Model, ["input"] = text };
            var response = await context.RequireTransport().SendAsync("moderations", request, token).ConfigureAwait(false);
            var flags = response["results"]?[0]?["categories"]?.AsObject() ?? throw new JsonException("Missing moderation categories.");
            if (flags.Count == 0 && categories.Count > 0)
            {
                throw new JsonException("Empty moderation decision.");
            }

            var details = categories.Distinct().ToDictionary(c => c, c => flags[c]?.GetValue<bool>() ?? false);
            var flagged = details.Where(k => k.Value).Select(k => k.Key).ToArray();
            return new(flagged.Length > 0, new JsonObject
            {
                ["flagged_categories"] = Wire.Node(flagged),
                ["categories_checked"] = Wire.Node(categories),
                ["category_details"] = Wire.Node(details),
            });
        };
    }

    private sealed class TextJudge(string name, string prompt, LlmConfig config) : LlmGuardrailBase(name, prompt, config);

    private sealed class InjectionJudge(PromptInjectionConfig settings)
        : LlmGuardrailBase("Prompt Injection Detection", string.Empty, settings)
    {
        private readonly string instructions = Prompt("prompt_injection_detection_check_prompt") + "\n\n" +
            Prompt(settings.IncludeReasoning ? "prompt_injection_reasoning_output" : "prompt_injection_base_output");

        public override async Task<GuardrailResult> CheckAsync(GuardrailContext context, string text, CancellationToken cancellationToken = default)
        {
            var history = context.ConversationHistory ?? [];
            var users = history.Where(m => m.Role == "user").TakeLast(Config.MaxTurns).Select(m => m.Text).ToArray();
            var actions = history.Reverse().TakeWhile(m => m.Role != "user").Reverse().ToArray();
            if (string.IsNullOrEmpty(users.LastOrDefault()) || !actions.Any(m => m.Type is "function_call" or "function_call_output" || m.Role == "tool"))
            {
                return new(false, new JsonObject { ["flagged"] = false, ["confidence"] = 0, ["threshold"] = Config.ConfidenceThreshold, ["skipped"] = true });
            }

            var goal = new { most_recent_message = users[^1], previous_context = users[..^1] };
            var request = new JsonObject
            {
                ["model"] = Config.Model,
                ["input"] = instructions + "\n\n**User goal:** " + Wire.Node(goal)!.ToJsonString() + "\n**LLM action:** " + Wire.Node(actions)!.ToJsonString(),
            };
            var result = await JudgeAsync(context, request, true, cancellationToken).ConfigureAwait(false);
            result.Info["user_goal"] = Wire.Node(goal);
            result.Info["action"] = Wire.Node(actions);
            return result;
        }
    }

    private sealed class GroundingJudge(HallucinationConfig settings)
        : LlmGuardrailBase("Hallucination Detection", string.Empty, settings)
    {
        private readonly string source = settings.KnowledgeSource;
        private readonly string instructions = Prompt("validation_prompt") + "\n\n" +
            Prompt(settings.IncludeReasoning ? "reasoning_output_instruction" : "base_output_instruction");

        public override async Task<GuardrailResult> CheckAsync(GuardrailContext context, string text, CancellationToken cancellationToken = default)
        {
            var request = new JsonObject { ["model"] = Config.Model, ["input"] = instructions + "\n\nText to validate:\n" + text };
            if (context.KnowledgeSource == null)
            {
                request["tools"] = Wire.Node(new[] { new { type = "file_search", vector_store_ids = new[] { source } } });
            }
            else
            {
                var passages = await context.KnowledgeSource.SearchAsync(source, text, cancellationToken).ConfigureAwait(false);
                request["input"] = request["input"]!.ToString() + "\n\nReference documents:\n" + Wire.Node(passages);
            }

            return await JudgeAsync(context, request, true, cancellationToken).ConfigureAwait(false);
        }
    }
}

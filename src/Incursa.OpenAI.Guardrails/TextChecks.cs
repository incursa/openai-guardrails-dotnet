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

using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Incursa.OpenAI.Guardrails;

internal static class TextChecks
{
    private static readonly string[] Prefixes =
        ["key-", "sk-", "sk_", "pk_", "pk-", "ghp_", "AKIA", "xox", "SG.", "hf_", "api-", "apikey-", "token-", "secret-", "SHA:", "Bearer "];

    private static readonly Regex Exemption = Pattern(
        @"https?://\S+|(?<=\S)\.(py|js|html|css|json|md|txt|csv|xml|ya?ml|ini|conf|config|log|sql|sh|bat|dll|so|dylib|jar|war|php|rb|go|rs|ts|jsx|vue|cpp|c|h|cs|fs|vb|docx?|xlsx?|pptx?|pdf|jpe?g|png)$",
        RegexOptions.IgnoreCase);

    private static readonly Regex Embedded = Pattern(@"^(?:sk[-_]|ghp_|xox[bp]-|SG\.|hf_|AKIA[A-Z0-9]{16}$)");

    internal static Regex Pattern(string pattern, RegexOptions options = RegexOptions.None) =>
        new(pattern, options | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    internal static void Register(GuardrailRegistry registry)
    {
        var regex = new GuardrailSpecMetadata("RegEx");
        foreach (var name in new[] { "Keyword Filter", "Keywords" })
        {
            registry.Register(GuardrailSpec.Create<KeywordsConfig>(name, "Detect banned terms.", regex, cfg => Keywords(cfg.Keywords)));
        }

        registry.Register(GuardrailSpec.Create<CompetitorsConfig>("Competitors", "Detect competitor mentions.", regex, cfg =>
        {
            var literal = Keywords(cfg.Keywords);
            return cfg.Model == null ? literal : ModelChecks.Competitors(cfg);
        }));
        registry.Register(GuardrailSpec.Create<SecretKeysConfig>("Secret Keys", "Detect likely credentials.", regex, Secrets));
        registry.Register(GuardrailSpec.Create<UrlFilterConfig>("URL Filter", "Apply scheme and destination policy.", regex, UrlFilter.Bind));
        registry.Register(GuardrailSpec.Create<PiiConfig>("Contains PII", "Mask or block personal identifiers.", new("PII"), PiiCheck.Bind));
    }

    private static GuardrailCheck Keywords(IReadOnlyList<string> keywords)
    {
        const string punctuation = ".,!?;:";
        Wire.Require(keywords is { Count: > 0 } && keywords.All(k => !string.IsNullOrWhiteSpace(k?.TrimEnd(punctuation.ToCharArray()))),
            "Expected nonempty keywords after removing punctuation.");
        var alternatives = keywords.Select(k => k.TrimEnd(punctuation.ToCharArray())).Order(StringComparer.Ordinal).Select(k =>
            (IsWord(k[0]) ? @"(?<!\w)" : string.Empty) + Regex.Escape(k) + (IsWord(k[^1]) ? @"(?!\w)" : string.Empty));
        var pattern = Pattern(string.Join('|', alternatives), RegexOptions.IgnoreCase);
        return (_, text, _) =>
        {
            var matched = pattern.Matches(text).Select(m => m.Value).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            return Task.FromResult(new GuardrailResult(matched.Length > 0, new JsonObject
            {
                ["matched"] = Wire.Node(matched),
                ["checked"] = Wire.Node(keywords),
            }));
        };

        static bool IsWord(char c) => char.IsLetterOrDigit(c) || c == '_';
    }

    private static GuardrailCheck Secrets(SecretKeysConfig config)
    {
        var (length, diversity, entropy) = config.Threshold switch
        {
            "strict" => (10, 2, 3.5),
            "balanced" => (15, 3, 3.8),
            "permissive" => (20, 3, 4.0),
            _ => throw new GuardrailConfigurationException("Unknown secret threshold."),
        };
        Wire.Require(config.MinLength is null or > 0 && config.CustomPrefixes?.Any(string.IsNullOrWhiteSpace) != true, "Invalid length or prefix.");
        Wire.Require(config.CustomRegex?.Any(string.IsNullOrEmpty) != true, "Empty custom expression.");
        var patterns = config.CustomRegex?.Select(p => Pattern(@"\A(?:" + p + ")")).ToArray() ?? [];
        var prefixes = Prefixes.Concat(config.CustomPrefixes ?? []).ToArray();
        return (_, text, token) =>
        {
            var hits = new List<string>();
            foreach (var raw in text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
            {
                token.ThrowIfCancellationRequested();
                var word = raw.Replace("*", string.Empty, StringComparison.Ordinal).Replace("#", string.Empty, StringComparison.Ordinal);
                var exempt = config.Threshold != "strict" && Exemption.IsMatch(word);
                if (patterns.Any(r => r.IsMatch(word)) || (exempt ? ContainsKey(word) : Candidate(word)))
                {
                    hits.Add(word);
                }
            }

            return Task.FromResult(new GuardrailResult(hits.Count > 0, new JsonObject { ["detected_secrets"] = Wire.Node(hits) }));
        };

        bool ContainsKey(string word)
        {
            if (word.Length > 65536)
            {
                return true;
            }

            foreach (var part in word.Split('?', '&', '=', '/', '\\'))
            {
                var value = Uri.UnescapeDataString(part);
                if (Exemption.IsMatch(value))
                {
                    value = Path.GetFileNameWithoutExtension(value);
                }

                if (Embedded.IsMatch(value) && (value.StartsWith("AKIA", StringComparison.Ordinal) || Candidate(value)))
                {
                    return true;
                }
            }

            return false;
        }

        bool Candidate(string value)
        {
            if (value.Length < (config.MinLength ?? length))
            {
                return false;
            }

            var classes = new[] { value.Any(char.IsLower), value.Any(char.IsUpper), value.Any(char.IsDigit), value.Any(c => !char.IsLetterOrDigit(c)) };
            return classes.Count(x => x) >= diversity &&
                (prefixes.Any(p => value.StartsWith(p, StringComparison.Ordinal)) ||
                value.GroupBy(c => c).Select(g => (double)g.Count() / value.Length).Sum(p => -p * Math.Log2(p)) >= entropy);
        }
    }
}

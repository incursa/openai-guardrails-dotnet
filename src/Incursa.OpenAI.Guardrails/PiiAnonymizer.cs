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

using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Incursa.OpenAI.Guardrails;

/// <summary>Creates opaque placeholders that can only be restored with this request's map.</summary>
public sealed class PiiAnonymizer
{
    private static readonly Regex Token = TextChecks.Pattern(@"<[\w-]+:[0-9a-f]{32}>");
    private readonly Dictionary<string, string> originals = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> replacements = new(StringComparer.Ordinal);

    /// <summary>Replaces overlapping ranges as a single unit and reuses tokens for repeated values.</summary>
    public string Mask(string text, IEnumerable<PiiMatch> matches)
    {
        var ranges = new List<PiiMatch>();
        foreach (var hit in matches.OrderBy(h => h.Start).ThenByDescending(h => h.Length))
        {
            if (hit.Length <= 0 || hit.Start < 0 || hit.Start > text.Length - hit.Length)
            {
                throw new ArgumentOutOfRangeException(nameof(matches));
            }

            if (ranges.Count > 0 && ranges[^1].Start + ranges[^1].Length > hit.Start)
            {
                var previous = ranges[^1];
                ranges[^1] = previous with { Length = Math.Max(previous.Length, hit.Start + hit.Length - previous.Start) };
            }
            else
            {
                ranges.Add(hit);
            }
        }

        var result = new StringBuilder();
        var offset = 0;
        lock (originals)
        {
            foreach (var range in ranges)
            {
                var original = text.Substring(range.Start, range.Length);
                if (!replacements.TryGetValue(original, out var token))
                {
                    token = $"<{range.Entity}:{Guid.NewGuid():N}>";
                    originals.Add(token, original);
                    replacements.Add(original, token);
                }

                result.Append(text, offset, range.Start - offset).Append(token);
                offset = range.Start + range.Length;
            }
        }

        return result.Append(text, offset, text.Length - offset).ToString();
    }

    /// <summary>Restores exact issued tokens in one pass. Unknown placeholders remain unchanged.</summary>
    public string Unmask(string text)
    {
        lock (originals)
        {
            return Token.Replace(text, m => originals.GetValueOrDefault(m.Value, m.Value));
        }
    }
}

internal static class PiiCheck
{
    private const int Limit = 10000;
    private static readonly Regex Encoded = TextChecks.Pattern(
        @"(?<percent>(?<![\w.+@%-])[\w.+@-]*%[a-fA-F0-9]{2}[\w.+@%-]*)|" +
        @"(?<hex>\b[a-fA-F0-9]{24,}\b)|(?<base>[a-zA-Z0-9+/]{16,}(?:[ \t\r\n]+[a-zA-Z0-9+/]{8,})*={0,2})");

    private static readonly Regex Invisible = TextChecks.Pattern(@"[\u200b-\u200d\u2060\ufeff]");
    private static readonly Regex Percent = TextChecks.Pattern(@"%[a-fA-F0-9]{2}");
    private static readonly RegexPiiDetector DefaultDetector = new();

    internal static GuardrailCheck Bind(PiiConfig config)
    {
        var entities = config.Entities ?? RegexPiiDetector.Entities.Where(e => e is not ("NRP" or "PERSON")).ToArray();
        Wire.Require(entities.All(RegexPiiDetector.Entities.Contains), "Unsupported PII entity.");
        return (context, text, token) =>
        {
            var detector = context.PiiDetector ?? DefaultDetector;
            var hits = new List<PiiMatch>();
            var (clean, offsets) = Normalize(text);
            if (config.DetectEncodedPii)
            {
                foreach (Match match in Encoded.Matches(clean))
                {
                    token.ThrowIfCancellationRequested();
                    try
                    {
                        var decoded = Decode(match);
                        if (decoded != null)
                        {
                            foreach (var hit in detector.Detect(Normalize(decoded).Text, entities))
                            {
                                Add(hit.Entity, match.Index, match.Length);
                            }
                        }
                    }
                    catch (InvalidDataException ex)
                    {
                        return Task.FromResult(new GuardrailResult(true, new JsonObject
                        {
                            ["checked_text"] = string.Empty,
                            ["encoded_analysis_incomplete"] = true,
                            ["error"] = ex.Message,
                        }, true, ex));
                    }
                }
            }

            foreach (var hit in detector.Detect(clean, entities))
            {
                Add(hit.Entity, hit.Start, hit.Length);
            }

            var findings = hits.Distinct().GroupBy(h => h.Entity).ToDictionary(g => g.Key, g => g.Select(h => text.Substring(h.Start, h.Length)).Distinct());
            return Task.FromResult(new GuardrailResult(config.Block && hits.Count > 0, new JsonObject
            {
                ["pii_detected"] = hits.Count > 0,
                ["entity_types_checked"] = Wire.Node(entities),
                ["detected_entities"] = Wire.Node(findings),
                ["checked_text"] = context.Anonymizer.Mask(text, hits),
                ["block_mode"] = config.Block,
                ["detect_encoded_pii"] = config.DetectEncodedPii,
            }) { SensitiveRanges = hits });

            void Add(string entity, int start, int length)
            {
                hits.Add(offsets == null ? new(entity, start, length) : new(entity, offsets[start], offsets[start + length] - offsets[start]));
            }
        };
    }

    private static (string Text, List<int>? Offsets) Normalize(string text)
    {
        if (text.IsNormalized(NormalizationForm.FormKC) && !Invisible.IsMatch(text))
        {
            return (text, null);
        }

        var normalized = new StringBuilder();
        var offsets = new List<int>();
        var elements = StringInfo.GetTextElementEnumerator(text);
        while (elements.MoveNext())
        {
            var part = Invisible.Replace(elements.GetTextElement().Normalize(NormalizationForm.FormKC), string.Empty);
            normalized.Append(part);
            offsets.AddRange(Enumerable.Repeat(elements.ElementIndex, part.Length));
        }

        offsets.Add(text.Length);
        return (normalized.ToString(), offsets);
    }

    private static string? Decode(Match match)
    {
        var value = match.Value;
        if (match.Groups["percent"].Success)
        {
            CheckSize(Encoding.UTF8.GetByteCount(value) - (2L * Percent.Count(value)));
            return Uri.UnescapeDataString(value);
        }

        try
        {
            if (match.Groups["hex"].Success)
            {
                CheckSize(value.Length / 2);
                return Encoding.UTF8.GetString(Convert.FromHexString(value));
            }

            if (value.Any(char.IsWhiteSpace))
            {
                value = string.Concat(value.Where(c => !char.IsWhiteSpace(c)));
            }

            var length = value.AsSpan().TrimEnd('=').Length;
            CheckSize((long)length * 3 / 4);
            return Encoding.UTF8.GetString(Convert.FromBase64String(value.PadRight((value.Length + 3) / 4 * 4, '=')));
        }
        catch (FormatException)
        {
            return null;
        }

        static void CheckSize(long size)
        {
            if (size > Limit)
            {
                throw new InvalidDataException("Encoded PII candidate exceeds the 10,000 byte inspection limit.");
            }
        }
    }
}

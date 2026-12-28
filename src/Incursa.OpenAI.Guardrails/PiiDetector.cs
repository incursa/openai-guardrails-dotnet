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

using System.Net;
using System.Text.RegularExpressions;

namespace Incursa.OpenAI.Guardrails;

/// <summary>A UTF-16 range and entity label in the inspected string.</summary>
public sealed record PiiMatch(string Entity, int Start, int Length);

/// <summary>Detects sensitive spans, allowing replacement of the built-in pattern recognizers.</summary>
public interface IPiiDetector
{
    /// <summary>Returns all matches in the supplied text, including overlapping spans.</summary>
    IReadOnlyList<PiiMatch> Detect(string text, IReadOnlyList<string> entities);
}

/// <summary>Pattern recognizers with card, bank account and IP validation.</summary>
public sealed class RegexPiiDetector : IPiiDetector
{
    private static readonly Dictionary<string, Regex> Patterns = new(StringComparer.Ordinal)
    {
        ["CREDIT_CARD"] = Identifier(@"(?:\d[ -]?){12,18}\d"),
        ["CRYPTO"] = Identifier(@"[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F\d]{40}"),
        ["DATE_TIME"] = Identifier(@"(?:0[1-9]|1[0-2])[/-](?:0[1-9]|[12]\d|3[01])[/-](?:19|20)\d{2}|(?:19|20)\d{2}-\d{2}-\d{2}"),
        ["EMAIL_ADDRESS"] = TextChecks.Pattern(@"(?<![\w.%+-])[\w.%+-]+@[\w.-]+\.[\p{L}]{2,}\b"),
        ["IBAN_CODE"] = Identifier(@"[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}"),
        ["IP_ADDRESS"] = Identifier(@"(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[a-fA-F\d]{0,4}(?::[a-fA-F\d]{0,4}){2,7}"),
        ["NRP"] = Identifier(@"[A-Za-z]+ [A-Za-z]+"),
        ["LOCATION"] = Identifier(@"(?i:\d{1,6}\s[A-Za-z0-9 ]{1,100}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Place|Pl|Court|Ct|Way|Highway|Hwy|Parkway|Pkwy|Circle|Cir|Trail|Trl|Terrace|Ter|, [A-Za-z ]+, [A-Z]{2}))"),
        ["PERSON"] = Identifier(@"[A-Z][a-z]+ [A-Z][a-z]+"),
        ["PHONE_NUMBER"] = Identifier(@"(?:\+\d{1,3}[-. ]?)?\(?\d{3}\)?[-. ]?\d{3}[-. ]?\d{4}|\+[1-9]\d{7,14}"),
        ["MEDICAL_LICENSE"] = Identifier(@"[A-Z]{2}\d{6}"),
        ["URL"] = TextChecks.Pattern(@"(?i:\bhttps?://[^\s<>]+)"),
        ["CVV"] = Identifier(@"(?i:cvv|cvc|security\s*code|card\s*code)[\s:=]*(?<value>[0-9]{3,4})"),
        ["BIC_SWIFT"] = Identifier(@"(?:(?i:swift|bic|bank code)[:\s=]+(?<value>[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)|(?:DEUT|CHAS|BARC|HSBC|BNPA|CITI|WELL|BOFA|JPMC|GSCC|MSNY|COBA|DRSD|BYLA|MALA|HYVE|WFBI|USBC|LOYD|MIDL|NWBK|RBOS|CRLY|SOGE|AGRI|UBSW|CRES|SANB|BBVA|UNCR|BCIT|INGB|ABNA|RABO|ROYA|TDOM|BNSC|ANZB|NATA|WPAC|CTBA|BKCH|MHCB|BOTK|ICBK|ABOC|PCBC|SCBL|DBSS|OCBC|UOVB|CZNB|SHBK|KOEX|HVBK|NACF|IBKO|KODB|HNBN)[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)"),
        ["US_BANK_NUMBER"] = Identifier(@"\d{8,17}"),
        ["US_DRIVER_LICENSE"] = Identifier(@"[A-Z]\d{7}"),
        ["US_ITIN"] = Identifier(@"9\d{2}-\d{2}-\d{4}"),
        ["US_PASSPORT"] = Identifier(@"[A-Z]\d{8}"),
        ["US_SSN"] = Identifier(@"\d{3}-\d{2}-\d{4}|\d{9}"),
        ["UK_NHS"] = Identifier(@"\d{3} \d{3} \d{4}"),
        ["UK_NINO"] = Identifier(@"[A-Z]{2}\d{6}[A-Z]"),
        ["ES_NIF"] = Identifier(@"[A-Z]\d{8}|\d{8}[A-Z]"),
        ["ES_NIE"] = Identifier(@"[A-Z]\d{8}|[XYZ]\d{7}[A-Z]"),
        ["IT_FISCAL_CODE"] = Identifier(@"[A-Z]{6}\d{2}[A-Z]\d{2}[A-Z]\d{3}[A-Z]"),
        ["IT_DRIVER_LICENSE"] = Identifier(@"[A-Z]{2}\d{7}"),
        ["IT_VAT_CODE"] = Identifier(@"IT\d{11}"),
        ["IT_PASSPORT"] = Identifier(@"[A-Z]{2}\d{7}"),
        ["IT_IDENTITY_CARD"] = Identifier(@"[A-Z]{2}\d{7}"),
        ["PL_PESEL"] = Identifier(@"\d{11}"),
        ["SG_NRIC_FIN"] = Identifier(@"[A-Z]\d{7}[A-Z]"),
        ["SG_UEN"] = Identifier(@"\d{8,9}[A-Z]"),
        ["AU_ABN"] = Identifier(@"\d{2} \d{3} \d{3} \d{3}"),
        ["AU_ACN"] = Identifier(@"\d{3} \d{3} \d{3}"),
        ["AU_TFN"] = Identifier(@"\d{9}"),
        ["AU_MEDICARE"] = Identifier(@"\d{4} \d{5} \d"),
        ["IN_PAN"] = Identifier(@"[A-Z]{5}\d{4}[A-Z]"),
        ["IN_AADHAAR"] = Identifier(@"\d{4} \d{4} \d{4}"),
        ["IN_VEHICLE_REGISTRATION"] = Identifier(@"[A-Z]{2}\d{2}[A-Z]{2}\d{4}"),
        ["IN_VOTER"] = Identifier(@"[A-Z]{3}\d{7}"),
        ["IN_PASSPORT"] = Identifier(@"[A-Z]\d{7}"),
        ["FI_PERSONAL_IDENTITY_CODE"] = Identifier(@"\d{6}[+A-]\d{3}[A-Z0-9]"),
        ["KR_RRN"] = Identifier(@"\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])-[1-4]\d{6}"),
    };

    /// <summary>Gets all supported entity labels.</summary>
    public static IReadOnlyList<string> Entities { get; } = Array.AsReadOnly(Patterns.Keys.ToArray());

    /// <inheritdoc/>
    public IReadOnlyList<PiiMatch> Detect(string text, IReadOnlyList<string> entities)
    {
        var hits = new List<PiiMatch>();
        foreach (var entity in entities)
        {
            foreach (Match match in Patterns[entity].Matches(text))
            {
                var range = match.Groups["value"].Success ? match.Groups["value"] : match;
                var valid = entity switch
                {
                    "CREDIT_CARD" => ValidCard(range.Value),
                    "IBAN_CODE" => ValidIban(range.Value),
                    "IP_ADDRESS" => IPAddress.TryParse(range.Value, out _),
                    _ => true,
                };
                if (valid)
                {
                    hits.Add(new(entity, range.Index, range.Length));
                }
            }
        }

        return hits;
    }

    private static Regex Identifier(string body) => TextChecks.Pattern(@"(?<!\w)(?:" + body + @")(?!\w)");

    private static bool ValidCard(string value)
    {
        var digits = value.Where(char.IsAsciiDigit).Reverse().ToArray();
        return digits.Length >= 13 && digits.Distinct().Count() > 1 &&
            digits.Select((c, i) => (c - '0') * (1 + (i % 2))).Sum(d => d > 9 ? d - 9 : d) % 10 == 0;
    }

    private static bool ValidIban(string value)
    {
        var compact = value.Replace(" ", string.Empty, StringComparison.Ordinal);
        var remainder = 0;
        foreach (var c in compact[4..] + compact[..4])
        {
            remainder = char.IsAsciiDigit(c) ? ((remainder * 10) + c - '0') % 97 : ((remainder * 100) + c - 'A' + 10) % 97;
        }

        return remainder == 1;
    }
}

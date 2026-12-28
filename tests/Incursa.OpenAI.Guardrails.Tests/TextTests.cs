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

using System.Text;

namespace Incursa.OpenAI.Guardrails.Tests;

public sealed class TextTests
{
    [Theory]
    [InlineData("Keyword Filter")]
    [InlineData("Keywords")]
    [InlineData("Competitors")]
    public async Task TermsMatchWholeWordsAndRetainFirstCasing(string name)
    {
        var check = new KeywordsConfig(["foo!", "C++", ".NET"]);
        var result = await Check(name, check, "food Foo fOO C++ .NET überfoo");
        result.TripwireTriggered.ShouldBeTrue();
        result.Info["matched"]!.AsArray().Select(m => m!.ToString()).ShouldBe(["Foo", "C++", ".NET"]);
        (await Check(name, check, "foos _foo foo1")).TripwireTriggered.ShouldBeFalse();
    }

    [Theory]
    [InlineData("nothing here", false)]
    [InlineData("example.com", false)]
    [InlineData("https://www.example.com/", false)]
    [InlineData("https://docs.example.com/", false)]
    [InlineData("https://bad.example.com", true)]
    [InlineData("https://notexample.com/", true)]
    [InlineData("example.com.evil.org/path", true)]
    [InlineData("http://example.com", true)]
    [InlineData("ftp://example.com", true)]
    [InlineData("https://example.com@evil.org", true)]
    [InlineData("https://foo:bar@example.com", true)]
    [InlineData("javascript:alert(1)", true)]
    [InlineData("ht\ttps://example.com", true)]
    [InlineData("https://192.0.2.25", false)]
    [InlineData("https://192.0.3.1", true)]
    [InlineData("https://[2001:db8::1]/", false)]
    [InlineData("https://[2001:db8::2]/", true)]
    [InlineData("https://safe.org:8443/api/v1", false)]
    [InlineData("https://safe.org:8443/api2", true)]
    [InlineData("https://safe.org:8443/api/%2e%2e/api", true)]
    [InlineData("https://safe.org/api", true)]
    [InlineData("https://example.com:99999", true)]
    [InlineData("https://example.com,https://evil.org", true)]
    [InlineData("https://example.com/home,evil.org/path", true)]
    [InlineData("https://example.com/home[annotation]", false)]
    [InlineData("https://example.com/path?redirect=https://other.com", false)]
    [InlineData("https://safe.org:8443/api\\..\\admin", true)]
    public async Task UrlPolicyAppliesToExplicitAndBareDestinations(string text, bool blocked)
    {
        var cfg = new UrlFilterConfig(["example.com", "192.0.2.0/24", "https://safe.org:8443/api", "[2001:db8::1]"],
            [" HTTPS:// "], AllowSubdomains: true, UrlBlockList: ["bad.example.com"]);
        var result = await Check("URL Filter", cfg, text);
        result.TripwireTriggered.ShouldBe(blocked);
        result.Info["blocked_reasons"]!.AsArray().Count.ShouldBe(result.Info["blocked"]!.AsArray().Count);
        if (!blocked && text != "nothing here")
        {
            result.Info["allowed"]!.AsArray().Count.ShouldBe(1);
        }
    }

    [Fact]
    public async Task UrlOverridesControlSchemeUserInfoPortsAndIpLiterals()
    {
        var cfg = new UrlFilterConfig(["example.com", "127.0.0.1"], ["https", "http"], false, BlockedSchemes: ["http"], BlockIpAddresses: true, AllowedPorts: [443]);
        var result = await Check("URL Filter", cfg, "http://example.com https://me@example.com https://127.0.0.1 https://example.com:42 https://sub.example.com");
        result.Info["blocked"]!.AsArray().Count.ShouldBe(4);
        result.Info["allowed"]!.AsArray().Single()!.ToString().ShouldBe("https://me@example.com");
    }

    [Theory]
    [InlineData("ordinary words", "strict", false)]
    [InlineData("sk-aB123456", "strict", true)]
    [InlineData("sk-aB123456", "balanced", false)]
    [InlineData("sk-ABc123456789", "balanced", true)]
    [InlineData("sk-ABc123456789", "permissive", false)]
    [InlineData("aB4cD5eF6gH7iJ8kL9mN0", "permissive", true)]
    [InlineData("https://example.com/abcdef1234", "balanced", false)]
    [InlineData("https://example.com/?key=sk%2Dabcdef123456789", "balanced", true)]
    [InlineData("ghp_A12b34C56d78ef901.json", "balanced", true)]
    [InlineData("files/sk%2DAAAABBBBCCCCDDDD.md", "balanced", true)]
    [InlineData("https://example.org/?a=AKIA1234567890ABCDEF", "balanced", true)]
    public async Task SecretSensitivityAndContainerExceptions(string text, string threshold, bool triggered) =>
        (await Check("Secret Keys", new SecretKeysConfig(threshold), text)).TripwireTriggered.ShouldBe(triggered);

    [Fact]
    public async Task CustomSecretRulesAreApplied()
    {
        var config = new SecretKeysConfig(CustomRegex: [@"ID\d+"], CustomPrefixes: ["ZZ-"], MinLength: 5);
        var result = await Check("Secret Keys", config, "ID7 ZZ-aa");
        result.Info["detected_secrets"]!.AsArray().Count.ShouldBe(2);
    }

    [Theory]
    [InlineData("EMAIL_ADDRESS", "mail＠examp\u200ble.com", true)]
    [InlineData("US_SSN", "123-45-6789", true)]
    [InlineData("PHONE_NUMBER", "+1 (415) 555-1212", true)]
    [InlineData("IP_ADDRESS", "2001:db8::1", true)]
    [InlineData("IP_ADDRESS", "256.256.256.256", false)]
    [InlineData("CREDIT_CARD", "4111 1111 1111 1111", true)]
    [InlineData("CREDIT_CARD", "4111-1111-1111-1112", false)]
    [InlineData("IBAN_CODE", "GB82 WEST 1234 5698 7654 32", true)]
    [InlineData("IBAN_CODE", "GB83 WEST 1234 5698 7654 32", false)]
    [InlineData("BIC_SWIFT", "DEUTDEFF", true)]
    [InlineData("CVV", "CVV: 123", true)]
    [InlineData("KR_RRN", "920315-1234567", true)]
    public async Task PiiCategoriesAndChecksums(string entity, string text, bool blocked)
    {
        var result = await Check("Contains PII", new PiiConfig([entity], Block: true), text);
        result.TripwireTriggered.ShouldBe(blocked);
    }

    [Fact]
    public async Task PiiEncodingAndOverlapsRoundTrip()
    {
        const string email = "foo@example.org";
        var bytes = Encoding.UTF8.GetBytes(email);
        var ctx = new GuardrailContext();
        var text = $"{email} {Convert.ToHexString(bytes)} {Convert.ToBase64String(bytes)} foo%40example.org";
        var result = await Check("Contains PII", new PiiConfig(["EMAIL_ADDRESS"], DetectEncodedPii: true), text, ctx);
        result.TripwireTriggered.ShouldBeFalse();
        result.CheckedText!.Count(c => c == '<').ShouldBe(4);
        ctx.Anonymizer.Unmask(result.CheckedText!).ShouldBe(text);
        var masked = ctx.Anonymizer.Mask("abcdef!", [new("FIRST", 0, 4), new("SECOND", 2, 4)]);
        masked.ShouldEndWith(">!");
        ctx.Anonymizer.Unmask(masked).ShouldBe("abcdef!");
        new PiiAnonymizer().Unmask(masked).ShouldBe(masked);
    }

    [Fact]
    public async Task CustomDetectorIsUsed()
    {
        var result = await Check("Contains PII", new PiiConfig(), "hidden", new(PiiDetector: new Detector()));
        result.CheckedText!.ShouldStartWith("<PERSON:");
    }

    private sealed class Detector : IPiiDetector
    {
        public IReadOnlyList<PiiMatch> Detect(string text, IReadOnlyList<string> entities) => [new("PERSON", 0, text.Length)];
    }
}

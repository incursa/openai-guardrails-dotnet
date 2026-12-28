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
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Incursa.OpenAI.Guardrails;

internal static class UrlFilter
{
    private const string Domain = @"(?:[\p{L}\d](?:[\p{L}\d-]{0,61}[\p{L}\d])?\.)+[\p{L}]{2,63}";
    private const string Host = @"(?:" + Domain + @"|(?:[0-9]{1,3}\.){3}[0-9]{1,3}|\[[\da-f:]+\])";
    private const string Scheme = @"[a-z][a-z\d+.-]*://|(?:data|javascript|vbscript|mailto):";
    private const string Adjacent = @"[,;)(](?:" + Scheme + "|" + Host + ")";
    private static readonly Regex Candidate = TextChecks.Pattern(
        @"(?<![\p{L}\d])(?:(?:" + Scheme + @")(?:\[[^\]\s]+\])?|" + Host + @"(?=[:/?#\\]|\b|$))" +
        @"(?:(?!" + Adjacent + @")[^\s<>""{}|^\x60\[\]])*",
        RegexOptions.IgnoreCase);

    private static readonly Regex Explicit = TextChecks.Pattern("^(?:" + Scheme + ")", RegexOptions.IgnoreCase);
    private static readonly Regex Port = TextChecks.Pattern(@":\d+$");
    private static readonly char[] Controls = ['\t', '\n', '\r'];

    internal static GuardrailCheck Bind(UrlFilterConfig config)
    {
        var schemes = Normalize(config.AllowedSchemes ?? ["https"]);
        var denied = Normalize(config.BlockedSchemes ?? []);
        Wire.Require(schemes.Count > 0 && config.AllowedPorts?.Any(x => x is < 1 or > 65535) != true, "Invalid URL schemes or ports.");
        var allow = (config.UrlAllowList ?? []).Select(ParseRule).ToArray();
        var block = (config.UrlBlockList ?? []).Select(ParseRule).ToArray();
        return (_, text, token) =>
        {
            var detected = Extract(text).Distinct(StringComparer.Ordinal).ToArray();
            var allowed = new List<string>();
            var blocked = new List<string>();
            var reasons = new List<string>();
            foreach (var value in detected)
            {
                token.ThrowIfCancellationRequested();
                var reason = Reject(value);
                if (reason == null)
                {
                    allowed.Add(value);
                }
                else
                {
                    blocked.Add(value);
                    reasons.Add($"{value}: {reason}");
                }
            }

            return Task.FromResult(new GuardrailResult(blocked.Count > 0, new JsonObject
            {
                ["detected"] = Wire.Node(detected),
                ["allowed"] = Wire.Node(allowed),
                ["blocked"] = Wire.Node(blocked),
                ["blocked_reasons"] = Wire.Node(reasons),
                ["config"] = Wire.Node(config),
            }));
        };

        string? Reject(string value)
        {
            if (value.IndexOfAny(Controls) >= 0)
            {
                return "Ambiguous URL containing ASCII control characters";
            }

            var explicitScheme = Explicit.IsMatch(value);
            var scheme = explicitScheme ? value[..value.IndexOf(':')].ToLowerInvariant() : "http";
            if (explicitScheme && (!schemes.Contains(scheme) || denied.Contains(scheme)))
            {
                return $"Blocked scheme: {scheme}";
            }

            if (scheme is "javascript" or "data" or "vbscript" or "mailto")
            {
                return null;
            }

            var address = explicitScheme ? value : "http://" + value;
            var end = address.IndexOfAny(['?', '#']);
            var path = end < 0 ? address : address[..end];
            var suffix = address[path.Length..];
            var browser = path.Replace('\\', '/') + suffix;
            if (browser != address)
            {
                // Protect literal separators from System.Uri's browser-style path normalization.
                var original = path.Replace("\\", "%5C", StringComparison.Ordinal) + suffix;
                var rejection = Validate(original, explicitScheme);
                if (rejection != null)
                {
                    return rejection;
                }
            }

            return Validate(browser, explicitScheme);
        }

        string? Validate(string address, bool explicitScheme)
        {
            if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) || uri.Host.Length == 0)
            {
                return "Invalid URL format";
            }

            if (config.BlockUserinfo && uri.UserInfo.Length != 0)
            {
                return "Contains userinfo (potential credential injection)";
            }

            if (config.BlockIpAddresses && IPAddress.TryParse(uri.IdnHost, out _))
            {
                return "Blocked IP address";
            }

            if (config.AllowedPorts != null && !config.AllowedPorts.Contains(uri.Port))
            {
                return "Blocked port";
            }

            bool Matches(Rule rule) => rule.Matches(uri, explicitScheme, config.AllowSubdomains);
            if (block.Any(Matches))
            {
                return "In block list";
            }

            var traversal = address.Split('?', '#')[0].Split('/', '\\').Any(segment => Uri.UnescapeDataString(segment) is "." or "..");
            return allow.Any(r => Matches(r) && (!traversal || r.Address.AbsolutePath == "/" || r.Network != null)) ? null : "Not in allow list";
        }
    }

    private static IEnumerable<string> Extract(string text)
    {
        // Retain split schemes and authorities as ambiguous, even if joining them would yield an allowed host.
        if (text.IndexOfAny(Controls) >= 0)
        {
            foreach (var part in text.Split([' ', '"', '<', '>'], StringSplitOptions.RemoveEmptyEntries))
            {
                var trimmed = part.Trim(Controls);
                if (trimmed.IndexOfAny(Controls) >= 0 && Candidate.IsMatch(string.Concat(trimmed.Split(Controls))))
                {
                    yield return trimmed;
                }
            }
        }

        foreach (Match match in Candidate.Matches(text))
        {
            var value = match.Value.TrimEnd('.', ',', ';', '!', '?', ')', '\'');
            if (!value.EndsWith(']') || !value.Contains('[', StringComparison.Ordinal))
            {
                value = value.TrimEnd(']');
            }

            yield return value;
        }
    }

    private static HashSet<string> Normalize(IEnumerable<string> schemes)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in schemes)
        {
            var scheme = entry?.Trim().TrimEnd('/', ':') ?? string.Empty;
            if (scheme.Length > 0)
            {
                Wire.Require(Uri.CheckSchemeName(scheme), "Invalid URL scheme.");
                result.Add(scheme);
            }
        }

        return result;
    }

    private static Rule ParseRule(string entry)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(entry);
        var value = entry.Trim().TrimStart('/').Replace('\\', '/');
        var explicitScheme = Explicit.IsMatch(value);
        var uri = new Uri(explicitScheme ? value : "http://" + value, UriKind.Absolute);
        Wire.Require(uri.Host.Length > 0 && uri.UserInfo.Length == 0, "Expected a destination without credentials.");
        var authority = value[(explicitScheme ? value.IndexOf("://", StringComparison.Ordinal) + 3 : 0)..].Split('/', '?', '#')[0];
        IPNetwork? network = null;
        if (IPAddress.TryParse(uri.IdnHost, out var ip) && int.TryParse(uri.AbsolutePath.AsSpan(1), out var bits) &&
            bits >= 0 && bits <= ip.GetAddressBytes().Length * 8)
        {
            var bytes = ip.GetAddressBytes();
            for (var i = bits; i < bytes.Length * 8; i++)
            {
                bytes[i / 8] &= (byte)~(128 >> (i % 8));
            }

            network = new IPNetwork(new IPAddress(bytes), bits);
        }

        return new(uri, explicitScheme, Port.IsMatch(authority), network);
    }

    private sealed record Rule(Uri Address, bool ExplicitScheme, bool ExplicitPort, IPNetwork? Network)
    {
        internal bool Matches(Uri uri, bool explicitScheme, bool subdomains)
        {
            if ((ExplicitScheme && explicitScheme && Address.Scheme != uri.Scheme) || (ExplicitPort && Address.Port != uri.Port))
            {
                return false;
            }

            if (Network is { } network)
            {
                return IPAddress.TryParse(uri.IdnHost, out var ip) && network.Contains(ip);
            }

            var host = DomainName(uri);
            var target = DomainName(Address);
            var path = Address.AbsolutePath.TrimEnd('/');
            return (host == target || (subdomains && !IPAddress.TryParse(target, out _) && host.EndsWith("." + target, StringComparison.Ordinal))) &&
                (path.Length == 0 || uri.AbsolutePath == path || uri.AbsolutePath.StartsWith(path + "/", StringComparison.Ordinal)) &&
                (Address.Query.Length == 0 || uri.Query == Address.Query) &&
                (Address.Fragment.Length == 0 || uri.Fragment == Address.Fragment);
        }

        private static string DomainName(Uri uri) =>
            uri.IdnHost.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? uri.IdnHost[4..] : uri.IdnHost;
    }
}

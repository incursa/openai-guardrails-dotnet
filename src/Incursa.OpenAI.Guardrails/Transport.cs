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

using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Incursa.OpenAI.Guardrails;

/// <summary>OpenAI JSON and streaming operations. Endpoint names are relative to the API root.</summary>
public interface IGuardrailsOpenAITransport
{
    /// <summary>Submits one JSON request.</summary>
    Task<JsonObject> SendAsync(string endpoint, JsonObject request, CancellationToken cancellationToken = default);

    /// <summary>Yields JSON event payloads until the stream terminates.</summary>
    IAsyncEnumerable<JsonObject> StreamAsync(string endpoint, JsonObject request, CancellationToken cancellationToken = default);
}

/// <summary>Optional retrieval service for grounding beyond hosted file search.</summary>
public interface IKnowledgeSource
{
    /// <summary>Returns passages relevant to a candidate response.</summary>
    Task<IReadOnlyList<string>> SearchAsync(string knowledgeSource, string query, CancellationToken cancellationToken = default);
}

/// <summary>Determines whether the destination supports the OpenAI safety identifier.</summary>
public static class SafetyIdentifier
{
    /// <summary>Recognizes official HTTPS API hosts only.</summary>
    public static bool IsSupported(Uri endpoint) =>
        endpoint.Scheme == Uri.UriSchemeHttps &&
        (endpoint.Host == "api.openai.com" || endpoint.Host.EndsWith(".api.openai.com", StringComparison.OrdinalIgnoreCase));
}

/// <summary>HTTP implementation using a caller-owned client and per-request authentication.</summary>
public sealed class HttpOpenAITransport : IGuardrailsOpenAITransport
{
    private readonly HttpClient client;
    private readonly Uri root;
    private readonly AuthenticationHeaderValue authorization;
    private readonly string? organization;
    private readonly string? project;
    private readonly string? safetyIdentifier;

    /// <summary>Initializes a new instance of the <see cref="HttpOpenAITransport"/> class. Sets the API root, credentials, optional tenancy headers and safety tag.</summary>
    public HttpOpenAITransport(
        HttpClient client,
        string apiKey,
        Uri? baseUrl = null,
        string? organization = null,
        string? project = null,
        string? safetyIdentifier = "openai-guardrails-dotnet")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(apiKey);
        this.client = client;
        root = new Uri((baseUrl ?? client.BaseAddress ?? new Uri("https://api.openai.com/v1/")).AbsoluteUri.TrimEnd('/') + "/");
        authorization = new("Bearer", apiKey);
        this.organization = organization;
        this.project = project;
        this.safetyIdentifier = safetyIdentifier;
    }

    /// <inheritdoc/>
    public async Task<JsonObject> SendAsync(string endpoint, JsonObject request, CancellationToken cancellationToken = default)
    {
        using var message = Create(endpoint, request);
        using var response = await client.SendAsync(message, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonObject>(cancellationToken).ConfigureAwait(false)
            ?? throw new JsonException("Empty API response.");
    }

    /// <inheritdoc/>
    public async IAsyncEnumerable<JsonObject> StreamAsync(
        string endpoint,
        JsonObject request,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        using var message = Create(endpoint, request);
        using var response = await client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false));
        var data = new StringBuilder();
        while (true)
        {
            var line = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false);
            if (string.IsNullOrEmpty(line))
            {
                if (data.Length > 0)
                {
                    var payload = data.ToString();
                    data.Clear();
                    if (payload.Trim() == "[DONE]")
                    {
                        yield break;
                    }

                    yield return JsonNode.Parse(payload)?.AsObject() ?? throw new JsonException("Invalid event.");
                }

                if (line == null)
                {
                    yield break;
                }
            }
            else if (line.StartsWith("data:", StringComparison.Ordinal))
            {
                data.AppendLine(line[5..].TrimStart());
            }
        }
    }

    private HttpRequestMessage Create(string endpoint, JsonObject request)
    {
        if (endpoint is not ("chat/completions" or "moderations" or "responses"))
        {
            throw new ArgumentException("Unsupported endpoint.", nameof(endpoint));
        }

        var payload = (JsonObject)request.DeepClone();
        if (!SafetyIdentifier.IsSupported(root) || endpoint == "moderations")
        {
            payload.Remove("safety_identifier");
        }
        else if (safetyIdentifier != null)
        {
            payload["safety_identifier"] ??= safetyIdentifier;
        }

        var message = new HttpRequestMessage(HttpMethod.Post, new Uri(root, endpoint)) { Content = JsonContent.Create(payload) };
        message.Headers.Authorization = authorization;
        if (organization != null)
        {
            message.Headers.Add("OpenAI-Organization", organization);
        }

        if (project != null)
        {
            message.Headers.Add("OpenAI-Project", project);
        }

        return message;
    }
}

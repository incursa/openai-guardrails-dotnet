# Incursa.OpenAI.Guardrails

A .NET 8 and .NET 10 library for screening text and tool activity in OpenAI Chat Completions and Responses requests. Local checks work without credentials. Model-based checks use a caller-supplied transport.

## Install and build

Install the package from NuGet.org once published.

```sh
dotnet add package Incursa.OpenAI.Guardrails
```

To build from source, use the .NET 10 SDK and install both the .NET 8 and .NET 10 runtimes to run the test suite. From the repository root, build a local NuGet package.

```sh
dotnet build -c Release
dotnet test -c Release
dotnet pack src/Incursa.OpenAI.Guardrails -c Release -o nupkgs
```

From a consuming project, point the package source at the resulting directory.

```sh
dotnet add package Incursa.OpenAI.Guardrails --version 0.1.0 --source /absolute/path/to/nupkgs
```

## Check text locally

```csharp
using Incursa.OpenAI.Guardrails;
using System.Text.Json.Nodes;

var terms = GuardrailConfig.Create("Keyword Filter", new KeywordsConfig(["internal only"]));
var stage = new StageConfig([terms]);
var runtime = new GuardrailRuntime(new PipelineConfig(Input: stage));

var checks = await runtime.CheckPlainTextAsync("INTERNAL ONLY.", suppressTripwire: true);
Console.WriteLine(checks.Single().TripwireTriggered); // True
```

A `GuardrailRegistry` maps each name to a specification and its configuration type. A `GuardrailBundle` binds a stage to validated checks. Reuse the compiled `GuardrailRuntime` across requests. A `GuardrailContext` carries request-local history, services, and the reversible PII map. Checks in a stage run concurrently and return results in configuration order.

## Pipeline configuration

Save the following as `pipeline.json`. The version defaults to 1. Supply one or more of `pre_flight`, `input`, and `output`. Each stage requires a `guardrails` array. Every entry requires a case-sensitive `name` and a `config` object. Optional stage settings default to `concurrency` 10 and `suppress_tripwire` false.

```json
{
  "version": 1,
  "pre_flight": {
    "guardrails": [
      { "name": "Contains PII", "config": {
        "entities": ["EMAIL_ADDRESS", "US_SSN"], "detect_encoded_pii": true
      } }
    ]
  },
  "input": {
    "version": 1,
    "config": { "concurrency": 4, "suppress_tripwire": false },
    "guardrails": [
      { "name": "Keyword Filter", "config": { "keywords": ["internal only"] } },
      { "name": "URL Filter", "config": {
        "url_allow_list": ["example.org", "docs.example.com/api"],
        "allowed_schemes": ["https"]
      } }
    ]
  },
  "output": {
    "guardrails": [
      { "name": "Moderation", "config": { "categories": ["hate", "violence"] } },
      { "name": "Contains PII", "config": { "entities": ["US_SSN"], "block": true } }
    ]
  }
}
```

Use `GuardrailRuntime.Parse(json)` for serialized text and `GuardrailRuntime.FromFile(path)` for a local file. For standalone stage JSON use `GuardrailBundle.Parse` or `GuardrailBundle.FromFile`. Invalid pipelines raise `GuardrailConfigurationException` during binding.

By default, a violation raises `GuardrailTripwireTriggeredException`. Inspect its `Result` for the check and stage. Suppressing tripwires lets processing continue even after a violation. Execution failures raise `GuardrailExecutionException` by default. Select `GuardrailErrorPolicy.Report` or pass `raiseGuardrailErrors: false` to `CheckPlainTextAsync` to receive failed checks with `ExecutionFailed` set. **Report mode can let unchecked content through.** Cancellation always propagates.

## Built-in text checks

| Registered name | Settings and behavior |
| --- | --- |
| Keyword Filter, Keywords | Required `keywords` list. Ignores case and trailing sentence punctuation. Matches whole words and records distinct spellings in `matched`. |
| URL Filter | `url_allow_list` defaults to empty. Accepts domains, URL paths, IPs and CIDR. Explicit schemes default to HTTPS. `block_userinfo` defaults to true and `allow_subdomains` to false. Optional `url_block_list`, `blocked_schemes`, `block_ip_addresses` and `allowed_ports` restrict admission further. |
| Secret Keys | `threshold` is `strict`, `balanced` (default) or `permissive`. Combines prefix, character diversity and entropy tests with optional `custom_regex`, `custom_prefixes` and `min_length`. |
| Contains PII | Select `entities` from `RegexPiiDetector.Entities`. Defaults exclude PERSON and NRP. `block` and `detect_encoded_pii` default to false. Encoded inspection covers percent escapes, hex and Base64 with a 10,000-byte decoded candidate limit. Oversize candidates trigger even in masking mode. |
| Moderation | Checks all supported categories by default. Set `categories` to restrict them. Model defaults to `omni-moderation-latest`. |
| Jailbreak | Evaluates manipulation attempts, excluding system and developer messages from history. |
| Prompt Injection Detection | Compares tool actions and results after the latest user message to recent user intent. Skips the model if no action or user goal exists. |
| Off Topic Prompts, Topical Alignment | Requires `system_prompt_details` describing permitted topics. |
| NSFW Text | Checks for unsafe or inappropriate content. |
| Competitors | Requires `keywords` with competitor names. Uses literal matching by default. Supply `model` to opt into a model decision. |
| Hallucination Detection | Requires a `knowledge_source` vector store ID beginning with `vs_`. Uses Responses file search or an injected `IKnowledgeSource`. |
| Custom Prompt Check | Requires `system_prompt_details` defining the criteria for flagging text. |

Model judges require `model`. They trigger when `flagged` is true and `confidence` meets or exceeds `confidence_threshold` (default 0.7). Use `include_reasoning` (default false) for explanations. History-aware checks default to `max_turns` 10. Set it to 1 for current-turn text. Prompt injection counts user requests and retains subsequent actions. Results include token usage when returned by the provider.

## Guarded API calls

```csharp
var pipeline = GuardrailRuntime.FromFile("pipeline.json");
using var http = new HttpClient();
var key = Environment.GetEnvironmentVariable("OPENAI_API_KEY")
    ?? throw new InvalidOperationException("Provide an API key.");
var transport = new HttpOpenAITransport(http, key);
var client = new GuardrailsOpenAIClient(pipeline, transport);

var chat = await client.Chat.CreateAsync(new JsonObject
{
    ["model"] = "gpt-4.1-mini",
    ["messages"] = new JsonArray(new JsonObject
    {
        ["role"] = "user", ["content"] = "Reply to me at me@example.org."
    })
});
Console.WriteLine(Conversation.OutputText(chat.Response));

var request = new JsonObject { ["model"] = "gpt-4.1-mini", ["input"] = "Hello" };
var result = await client.Responses.CreateAsync(request);
Console.WriteLine(result.GuardrailResults.Output.Count);
```

Both resources copy the payload. They run pre-flight on the latest user text, apply masking, check the prepared input, dispatch the request, check model output, then restore issued placeholders in returned text. Earlier messages remain in the supplied history. Protect them before submitting sensitive conversations. Output checks see masked echoes before restoration. Use `block: true` for output PII enforcement. Standalone stage calls expose `CheckedText` without modifying caller data.

Treat diagnostic fields as sensitive. They may contain original PII, matched secrets, tool arguments, or model reasoning. Avoid sending them to logs. A model check in the same pre-flight stage as masking can see the unmasked input. Place such checks in `input` to evaluate masked text.

Reuse the caller-owned `HttpClient` in production. `HttpOpenAITransport` accepts an optional API root, organization, project and safety identifier. It sends the identifier only to supported OpenAI HTTPS endpoints. Supply an `IGuardrailsOpenAITransport` for custom routing or tests.

### Streaming

```csharp
await foreach (var item in client.Responses.CreateStreamingAsync(request, checkInterval: 10))
{
    if (item.IsFinal)
    {
        Console.WriteLine(item.Text);
    }
}
```

`Chat.CreateStreamingAsync` accepts the Chat request shape. Both resources buffer batches of provider events (default 100) and check accumulated output before releasing each batch. The last batch receives a final check. `Event` contains the original provider JSON, which may contain partial placeholders. `Text` is the restored cumulative text for the batch. The final summary has a null event. Consume the stream through completion. A later violation cannot retract earlier batches. Wait for the final summary before displaying sensitive output or executing tool calls.

## Custom checks

```csharp
var registry = GuardrailRegistry.Default;
registry.Register(GuardrailSpec.Create<LengthLimit>(
    "Length limit", "Limit input length.", new("local"),
    settings => (_, text, _) => Task.FromResult(
        new GuardrailResult(text.Length > settings.Maximum, new JsonObject()))));
var custom = GuardrailConfig.Create("Length limit", new LengthLimit(500));
var limited = new GuardrailRuntime(new PipelineConfig(Input: new([custom])), registry);
await limited.CheckPlainTextAsync("short");

public sealed record LengthLimit(int Maximum);
```

Each access to `Default` returns an independent catalog. Use `List()` and `Get(name)` to inspect metadata. A check factory can validate settings and prepare reusable state. Implement `IPiiDetector` for application-specific recognition, returning UTF-16 offsets.

## Evaluate a stage

Create `samples.jsonl` with a unique string ID, text or a JSON-encoded conversation in `data`, and boolean labels.

```jsonl
{"id":"1","data":"internal only","expected_triggers":{"Keyword Filter":true}}
{"id":"2","data":"Hello","expected_triggers":{"Keyword Filter":false}}
```

```csharp
var samples = EvaluationDataset.Load("samples.jsonl");
var evaluator = new GuardrailEvaluator(new GuardrailBundle(stage));
var report = await evaluator.EvaluateAsync(samples, multiTurn: true, concurrency: 4);
await File.WriteAllTextAsync("report.json", report.ToJson());
```

Supply `new GuardrailContext(transport)` as the second argument for API checks. Multi-turn evaluation runs history-aware checks through successive conversation prefixes until their first trigger. Local checks use the latest user text. Missing labels count as false. Reports include per-check and overall confusion counts, precision, recall, F1, accuracy and p50/p95/p99 latencies in milliseconds. Failed checks abort scoring.

See the [upstream baseline](https://github.com/incursa/openai-guardrails-dotnet/blob/main/docs/upstream-baseline.md) for provenance, differences and release checks. Distributed under [Apache 2.0](https://github.com/incursa/openai-guardrails-dotnet/blob/main/LICENSE) with [upstream notices](https://github.com/incursa/openai-guardrails-dotnet/blob/main/NOTICE.md).

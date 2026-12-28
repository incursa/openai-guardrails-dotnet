# Upstream baseline and provenance

This translation uses the local checkouts pinned below. Both carry the MIT license and copyright (c) 2025 OpenAI. [NOTICE.md](../NOTICE.md) reproduces the license. Recheck default settings, prompt resources, wire keys and regression fixtures when changing either pin.

| Upstream | Commit | Commit date (UTC) | Version and Git description |
| --- | --- | --- | --- |
| [openai/openai-guardrails-python](https://github.com/openai/openai-guardrails-python/tree/d4813cc3a243ee01be3f751a762e5e055555ef5b) | `d4813cc3a243ee01be3f751a762e5e055555ef5b` | 2026-12-26 20:55:48 +0000 | Package 0.3.6, `v0.3.6-24-gd4813cc` |
| [openai/openai-guardrails-js](https://github.com/openai/openai-guardrails-js/tree/159c7cf07ec4bb7468251b26ae0d559aefaaa9f9) | `159c7cf07ec4bb7468251b26ae0d559aefaaa9f9` | 2026-12-23 22:32:00 +0000 | Package 0.4.0, tag `v0.4.0` |

## Feature parity matrix

| Area | Python and TypeScript baseline | .NET coverage |
| --- | --- | --- |
| Registry and configuration | Named checks, metadata, versioned stages, standalone bundles | Typed records, strict JSON binding, isolated default catalogs, custom factories and explicit file loaders |
| Runtime | Concurrent text checks, execution failures and tripwires | Bounded stage concurrency, declaration-order results, cancellation, throwing and reporting policies |
| Keyword Filter and Competitors | Literal terms with punctuation handling | Conditional Unicode word boundaries, case-insensitive distinct hits, Keywords alias, optional model-based competitor analysis |
| URL Filter | Scheme policy, userinfo, host, subdomain, path, query, fragment, port and IP rules | Regex extraction, System.Uri validation, IPNetwork CIDR matching, control and dot-segment rejection. Adds explicit deny lists and IP and port controls |
| Secret Keys | Threshold presets, prefixes, entropy, custom regex, file and URL exceptions | Python preset values, .NET regular expressions with timeouts and checks for embedded provider keys. Adds length and prefix settings |
| Contains PII | Python language recognizers and TypeScript pattern recognition, masking and encoded limits | Pattern coverage for all listed labels, Luhn and IBAN checks, Unicode normalization, reversible masking, injectable detector, 10,000-byte candidate limit |
| Moderation | Category selection on the moderation endpoint | Category details and flagged subset with configurable model |
| Jailbreak, NSFW Text, Off Topic Prompts, Custom Prompt Check | Structured model decisions with optional explanations | Chat Completions JSON schemas, role-aware context, thresholds, usage and Topical Alignment alias |
| Prompt Injection Detection | Recent user intent and subsequent calls and results | Responses structured decision for normalized tool actions, skipping histories without actionable context |
| Hallucination Detection | Vector store grounding | Responses file search or injected passage retrieval |
| Chat Completions and Responses | Stage-based wrappers, history, streaming and result groups | Async JSON resources, text and refusal extraction, tool events, periodic and final checks, restored text and request-local state |
| Evaluation | Labeled JSONL, conversation prefixes, confusion matrix and timings | Bounded asynchronous evaluation, first trigger by configured check, per-check and micro-averaged metrics, nearest-rank latency percentiles and JSON reports |

## Intentional adaptations

- The library targets .NET 8 and .NET 10. The runtime uses the platform HTTP and JSON APIs. Consumers own the HTTP client. The request and response surfaces retain JSON fields without tying the library to a particular SDK release.
- The default execution policy throws on guardrail failures. Reporting errors and suppressing tripwires are independent options. Violations take precedence over execution errors when both are present. As in Python, oversized encoded PII produces a blocking result marked as an execution failure.
- The wrappers await input checks before sending the primary API request. Pre-flight replacements are visible to input and output checks. Masking targets the latest user turn. Text parts are combined for detection, and a rewritten multipart message places the replacement in the first text part while retaining non-text items. Request-specific placeholders allow exact restoration. Restored text may contain the user's original sensitive information.
- Streaming checks inspect batches before release and return an explicit final summary. A check at the last batch boundary also serves as the final check. The raw events stay intact. Conflicting snapshots and deltas are both inspected.
- Embedded instructions derive from the Python prompts with role guidance from TypeScript and a provider-neutral jailbreak example. The model receives structured data through the appropriate Chat or Responses format. Decisions require a boolean flag and numeric confidence in the inclusive range 0 to 1.
- As of Python `d4813cc`, multi-turn evaluation supplies the current turn to single-turn judges, including call arguments and function outputs. The evaluator accepts `expected_triggers` and `expectedTriggers`, rejects duplicate sample IDs and omits raw text from reports. Limits follow the TypeScript work budgets of 16 MiB per dataset, 256 KiB per row, 10,000 samples, 128 normalized turns, 10,000 check invocations and 64 MiB of estimated work.

## Caveats and checks before publishing

- Run live integration tests with the selected models, organization settings, hosted file search and provider streaming variants. Local tests use mocked JSON, SSE and retrieval services. Confirm model permissions, structured output support, billing and retention requirements for the deployment.
- Validate PII accuracy on domain-specific and multilingual fixtures. The built-in recognizers follow the TypeScript pattern approach, including its default exclusion of PERSON and NRP. They cannot reproduce the Python language models' contextual recognition. Names, addresses, national identifiers and folded or mixed encodings can produce false positives or misses.
- Extend differential testing against the upstream URL and secret corpora before claiming identical extraction. Token boundaries, adjacent punctuation, nested queries, normalization, malformed inputs and regex dialects can change findings and their order. The URL check performs no DNS resolution or redirect inspection.
- Supply full conversation history when it matters. The wrappers do not retrieve earlier turns from server-side conversation or previous-response IDs. Checks cover text and function actions. Images and audio pass through without classification. Alternate choices share one output check context.
- The evaluation core excludes the upstream command-line programs, visual dashboards, benchmark runners and vector-store provisioning tools. Use existing deployment tooling for those operations.
- Review package identity and release version, notices, XML documentation, credential handling, diagnostic redaction and the test matrix before distribution.

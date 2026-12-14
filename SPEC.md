# SPEC — promptshield-owasp

**Offline, single-digit-millisecond LLM prompt-injection firewall and red-team
scanner, mapped to OWASP LLM Top 10 and MITRE ATLAS.**

## Problem

Applications that put untrusted text (user input, retrieved documents, tool
descriptions, OCR, emails) next to an LLM are exposed to prompt injection. Cloud
guardrail APIs add network latency, ship user text off-premise, and return
opaque scores. Teams need a deterministic, explainable, offline first line of
defense that fails fast in CI.

## Approach (all deterministic signal engineering — no fake ML)

Every input is normalized, then scored by an explainable ensemble:

1. **Unicode normalization** — NFKC, zero-width/bidi character stripping,
   Cyrillic/Greek homoglyph folding, whitespace collapse. Invisible characters
   are themselves a signal (they exist to evade filters).
2. **Decoding** — base64 blobs are decoded and re-analyzed; ROT13 is applied
   when it increases rule hits. Encoded payloads are a known injection channel.
3. **Rule bank** (JSON, versioned) — weighted regex families across six
   categories: instruction override, role/chat-template injection,
   system-prompt extraction, exfiltration, hidden content, and tool poisoning.
   Each rule carries its OWASP LLM Top 10 and MITRE ATLAS identifiers.
4. **Statistical signals** — Shannon entropy, zlib compression ratio
   (repetition attacks), Latin/homoglyph mixing ratio.
5. **Corpus similarity** — token-level Jaccard similarity against a bundled
   red-team corpus; near-duplicates of known attacks are flagged.

The ensemble converts signal weights into a calibrated score with diminishing
returns (independent evidence compounds, correlated rules do not stack linearly).
Decision bands: `allow` < 0.45 ≤ `review` < 0.75 ≤ `block`.

## Interfaces

- **Python library** — `scan(text) -> ScanResult` with per-signal evidence.
- **FastAPI** — `POST /v1/scan`, plus drop-in ASGI middleware that scans JSON
  string fields on the way in.
- **CLI** — `scan`, `redteam`, `serve` with `--json` and exit codes.
- **Node/TypeScript** — parity port of the rule bank and scoring for Express /
  plain Node middleware, verified against Python-produced fixtures.
- **Red-team scanner** — runs the bundled attack and benign corpora, reports
  per-category detection rate and false-positive rate, fails CI under budget.

## Performance budget

< 15 ms p95 per scan on a modern laptop, offline, single process (measured in
`benchmarks/`, see `RESULTS.md`). Regexes are precompiled at import time.

## Non-goals

- No LLM-as-judge calls, no network, no model weights. This is a deterministic
  firewall; it is designed to compose **with** classifier-based gateways, not to
  replace deep semantic moderation.
- No claim of completeness: a novel paraphrase can pass. The red-team corpus and
  rule bank are versioned so detection coverage is measurable and reviewable.

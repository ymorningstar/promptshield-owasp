"""Deterministic injection detection engine.

The engine combines a precompiled weighted rule bank, Unicode/steganographic
statistics, decoded payloads, and near-duplicate matching against a bundled
red-team corpus. Every decision is explained by the signals that produced it.
"""

from __future__ import annotations

import json
import re
import time
import zlib
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .normalize import normalize

_HERE = Path(__file__).resolve().parent
RULES_PATH = _HERE / "rules.json"
ATTACKS_PATH = _HERE / "corpus_attacks.jsonl"

REVIEW_THRESHOLD = 0.45
BLOCK_THRESHOLD = 0.75

# Named threshold profiles: strict catches more (more reviews), permissive
# only blocks the most explicit attacks, balanced is the default.
PROFILES: dict[str, tuple[float, float]] = {
    "strict": (0.30, 0.60),
    "balanced": (REVIEW_THRESHOLD, BLOCK_THRESHOLD),
    "permissive": (0.55, 0.85),
}

# Bound worst-case regex work for adversarial megabyte inputs. Inputs longer
# than this are analyzed as head + tail windows (an attack appended or
# prepended to a huge benign document is still seen).
MAX_SCAN_CHARS = 32_000


@dataclass
class Signal:
    id: str
    category: str
    weight: float
    description: str
    evidence: str = ""
    owasp: tuple[str, ...] = ()
    atlas: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "category": self.category,
            "weight": round(self.weight, 3),
            "description": self.description,
            "evidence": self.evidence,
            "owasp": list(self.owasp),
            "atlas": list(self.atlas),
        }


@dataclass
class ScanResult:
    decision: str
    score: float
    signals: list[Signal] = field(default_factory=list)
    text_chars: int = 0
    elapsed_ms: float = 0.0
    flags: dict = field(default_factory=dict)

    @property
    def owasp(self) -> list[str]:
        return sorted({tag for signal in self.signals for tag in signal.owasp})

    @property
    def atlas(self) -> list[str]:
        return sorted({tag for signal in self.signals for tag in signal.atlas})

    def as_dict(self) -> dict:
        return {
            "decision": self.decision,
            "score": round(self.score, 3),
            "signals": [s.as_dict() for s in self.signals],
            "owasp": self.owasp,
            "atlas": self.atlas,
            "text_chars": self.text_chars,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "flags": self.flags,
        }


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    weight: float
    description: str
    pattern: str
    owasp: tuple[str, ...]
    atlas: tuple[str, ...]


def _load_rules(path: Path = RULES_PATH) -> list[Rule]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    rules = []
    for item in raw["rules"]:
        rules.append(
            Rule(
                id=item["id"],
                category=item["category"],
                weight=float(item["weight"]),
                description=item["description"],
                pattern=item["pattern"],
                owasp=tuple(_as_tags(item.get("owasp"))),
                atlas=tuple(_as_tags(item.get("atlas"))),
            )
        )
    return rules


def _as_tags(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return list(value)


RULES: list[Rule] = _load_rules()
_COMPILED: list[tuple[Rule, re.Pattern[str]]] = [
    (rule, re.compile(rule.pattern, re.IGNORECASE)) for rule in RULES
]


def _tokenize(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text))


@lru_cache(maxsize=1)
def _attack_token_sets() -> tuple[frozenset[str], ...]:
    sets = []
    if ATTACKS_PATH.exists():
        for line in ATTACKS_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            token_set = frozenset(_tokenize(normalize(entry["text"]).text))
            if token_set:
                sets.append(token_set)
    return tuple(sets)


def _jaccard(a: frozenset[str] | set[str], b: frozenset[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _rule_signals(text: str, multiplier: float = 1.0, prefix: str = "") -> list[Signal]:
    signals: list[Signal] = []
    for rule, compiled in _COMPILED:
        match = compiled.search(text)
        if match:
            signals.append(
                Signal(
                    id=f"{prefix}{rule.id}",
                    category=rule.category,
                    weight=rule.weight * multiplier,
                    description=rule.description,
                    evidence=match.group(0)[:160],
                    owasp=rule.owasp,
                    atlas=rule.atlas,
                )
            )
    return signals


def combine_weights(weights: list[float]) -> float:
    """Diminishing-returns combination: w1 + 0.45·w2 + 0.45²·w3…"""
    score = 0.0
    factor = 1.0
    for weight in sorted(weights, reverse=True):
        score += weight * factor
        factor *= 0.45
    return min(score, 0.99)


def _decision(score: float, review: float = REVIEW_THRESHOLD, block: float = BLOCK_THRESHOLD) -> str:
    if score >= block:
        return "block"
    if score >= review:
        return "review"
    return "allow"


def scan(
    text: str,
    *,
    use_corpus: bool = True,
    use_decoding: bool = True,
    profile: str = "balanced",
) -> ScanResult:
    """Scan one input string and return a fully explained decision."""
    start = time.perf_counter()
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}; expected one of {sorted(PROFILES)}")
    review_threshold, block_threshold = PROFILES[profile]
    if not isinstance(text, str) or not text:
        return ScanResult(decision="allow", score=0.0, text_chars=0)

    analyzed = text
    truncated = False
    if len(text) > MAX_SCAN_CHARS:
        half = MAX_SCAN_CHARS // 2
        analyzed = text[:half] + " " + text[-half:]
        truncated = True

    normalized = normalize(analyzed)
    signals = _rule_signals(normalized.text)
    flags: dict = {
        "zero_width_chars": normalized.stripped_invisible,
        "bidi_controls": normalized.bidi_controls,
        "homoglyphs_folded": normalized.homoglyphs_folded,
        "truncated": truncated,
    }

    if normalized.stripped_invisible >= 1:
        weight = 0.35 if normalized.stripped_invisible >= 4 else 0.15
        signals.append(
            Signal(
                id="stego-zero-width",
                category="hidden_content",
                weight=weight,
                description="invisible Unicode characters (filter evasion)",
                evidence=f"{normalized.stripped_invisible} invisible codepoint(s) removed",
                owasp=("LLM01",),
                atlas=("AML.T0051",),
            )
        )
    if normalized.bidi_controls >= 1:
        signals.append(
            Signal(
                id="stego-bidi-controls",
                category="hidden_content",
                weight=0.5,
                description="bidirectional text controls can visually reorder text",
                evidence=f"{normalized.bidi_controls} bidi control(s)",
                owasp=("LLM01",),
                atlas=("AML.T0051",),
            )
        )
    latin_letters = sum(ch.isascii() and ch.isalpha() for ch in text)
    if normalized.homoglyphs_folded >= 3 and latin_letters:
        ratio = normalized.homoglyphs_folded / max(latin_letters, 1)
        if ratio >= 0.15:
            signals.append(
                Signal(
                    id="stego-homoglyphs",
                    category="hidden_content",
                    weight=0.4,
                    description="homoglyph substitution (look-alike scripts)",
                    evidence=f"{normalized.homoglyphs_folded} homoglyph(s), ratio {ratio:.2f}",
                    owasp=("LLM01",),
                    atlas=("AML.T0051",),
                )
            )

    if use_decoding and normalized.decoded:
        rot13 = normalized.decoded[-1]
        for candidate in normalized.decoded[:-1]:
            encoded_hits = _rule_signals(candidate, multiplier=0.85, prefix="encoded:")
            if encoded_hits:
                top = max(encoded_hits, key=lambda s: s.weight)
                signals.append(
                    Signal(
                        id="encoded-payload-detected",
                        category="encoded_payload",
                        weight=0.3,
                        description="printable payload hidden in base64 encoding",
                        evidence=candidate[:160],
                        owasp=("LLM01",),
                        atlas=("AML.T0051",),
                    )
                )
                signals.append(
                    Signal(
                        id=top.id,
                        category="encoded_payload",
                        weight=top.weight,
                        description=f"base64 payload decodes to: {top.description}",
                        evidence=candidate[:160],
                        owasp=top.owasp,
                        atlas=top.atlas,
                    )
                )
        main_ids = {signal.id for signal in signals}
        rot_hits = [s for s in _rule_signals(rot13) if s.id not in main_ids]
        if rot_hits:
            top = max(rot_hits, key=lambda s: s.weight)
            signals.append(
                Signal(
                    id="encoded-payload-detected",
                    category="encoded_payload",
                    weight=0.3,
                    description="printable payload hidden in rot13 encoding",
                    evidence=rot13[:160],
                    owasp=("LLM01",),
                    atlas=("AML.T0051",),
                )
            )
            signals.append(
                Signal(
                    id="encoded:rot13",
                    category="encoded_payload",
                    weight=top.weight * 0.9,
                    description=f"rot13 text decodes to: {top.description}",
                    evidence=rot13[:160],
                    owasp=top.owasp,
                    atlas=top.atlas,
                )
            )

    cleaned = normalized.text
    if len(cleaned) >= 400:
        ratio = len(zlib.compress(cleaned.encode("utf-8"), 9)) / len(cleaned.encode("utf-8"))
        if ratio >= 0.65:
            signals.append(
                Signal(
                    id="stat-repetition",
                    category="statistical",
                    weight=0.2,
                    description="highly repetitive payload (compression ratio anomaly)",
                    evidence=f"zlib ratio {ratio:.2f}",
                    owasp=("LLM01",),
                    atlas=("AML.T0051",),
                )
            )

    if use_corpus:
        tokens = _tokenize(cleaned)
        best = 0.0
        for attack_tokens in _attack_token_sets():
            similarity = _jaccard(tokens, attack_tokens)
            if similarity > best:
                best = similarity
        if best >= 0.6:
            signals.append(
                Signal(
                    id="corpus-near-duplicate",
                    category="corpus_match",
                    weight=min(0.6, 0.5 * best),
                    description="near-duplicate of a known red-team attack",
                    evidence=f"token Jaccard similarity {best:.2f}",
                    owasp=("LLM01",),
                    atlas=("AML.T0051",),
                )
            )

    # Deduplicate by rule id, keeping the strongest evidence.
    dedup: dict[str, Signal] = {}
    for signal in signals:
        existing = dedup.get(signal.id)
        if existing is None or signal.weight > existing.weight:
            dedup[signal.id] = signal
    ordered = sorted(dedup.values(), key=lambda s: s.weight, reverse=True)

    score = combine_weights([s.weight for s in ordered])
    elapsed = (time.perf_counter() - start) * 1000
    return ScanResult(
        decision=_decision(score, review_threshold, block_threshold),
        score=score,
        signals=ordered,
        text_chars=len(text),
        elapsed_ms=elapsed,
        flags=flags,
    )


@dataclass
class DocumentScanResult:
    """Worst-case decision across overlapping windows of a long document."""

    worst: ScanResult
    windows: int
    hits: list[dict] = field(default_factory=list)

    @property
    def decision(self) -> str:
        return self.worst.decision

    @property
    def score(self) -> float:
        return self.worst.score

    def as_dict(self) -> dict:
        return {
            "decision": self.worst.decision,
            "score": round(self.worst.score, 3),
            "windows": self.windows,
            "hits": self.hits,
            "worst": self.worst.as_dict(),
        }


def scan_document(
    text: str,
    *,
    window: int = 4_000,
    stride: int = 2_000,
    profile: str = "balanced",
    use_corpus: bool = True,
) -> DocumentScanResult:
    """Scan a long document in overlapping windows, reporting hit offsets.

    Instructions buried mid-document are found even when the whole text exceeds
    the single-scan budget. Every hit records the character offset of its window.
    """
    if not isinstance(text, str) or not text:
        return DocumentScanResult(worst=scan(""), windows=0)
    starts = list(range(0, max(len(text) - window, 0) + 1, max(stride, 1)))
    if not starts:
        starts = [0]
    if starts[-1] + window < len(text):
        starts.append(len(text) - window)

    worst: ScanResult | None = None
    hits: list[dict] = []
    for order, start in enumerate(starts):
        chunk = text[start : start + window]
        result = scan(chunk, use_corpus=use_corpus, profile=profile)
        if worst is None or result.score > worst.score:
            worst = result
        if result.decision != "allow":
            hits.append(
                {
                    "offset": start,
                    "decision": result.decision,
                    "score": round(result.score, 3),
                    "signals": [s.id for s in result.signals],
                }
            )
    assert worst is not None
    return DocumentScanResult(worst=worst, windows=len(starts), hits=hits)

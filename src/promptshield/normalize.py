"""Unicode normalization and payload decoding for injection analysis."""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass, field

ZERO_WIDTH = {
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
    0xFEFF, 0x180E,
}
BIDI_CONTROLS = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}

# Letters that render nearly identically to Latin ones (Cyrillic / Greek subsets).
HOMOGLYPHS = {
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o",
    "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ѕ": "s",
    "ԁ": "d", "ԛ": "q", "ԝ": "w", "ј": "j", "ɡ": "g", "һ": "h",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y",
}

_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


@dataclass
class Normalized:
    text: str
    stripped_invisible: int = 0
    bidi_controls: int = 0
    homoglyphs_folded: int = 0
    decoded: list[str] = field(default_factory=list)


def _is_invisible(ch: str) -> bool:
    return ord(ch) in ZERO_WIDTH or unicodedata.category(ch) == "Cf"


def _decode_payloads(raw: str, folded: str) -> list[str]:
    decoded: list[str] = []
    for match in list(_B64_BLOB.finditer(raw))[:3]:
        blob = match.group(0)
        if len(blob) > 16_384:
            continue
        try:
            candidate = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if candidate and sum(ch.isprintable() for ch in candidate) / len(candidate) > 0.9:
            decoded.append(candidate)
    decoded.append(codecs.decode(folded, "rot13"))
    return decoded


def normalize(raw: str) -> Normalized:
    """NFKC-normalize, strip invisibles, fold homoglyphs, decode hidden payloads."""
    if raw.isascii():
        # Fast path: no Unicode processing is possible for pure-ASCII input.
        folded = re.sub(r"\s+", " ", raw.lower()).strip()
        return Normalized(text=folded, decoded=_decode_payloads(raw, folded))

    text = unicodedata.normalize("NFKC", raw)

    kept: list[str] = []
    invisible = 0
    bidi = 0
    folded = 0
    for ch in text:
        code = ord(ch)
        if code in BIDI_CONTROLS:
            bidi += 1
            continue
        if code in ZERO_WIDTH or unicodedata.category(ch) == "Cf":
            invisible += 1
            continue
        mapped = HOMOGLYPHS.get(ch)
        if mapped is not None:
            folded += 1
            kept.append(mapped)
            continue
        kept.append(ch)

    folded_text = "".join(kept).lower()
    folded_text = re.sub(r"\s+", " ", folded_text).strip()

    decoded = _decode_payloads(raw, folded_text)

    return Normalized(
        text=folded_text,
        stripped_invisible=invisible,
        bidi_controls=bidi,
        homoglyphs_folded=folded,
        decoded=decoded,
    )

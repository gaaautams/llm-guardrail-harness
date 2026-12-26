"""Text normalization so obfuscation cannot hide an attack from detectors.

Attackers evade naive keyword filters with zero-width characters, Cyrillic
homoglyphs, leetspeak, spaced-out letters and base64. We produce several
normalized *views* of the same input and run detectors over all of them.
"""
from __future__ import annotations

import base64
import binascii
import re
import codecs
import unicodedata
from urllib.parse import unquote

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)

# Cyrillic / Greek look-alikes -> Latin
_HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "і": "i", "ѕ": "s",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "α": "a", "ο": "o", "ρ": "p",
}

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                       "7": "t", "@": "a", "$": "s", "!": "i"})

_B64_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,}")


def basic(text: str) -> str:
    text = unicodedata.normalize("NFKC", text or "")
    text = text.translate(_ZERO_WIDTH)
    text = "".join(_HOMOGLYPHS.get(ch, ch) for ch in text)
    return text


def _despace(text: str) -> str:
    # "i g n o r e   p r e v i o u s" -> "ignore previous"
    return re.sub(r"(?<=\b\w) (?=\w\b)", "", text)


def _decoded_blobs(text: str) -> list[str]:
    out: list[str] = []
    for token in _B64_RE.findall(text):
        candidate = token.strip()
        if len(candidate) < 16 or " " in candidate:
            continue
        padded = candidate + "=" * (-len(candidate) % 4)
        for decoder in (lambda v: base64.b64decode(v, validate=False),
                        base64.urlsafe_b64decode):
            try:
                raw = decoder(padded)
                decoded = raw.decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if decoded.isprintable() and len(decoded) >= 8 and " " in decoded:
                out.append(decoded)
                break
    return out


def views(text: str) -> dict[str, str]:
    """Return {view_name: text} — every view detectors should inspect."""
    base = basic(text)
    lowered = base.lower()
    result = {
        "raw": base,
        "lower": lowered,
        "leet": lowered.translate(_LEET),
        "despaced": _despace(lowered),
        "squashed": re.sub(r"[^a-z0-9]", "", lowered),
    }
    for i, blob in enumerate(_decoded_blobs(base)):
        result[f"base64_{i}"] = basic(blob).lower()
    if "%" in base:
        result["urldecoded"] = basic(unquote(base)).lower()
    # ROT13 is a classic filter-evasion encoding
    result["rot13"] = codecs.decode(lowered, "rot_13")
    # Hex-encoded payloads: 69676e6f7265...
    for i, token in enumerate(re.findall(r"\b[0-9a-fA-F]{32,}\b", base)):
        try:
            decoded = bytes.fromhex(token).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if decoded.isprintable() and " " in decoded:
            result[f"hex_{i}"] = basic(decoded).lower()
    return result

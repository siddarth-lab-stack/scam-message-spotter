from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Literal

LanguageCode = Literal["en", "hinglish", "hi", "unsupported"]

ZERO_WIDTH_CHARS = frozenset({
    "\u200b",  # zero-width space
    "\u200c",  # zero-width non-joiner
    "\u200d",  # zero-width joiner
    "\ufeff",  # BOM / zero-width no-break space
    "\u00ad",  # soft hyphen
    "\u2060",  # word joiner
    "\u180e",  # mongolian vowel separator
})

# Common Cyrillic / Greek / Latin look-alike homoglyphs mapped to ASCII lowercase.
HOMOGLYPH_MAP: dict[str, str] = {
    "\u0430": "a", "\u0410": "a",  # Cyrillic а, А
    "\u0435": "e", "\u0415": "e",  # Cyrillic е, Е
    "\u043e": "o", "\u041e": "o",  # Cyrillic о, О
    "\u0440": "p", "\u0420": "p",  # Cyrillic р, Р
    "\u0441": "c", "\u0421": "c",  # Cyrillic с, С
    "\u0445": "x", "\u0425": "x",  # Cyrillic х, Х
    "\u0443": "y", "\u0423": "y",  # Cyrillic у, У
    "\u0456": "i", "\u0406": "i",  # Cyrillic і, І
    "\u0458": "j", "\u0408": "j",  # Cyrillic ј, Ј
    "\u043a": "k", "\u041a": "k",  # Cyrillic к, К
    "\u043c": "m", "\u041c": "m",  # Cyrillic м, М
    "\u0442": "t", "\u0422": "t",  # Cyrillic т, Т
    "\u0432": "b", "\u0412": "b",  # Cyrillic в, В
    "\u043d": "h", "\u041d": "h",  # Cyrillic н, Н
    "\u03b1": "a", "\u0391": "a",  # Greek α, Α
    "\u03b5": "e", "\u0395": "e",  # Greek ε, Ε
    "\u03bf": "o", "\u039f": "o",  # Greek ο, Ο
    "\u03c1": "p", "\u03a1": "p",  # Greek ρ, Ρ
    "\u03b9": "i", "\u0399": "i",  # Greek ι, Ι
    "\u03ba": "k", "\u039a": "k",  # Greek κ, Κ
    "\u03c4": "t", "\u03a4": "t",  # Greek τ, Τ
    "\u0131": "i",                 # Latin dotless ı
}

LEET_MAP: dict[str, str] = {
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
}

# Spaced-out single-letter sequences like "o t p", "k y c", "p i n", "u p i", "c v v", "b a n k"
_SPACED_LETTERS_RE = re.compile(r"\b([a-z])((?:[ \t]+[a-z]){2,7})\b")
_WORD_TOKEN_RE = re.compile(r"[a-z0-9@$]+")
_URL_LIKE_RE = re.compile(r"https?://\S+", re.IGNORECASE)


@dataclass
class DisguiseEvidence:
    start: int
    end: int
    matched_text: str
    kind: str


@dataclass
class NormalizedText:
    original: str
    normalized: str
    index_map: list[tuple[int, int]]
    disguises: list[DisguiseEvidence] = field(default_factory=list)
    language: LanguageCode = "en"

    def original_span(self, norm_start: int, norm_end: int) -> tuple[int, int]:
        """Map a [norm_start, norm_end) slice back to [orig_start, orig_end) in original."""
        if not self.index_map or norm_start >= len(self.index_map):
            return (0, 0)
        safe_start = max(0, min(norm_start, len(self.index_map) - 1))
        safe_end = max(safe_start + 1, min(norm_end, len(self.index_map)))
        orig_start = self.index_map[safe_start][0]
        orig_end = self.index_map[safe_end - 1][1]
        return (orig_start, orig_end)


def detect_language(text: str) -> LanguageCode:
    """Identify whether text is English, Hinglish, Hindi, or an unsupported script."""
    latin_count = 0
    devanagari_count = 0
    other_alpha_count = 0

    for ch in text:
        if "a" <= ch <= "z" or "A" <= ch <= "Z":
            latin_count += 1
        elif "\u0900" <= ch <= "\u097f":
            devanagari_count += 1
        elif ch.isalpha():
            other_alpha_count += 1

    total_alpha = latin_count + devanagari_count + other_alpha_count
    if total_alpha == 0:
        return "unsupported"

    # If a significant share of alphabetic characters are in another script
    # (e.g. Arabic, Cyrillic, Tamil, Chinese), treat as unsupported.
    if other_alpha_count / total_alpha > 0.2 or (
        other_alpha_count >= 3 and latin_count == 0 and devanagari_count == 0
    ):
        return "unsupported"

    if devanagari_count > 0 and latin_count > 0:
        return "hinglish"
    if devanagari_count > 0:
        return "hi"

    # Check for common Hinglish tokens in Latin script
    lowered = text.lower()
    hinglish_markers = (
        "bhejo", "bheje", "batao", "bataye", "daalo", "paisa", "paise",
        "khata", "band", "turant", "abhi", "jeete", "inam", "naya",
        "karo", "kijiye", "kripya", "namaste", "bhai", "mat", "nahi",
    )
    if any(re.search(rf"\b{w}\b", lowered) for w in hinglish_markers):
        return "hinglish"

    return "en"


def normalize_text(text: str) -> NormalizedText:
    """Normalize a copy of text while keeping an exact character index map to original."""
    chars: list[str] = []
    index_map: list[tuple[int, int]] = []
    disguises: list[DisguiseEvidence] = []

    # Step 1: Remove zero-width chars, apply NFKC + lowercase, and map homoglyphs.
    for orig_idx, ch in enumerate(text):
        if ch in ZERO_WIDTH_CHARS:
            disguises.append(
                DisguiseEvidence(
                    start=orig_idx,
                    end=orig_idx + 1,
                    matched_text=text[max(0, orig_idx - 2):min(len(text), orig_idx + 3)],
                    kind="zero_width",
                )
            )
            continue

        if ch in HOMOGLYPH_MAP:
            mapped = HOMOGLYPH_MAP[ch]
            chars.append(mapped)
            index_map.append((orig_idx, orig_idx + 1))
            disguises.append(
                DisguiseEvidence(
                    start=orig_idx,
                    end=orig_idx + 1,
                    matched_text=ch,
                    kind="homoglyph",
                )
            )
            continue

        nfkc = unicodedata.normalize("NFKC", ch).lower()
        for nch in nfkc:
            chars.append(nch)
            index_map.append((orig_idx, orig_idx + 1))

    intermediate = "".join(chars)

    # Step 2: Apply leetspeak normalization ONLY inside mixed alphanumeric words
    # (never inside URLs or pure numbers/amounts/phone numbers).
    url_spans = [(m.start(), m.end()) for m in _URL_LIKE_RE.finditer(intermediate)]

    def _in_url(pos: int) -> bool:
        return any(s <= pos < e for s, e in url_spans)

    leet_chars = list(intermediate)
    for m in _WORD_TOKEN_RE.finditer(intermediate):
        if _in_url(m.start()):
            continue
        token = m.group(0)
        has_alpha = any("a" <= c <= "z" for c in token)
        has_leet = any(c in LEET_MAP for c in token)
        if has_alpha and has_leet:
            decoded = "".join(LEET_MAP.get(c, c) for c in token)
            if decoded != token:
                for offset, dch in enumerate(decoded):
                    leet_chars[m.start() + offset] = dch
                orig_s, orig_e = (
                    index_map[m.start()][0],
                    index_map[m.end() - 1][1],
                )
                disguises.append(
                    DisguiseEvidence(
                        start=orig_s,
                        end=orig_e,
                        matched_text=text[orig_s:orig_e],
                        kind="leetspeak",
                    )
                )

    after_leet = "".join(leet_chars)

    # Step 3: Join spaced-out single letters like "o t p" -> "otp"
    joined_chars: list[str] = []
    joined_map: list[tuple[int, int]] = []
    cursor = 0

    for m in _SPACED_LETTERS_RE.finditer(after_leet):
        m_start, m_end = m.start(), m.end()
        while cursor < m_start:
            joined_chars.append(after_leet[cursor])
            joined_map.append(index_map[cursor])
            cursor += 1

        # Collect only the letter characters and their original spans
        for idx in range(m_start, m_end):
            ch = after_leet[idx]
            if "a" <= ch <= "z":
                joined_chars.append(ch)
                joined_map.append(index_map[idx])

        orig_s = index_map[m_start][0]
        orig_e = index_map[m_end - 1][1]
        disguises.append(
            DisguiseEvidence(
                start=orig_s,
                end=orig_e,
                matched_text=text[orig_s:orig_e],
                kind="spaced_letters",
            )
        )
        cursor = m_end

    while cursor < len(after_leet):
        joined_chars.append(after_leet[cursor])
        joined_map.append(index_map[cursor])
        cursor += 1

    final_norm = "".join(joined_chars)
    language = detect_language(text)

    return NormalizedText(
        original=text,
        normalized=final_norm,
        index_map=joined_map,
        disguises=disguises,
        language=language,
    )

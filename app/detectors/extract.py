from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class ExtractedItem:
    value: str
    start: int
    end: int


@dataclass
class ExtractedEntities:
    urls: list[ExtractedItem] = field(default_factory=list)
    phones: list[ExtractedItem] = field(default_factory=list)
    emails: list[ExtractedItem] = field(default_factory=list)
    upi_ids: list[ExtractedItem] = field(default_factory=list)
    amounts: list[ExtractedItem] = field(default_factory=list)
    file_names: list[ExtractedItem] = field(default_factory=list)


# Linear-time patterns without nested quantifiers (NFR-04).
_URL_SCHEME_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\]\)]+",
    re.IGNORECASE,
)
_BARE_DOMAIN_RE = re.compile(
    r"(?<![@\w/.-])([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.(?:com|in|org|net|co\.in|gov\.in|bank\.in|org\.in|ac\.in|top|xyz|click|info|biz|tk|ml|ga|cf|gq|ly|gl|cc|io|me|example)(?:/[^\s<>\"'\]\)]*)?)",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(
    r"(?<![:/\w])([a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,128}\.[a-z]{2,16})\b",
    re.IGNORECASE,
)
_UPI_RE = re.compile(
    r"(?<![:/\w.])([a-z0-9._-]{2,64}@[a-z]{2,20})\b",
    re.IGNORECASE,
)
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)|(?<!\d)1800[\s-]?\d{3,4}[\s-]?\d{3,4}(?!\d)",
)
_AMOUNT_RE = re.compile(
    r"(?:₹|rs\.?|inr)\s*\d[\d,]*(?:\.\d{1,2})?(?:\s*(?:lakh|lac|crore|k))?|\b\d[\d,]*(?:\.\d{1,2})?\s*(?:lakh|lac|crore)\b",
    re.IGNORECASE,
)
_FILE_RE = re.compile(
    r"\b[a-z0-9][a-z0-9._-]{0,60}\.(?:apk|exe|scr|bat|msi|zip|rar|pdf|doc|docx)\b",
    re.IGNORECASE,
)


def _trim_trailing_punct(raw: str) -> str:
    return raw.rstrip(".,;:!?)'\"")


def extract_entities(text: str) -> ExtractedEntities:
    entities = ExtractedEntities()
    url_spans: list[tuple[int, int]] = []

    # 1. URLs with scheme or www.
    for m in _URL_SCHEME_RE.finditer(text):
        cleaned = _trim_trailing_punct(m.group(0))
        if cleaned:
            end = m.start() + len(cleaned)
            entities.urls.append(ExtractedItem(value=cleaned, start=m.start(), end=end))
            url_spans.append((m.start(), end))

    # 2. Bare domain URLs (skip if overlapping scheme URLs)
    for m in _BARE_DOMAIN_RE.finditer(text):
        s, e = m.start(1), m.end(1)
        cleaned = _trim_trailing_punct(m.group(1))
        if not cleaned:
            continue
        e = s + len(cleaned)
        if any(not (e <= us or s >= ue) for us, ue in url_spans):
            continue
        # Skip if immediately preceded by '@' (email/UPI)
        if s > 0 and text[s - 1] == "@":
            continue
        entities.urls.append(ExtractedItem(value=cleaned, start=s, end=e))
        url_spans.append((s, e))

    def _in_url(s: int, e: int) -> bool:
        return any(not (e <= us or s >= ue) for us, ue in url_spans)

    # 3. Emails (skip overlaps with URLs)
    email_spans: list[tuple[int, int]] = []
    for m in _EMAIL_RE.finditer(text):
        s, e = m.start(1), m.end(1)
        if _in_url(s, e):
            continue
        entities.emails.append(ExtractedItem(value=m.group(1), start=s, end=e))
        email_spans.append((s, e))

    # 4. UPI IDs (skip overlaps with URLs and emails)
    for m in _UPI_RE.finditer(text):
        s, e = m.start(1), m.end(1)
        if _in_url(s, e):
            continue
        if any(not (e <= es or s >= ee) for es, ee in email_spans):
            continue
        # Ensure there is no dot after @ (already guaranteed by regex)
        entities.upi_ids.append(ExtractedItem(value=m.group(1), start=s, end=e))

    # 5. Phone numbers (skip overlaps with URLs)
    for m in _PHONE_RE.finditer(text):
        s, e = m.start(), m.end()
        if _in_url(s, e):
            continue
        entities.phones.append(ExtractedItem(value=m.group(0).strip(), start=s, end=e))

    # 6. Amounts
    for m in _AMOUNT_RE.finditer(text):
        entities.amounts.append(
            ExtractedItem(value=m.group(0).strip(), start=m.start(), end=m.end())
        )

    # 7. File names (e.g. .apk)
    for m in _FILE_RE.finditer(text):
        entities.file_names.append(
            ExtractedItem(value=m.group(0), start=m.start(), end=m.end())
        )

    return entities

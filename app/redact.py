from __future__ import annotations

import re

# Redact long digit sequences (cards/accounts 8-19 digits, Aadhaar 12 digits),
# 4-8 digit OTP-like codes, and PAN-like IDs (ABCDE1234F).
_CARD_OR_ACCOUNT_RE = re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}(?:[\s-]?\d{4})?\b|\b\d{8,19}\b")
_OTP_RE = re.compile(r"\b\d{4,8}\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b", re.IGNORECASE)


def redact_sensitive_numbers(text: str) -> str:
    """Redact OTPs, card, account, and ID numbers before external or log use (PRV-02)."""
    redacted = _CARD_OR_ACCOUNT_RE.sub("[REDACTED_NUMBER]", text)
    redacted = _PAN_RE.sub("[REDACTED_ID]", redacted)
    redacted = _OTP_RE.sub("[REDACTED_CODE]", redacted)
    return redacted

from __future__ import annotations

from typing import Optional

from app.detectors.normalize import LanguageCode
from app.schemas import Finding, SuspiciousElement, VerdictType


_RECOMMENDED_ACTIONS: dict[VerdictType, list[str]] = {
    "Scam": [
        "Don't reply, click, call or pay.",
        "Block the sender.",
        "Report it on Chakshu.",
    ],
    "Suspicious": [
        "Verify through an official app or a number you already have.",
    ],
    "Safe": [
        "No action needed.",
        "Never share an OTP.",
    ],
    "Inconclusive": [
        "Don't act yet.",
        "Add the sender or the full message.",
    ],
}


def build_suspicious_elements(findings: list[Finding]) -> list[SuspiciousElement]:
    elements: list[SuspiciousElement] = []
    for f in findings:
        elements.append(
            SuspiciousElement(
                type=f.group,
                text=f.matched_text,
                start=f.start,
                end=f.end,
                reason=f.reason,
            )
        )
    return elements


def build_explanation(
    findings: list[Finding],
    status: VerdictType,
    language: LanguageCode,
    model_loaded: bool,
) -> list[str]:
    if findings:
        return [f.reason for f in findings]

    if language == "unsupported":
        return ["This message is in an unsupported language, so it could not be verified as safe."]
    if not model_loaded:
        return ["No scam rules matched, and the ML classifier is not loaded yet."]
    if status == "Safe":
        return ["No scam patterns or suspicious links were found."]
    return ["Not enough evidence to confirm whether this message is safe or a scam."]


def build_assumptions(
    sender: Optional[str],
    channel: Optional[str],
    subject: Optional[str],
    model_loaded: bool,
    language: LanguageCode,
) -> list[str]:
    assumptions: list[str] = []
    if not sender or not sender.strip():
        assumptions.append("No sender was given, so it was not checked.")
    if not channel:
        assumptions.append("No channel was given.")
    if not model_loaded:
        assumptions.append("ML classifier is not loaded; running rule checks only (basic checks mode).")
    if language == "unsupported":
        assumptions.append("Unsupported language detected; Safe verdict is disabled.")
    assumptions.append("Links are checked as text only and are never opened.")
    return assumptions


def build_recommended_actions(status: VerdictType) -> list[str]:
    return list(_RECOMMENDED_ACTIONS[status])

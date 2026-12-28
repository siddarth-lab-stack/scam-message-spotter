from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from app.detectors.normalize import LanguageCode
from app.schemas import CategoryType, ConfidenceType, Finding, VerdictType


@dataclass
class ScoreResult:
    status: VerdictType
    risk_score: int
    category: CategoryType
    secondary_categories: list[str]
    confidence: ConfidenceType
    floor_applied: int


def compute_floor(findings: list[Finding], norm_text: str) -> int:
    ids = {f.id for f in findings}
    floor = 0

    # Floor 80: PIN or QR to receive money (R-01), or police/court threat with payment (R-04)
    if "R-01" in ids or "R-04" in ids:
        floor = max(floor, 80)

    # Floor 75 conditions
    if "R-02" in ids:
        floor = max(floor, 75)
    if any(uid in ids for uid in ("U-02", "U-03", "U-04")):
        floor = max(floor, 75)
    if "R-05" in ids and (
        "R-09" in ids
        or "R-06" in ids
        or any(w in norm_text for w in ("prize", "lottery", "won", "job", "work from home"))
    ):
        floor = max(floor, 75)
    if "R-06" in ids and "R-13" in ids:
        floor = max(floor, 75)
    if "R-03" in ids and "R-12" in ids:
        floor = max(floor, 75)

    # Floor 30: any single signal worth 30 points or more
    if any(f.points >= 30 for f in findings):
        floor = max(floor, 30)

    return floor


def score_findings(
    rule_findings: list[Finding],
    url_findings: list[Finding],
    model_prob: Optional[float],
    language: LanguageCode,
    word_count: int,
    norm_text: str,
    all_links_official: bool = True,
    has_request_or_call: bool = False,
    worst_link_points: Optional[int] = None,
) -> ScoreResult:
    all_findings = rule_findings + url_findings

    rules_points = min(100, sum(f.points for f in rule_findings))
    if worst_link_points is not None:
        url_points = min(100, worst_link_points)
    else:
        url_points = min(100, max((f.points for f in url_findings), default=0))
    evidence = min(100.0, max(rules_points, url_points) + 0.5 * min(rules_points, url_points))

    floor = compute_floor(all_findings, norm_text)

    if model_prob is None:
        score = max(floor, round(evidence))
    else:
        ml = 100.0 * model_prob
        score = max(floor, round(0.65 * evidence + 0.35 * ml))

    score = max(0, min(100, int(score)))

    # Determine verdict
    if score >= 70:
        status: VerdictType = "Scam"
    elif score >= 30:
        status = "Suspicious"
    else:
        safe_ok = (
            model_prob is not None
            and language != "unsupported"
            and word_count >= 5
            and model_prob < 0.2
            and all_links_official
            and not has_request_or_call
            and len(all_findings) == 0
        )
        status = "Safe" if safe_ok else "Inconclusive"

    # Determine confidence (SRS 3.3 & 6.6)
    has_low_condition = (
        model_prob is None
        or language == "unsupported"
        or word_count < 5
        or (len(all_findings) == 0 and model_prob is not None and model_prob >= 0.5)
    )
    if has_low_condition:
        confidence: ConfidenceType = "Low"
    else:
        independent_detectors = 0
        if rule_findings:
            independent_detectors += 1
        if url_findings:
            independent_detectors += 1
        if model_prob is not None and model_prob >= 0.5:
            independent_detectors += 1

        if floor >= 75 or independent_detectors >= 2:
            confidence = "High"
        elif any(f.points >= 30 for f in all_findings) or (
            all_findings and model_prob is not None and model_prob < 0.35
        ):
            confidence = "Medium"
        else:
            confidence = "High" if status == "Safe" else "Medium"

    # Determine primary and secondary categories
    if status == "Safe":
        category: CategoryType = "None"
        secondary_categories: list[str] = []
    elif not all_findings:
        category = "Other"
        secondary_categories = []
    else:
        sorted_findings = sorted(all_findings, key=lambda f: f.points, reverse=True)
        category = sorted_findings[0].category
        seen_sec: list[str] = []
        for f in sorted_findings[1:]:
            if f.category != category and f.category != "None" and f.category not in seen_sec:
                seen_sec.append(f.category)
        secondary_categories = seen_sec

    return ScoreResult(
        status=status,
        risk_score=score,
        category=category,
        secondary_categories=secondary_categories,
        confidence=confidence,
        floor_applied=floor,
    )

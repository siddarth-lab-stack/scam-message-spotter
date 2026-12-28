from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from app.detectors.classifier import ScamClassifier
from app.detectors.extract import extract_entities
from app.detectors.llm_layer import OptionalLlmLayer
from app.detectors.normalize import normalize_text
from app.detectors.rules import RuleEngine
from app.detectors.urls import UrlAnalyzer
from app.explain import (
    build_assumptions,
    build_explanation,
    build_recommended_actions,
    build_suspicious_elements,
)
from app.schemas import AnalyzeRequest, AnalyzeResponse
from app.scoring import score_findings

_REQUEST_OR_CALL_RE = re.compile(
    r"\b(?:call|dial|ring|send\s+(?:money|rs|inr|₹)|pay|transfer|install|download)\b",
    re.IGNORECASE,
)


class AnalysisPipeline:
    def __init__(
        self,
        rules_path: Path,
        domains_path: Optional[Path] = None,
        model_dir: Optional[Path] = None,
        llm_layer: Optional[OptionalLlmLayer] = None,
    ) -> None:
        self.rule_engine = RuleEngine(rules_path)
        if domains_path is None:
            domains_path = rules_path.parent / "domains.yaml"
        self.url_analyzer = UrlAnalyzer(domains_path)
        if model_dir is None:
            model_dir = rules_path.parent.parent / "ml" / "model"
        self.classifier = ScamClassifier(
            model_path=model_dir / "scam_classifier.joblib",
            meta_path=model_dir / "model_meta.json",
        )
        self.model_version = self.classifier.version
        self.llm_layer = llm_layer or OptionalLlmLayer()

    def analyze(self, req: AnalyzeRequest) -> AnalyzeResponse:
        norm = normalize_text(req.text)
        word_count = len(norm.normalized.split())

        entities = extract_entities(req.text)

        rule_findings = self.rule_engine.evaluate(
            norm=norm,
            sender=req.sender,
            subject=req.subject,
        )
        url_result = self.url_analyzer.analyze_urls(entities.urls)
        url_findings = url_result.findings
        model_prob: Optional[float] = self.classifier.predict_scam_probability(norm.normalized)

        has_request_or_call = bool(
            entities.phones
            or entities.upi_ids
            or _REQUEST_OR_CALL_RE.search(norm.normalized)
        )

        score_result = score_findings(
            rule_findings=rule_findings,
            url_findings=url_findings,
            model_prob=model_prob,
            language=norm.language,
            word_count=word_count,
            norm_text=norm.normalized,
            all_links_official=url_result.all_links_official,
            has_request_or_call=has_request_or_call,
            worst_link_points=url_result.worst_link_points,
        )

        all_findings = rule_findings + url_findings
        suspicious_elements = build_suspicious_elements(all_findings)
        explanation = build_explanation(
            findings=all_findings,
            status=score_result.status,
            language=norm.language,
            model_loaded=model_prob is not None,
        )
        assumptions = build_assumptions(
            sender=req.sender,
            channel=req.channel,
            subject=req.subject,
            model_loaded=model_prob is not None,
            language=norm.language,
        )
        recommended_actions = build_recommended_actions(score_result.status)

        final_score = score_result.risk_score
        final_status = score_result.status
        llm_out = self.llm_layer.review(req.text)
        if llm_out is not None:
            if llm_out.additional_risk_points > 0:
                final_score = min(100, final_score + llm_out.additional_risk_points)
                if final_score >= 70:
                    final_status = "Scam"
                elif final_score >= 30 and final_status in ("Safe", "Inconclusive"):
                    final_status = "Suspicious"
                recommended_actions = build_recommended_actions(final_status)
            if llm_out.missed_reason:
                explanation.append(llm_out.missed_reason)
            assumptions.append("Optional language model layer reviewed redacted text.")

        return AnalyzeResponse(
            status=final_status,
            risk_score=final_score,
            category=score_result.category,
            secondary_categories=score_result.secondary_categories,
            confidence=score_result.confidence,
            suspicious_elements=suspicious_elements,
            explanation=explanation,
            assumptions=assumptions,
            recommended_actions=recommended_actions,
            engine={
                "rules": self.rule_engine.version,
                "model": self.model_version,
            },
        )

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import yaml

from app.detectors.normalize import NormalizedText, normalize_text
from app.schemas import CategoryType, Finding

_MOBILE_RE = re.compile(r"^(?:\+?91|0)?[6-9]\d{9}$")

_SENSITIVE_DISGUISED_WORDS = frozenset({
    "otp", "pin", "cvv", "kyc", "upi", "mpin", "tpin", "pan",
    "account", "bank", "login", "verify", "blocked", "password",
    "passcode", "prize", "refund", "urgent", "urgently", "claim",
    "send", "pay", "money", "number", "sbi", "hdfc", "icici", "axis",
    "paytm", "phonepe", "gpay", "rbi", "lottery", "winner", "cashback",
})


@dataclass
class CompiledRule:
    id: str
    signal: str
    group: str
    category: CategoryType
    points: int
    reason: str
    advice: str
    patterns: list[re.Pattern[str]]
    negation_patterns: list[re.Pattern[str]]


class RuleEngine:
    def __init__(self, config_path: Path) -> None:
        if not config_path.exists():
            raise RuntimeError(f"Rules configuration file not found: {config_path}")

        try:
            raw: Any = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise RuntimeError(f"Invalid YAML in rules configuration: {exc}") from exc

        if not isinstance(raw, dict) or "version" not in raw or "rules" not in raw:
            raise RuntimeError("Invalid rules.yaml: must contain 'version' and 'rules'.")

        self.version: str = str(raw["version"])
        self.rules: list[CompiledRule] = []
        self.rules_by_id: dict[str, CompiledRule] = {}

        for entry in raw["rules"]:
            if not isinstance(entry, dict):
                raise RuntimeError("Invalid rule entry in rules.yaml: expected mapping.")
            for req_key in ("id", "signal", "group", "category", "points", "reason", "advice"):
                if req_key not in entry:
                    raise RuntimeError(f"Rule entry missing required field '{req_key}'.")

            try:
                compiled_patterns = [
                    re.compile(p, re.IGNORECASE) for p in entry.get("patterns", [])
                ]
                compiled_negations = [
                    re.compile(p, re.IGNORECASE) for p in entry.get("negation_patterns", [])
                ]
            except re.error as exc:
                raise RuntimeError(f"Invalid regex in rule {entry['id']}: {exc}") from exc

            rule = CompiledRule(
                id=str(entry["id"]),
                signal=str(entry["signal"]),
                group=str(entry["group"]),
                category=entry["category"],
                points=int(entry["points"]),
                reason=str(entry["reason"]),
                advice=str(entry["advice"]),
                patterns=compiled_patterns,
                negation_patterns=compiled_negations,
            )
            self.rules.append(rule)
            self.rules_by_id[rule.id] = rule

        sender_cfg = raw.get("sender_rule")
        if not isinstance(sender_cfg, dict) or "id" not in sender_cfg:
            raise RuntimeError("Invalid rules.yaml: missing 'sender_rule'.")
        self.sender_rule = sender_cfg
        self.bank_keywords: tuple[str, ...] = tuple(
            str(k).lower() for k in sender_cfg.get("bank_keywords", [])
        )

    def _resolve_upfront_fee_category(self, norm_text: str) -> CategoryType:
        if any(w in norm_text for w in ("prize", "lottery", "won", "jackpot", "lucky draw")):
            return "Lottery"
        if any(w in norm_text for w in ("job", "work from home", "salary", "task")):
            return "Fake Job"
        return "Financial Fraud"

    def evaluate(
        self,
        norm: NormalizedText,
        sender: Optional[str] = None,
        subject: Optional[str] = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        fired_ids: set[str] = set()

        # Evaluate pattern-based rules on message body (each signal counted once)
        for rule in self.rules:
            if rule.id in fired_ids or not rule.patterns:
                continue

            matched = self._match_rule_in_text(rule, norm.normalized)
            if matched is not None:
                norm_start, norm_end = matched
                orig_start, orig_end = norm.original_span(norm_start, norm_end)
                category = (
                    self._resolve_upfront_fee_category(norm.normalized)
                    if rule.id == "R-05"
                    else rule.category
                )
                findings.append(
                    Finding(
                        id=rule.id,
                        group=rule.group,
                        points=rule.points,
                        matched_text=norm.original[orig_start:orig_end],
                        start=orig_start,
                        end=orig_end,
                        reason=rule.reason,
                        advice=rule.advice,
                        category=category,
                    )
                )
                fired_ids.add(rule.id)

        # Also check email subject if provided and rule didn't already fire on body
        if subject and subject.strip():
            subj_norm = normalize_text(subject)
            for rule in self.rules:
                if rule.id in fired_ids or not rule.patterns:
                    continue
                matched = self._match_rule_in_text(rule, subj_norm.normalized)
                if matched is not None:
                    category = (
                        self._resolve_upfront_fee_category(subj_norm.normalized)
                        if rule.id == "R-05"
                        else rule.category
                    )
                    findings.append(
                        Finding(
                            id=rule.id,
                            group=rule.group,
                            points=rule.points,
                            matched_text=subject.strip(),
                            start=0,
                            end=0,
                            reason=f"{rule.reason} (Found in email subject.)",
                            advice=rule.advice,
                            category=category,
                        )
                    )
                    fired_ids.add(rule.id)

        # Evaluate R-14 (Disguised words) from normalization disguises
        r14 = self.rules_by_id.get("R-14")
        if r14 and "R-14" not in fired_ids and norm.disguises:
            relevant_disguise = None
            for d in norm.disguises:
                if d.kind in ("zero_width", "homoglyph", "spaced_letters"):
                    relevant_disguise = d
                    break
                if d.kind == "leetspeak":
                    # Check if decoded token matches a sensitive word
                    decoded = d.matched_text.lower().translate(
                        str.maketrans("013457@$", "oieastas")
                    )
                    if decoded in _SENSITIVE_DISGUISED_WORDS:
                        relevant_disguise = d
                        break

            if relevant_disguise is not None:
                findings.append(
                    Finding(
                        id=r14.id,
                        group=r14.group,
                        points=r14.points,
                        matched_text=relevant_disguise.matched_text,
                        start=relevant_disguise.start,
                        end=relevant_disguise.end,
                        reason=r14.reason,
                        advice=r14.advice,
                        category=r14.category,
                    )
                )
                fired_ids.add("R-14")

        # Evaluate S-01 (Bank-like message from a 10-digit mobile number)
        if sender and sender.strip():
            compact_sender = re.sub(r"[\s\-()]+", "", sender.strip())
            if _MOBILE_RE.match(compact_sender):
                combined_text = norm.normalized
                if subject:
                    combined_text = f"{combined_text} {subject.lower()}"
                if any(re.search(rf"\b{re.escape(kw)}\b", combined_text) for kw in self.bank_keywords):
                    findings.append(
                        Finding(
                            id=str(self.sender_rule["id"]),
                            group=str(self.sender_rule["group"]),
                            points=int(self.sender_rule["points"]),
                            matched_text=sender.strip(),
                            start=0,
                            end=0,
                            reason=str(self.sender_rule["reason"]),
                            advice=str(self.sender_rule["advice"]),
                            category=self.sender_rule["category"],
                        )
                    )

        return findings

    def _match_rule_in_text(
        self, rule: CompiledRule, norm_text: str
    ) -> Optional[tuple[int, int]]:
        for pattern in rule.patterns:
            for m in pattern.finditer(norm_text):
                if rule.negation_patterns:
                    window_start = max(0, m.start() - 30)
                    window = norm_text[window_start:m.end()]
                    if any(neg.search(window) for neg in rule.negation_patterns):
                        continue
                return (m.start(), m.end())
        return None

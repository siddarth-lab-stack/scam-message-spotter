from __future__ import annotations

from typing import Literal, Optional
from pydantic import BaseModel, Field, field_validator


ChannelType = Literal["sms", "whatsapp", "email", "social"]
VerdictType = Literal["Scam", "Suspicious", "Safe", "Inconclusive"]
CategoryType = Literal[
    "Phishing",
    "Financial Fraud",
    "Fake Job",
    "Lottery",
    "Impersonation",
    "Other",
    "None",
]
ConfidenceType = Literal["High", "Medium", "Low"]


class AnalyzeRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=10000)
    channel: Optional[ChannelType] = None
    sender: Optional[str] = Field(default=None, max_length=256)
    subject: Optional[str] = Field(default=None, max_length=500)

    @field_validator("text")
    @classmethod
    def text_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Message text must not be empty or whitespace only.")
        return value


class Finding(BaseModel):
    id: str
    group: str
    points: int
    matched_text: str
    start: int
    end: int
    reason: str
    advice: str
    category: CategoryType = "Other"


class SuspiciousElement(BaseModel):
    type: str
    text: str
    start: int
    end: int
    reason: str


class AnalyzeResponse(BaseModel):
    status: VerdictType
    risk_score: int = Field(..., ge=0, le=100)
    category: CategoryType
    secondary_categories: list[str]
    confidence: ConfidenceType
    suspicious_elements: list[SuspiciousElement]
    explanation: list[str]
    assumptions: list[str]
    recommended_actions: list[str]
    engine: dict[str, str]


class HealthResponse(BaseModel):
    status: str
    rules_version: str
    model_version: str

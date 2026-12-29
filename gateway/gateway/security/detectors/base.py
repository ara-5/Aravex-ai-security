"""Common helpers shared by detector implementations."""
from __future__ import annotations

import re
import unicodedata
from abc import ABC, abstractmethod

from gateway.schemas import DetectorResult, Finding, GatewayRequest, Severity

ZERO_WIDTH_CHARS = "".join([
    "​", "‌", "‍", "⁠", "﻿",
])
ZERO_WIDTH_RE = re.compile(f"[{re.escape(ZERO_WIDTH_CHARS)}]")


def normalize_text(text: str) -> str:
    """Normalize unicode, strip zero-width/invisible characters used to evade
    keyword filters, and collapse homoglyph tricks via NFKC folding."""
    if not text:
        return ""
    text = unicodedata.normalize("NFKC", text)
    text = ZERO_WIDTH_RE.sub("", text)
    return text


def score_to_severity(score: float) -> Severity:
    if score >= 80:
        return Severity.CRITICAL
    if score >= 55:
        return Severity.HIGH
    if score >= 30:
        return Severity.MEDIUM
    if score >= 10:
        return Severity.LOW
    return Severity.NONE


class BaseDetector(ABC):
    name: str = "base"
    category: str = "generic"

    @abstractmethod
    def analyze(self, request: GatewayRequest) -> DetectorResult:
        ...

    def _result(self, score: float, findings: list[Finding], **metadata) -> DetectorResult:
        score = max(0.0, min(100.0, score))
        return DetectorResult(
            detector=self.name,
            score=score,
            severity=score_to_severity(score),
            findings=findings,
            category=self.category,
            metadata=metadata,
        )

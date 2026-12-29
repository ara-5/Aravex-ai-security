"""What detector findings are worth."""
from __future__ import annotations

from gateway.security.detectors.base import DetectorResult

WEIGHTS = {
    "prompt_injection": 1.0,
    "jailbreak": 1.0,
    "system_prompt_leakage": 1.1,
    "pii": 1.3,
    "toxicity": 0.9,
    "tool_call": 1.4,
    "output_validation": 1.2,
}

# On the 0-100 scale of combined_score().
FLAG = 15.0      # worth reporting; below this it is noise
SANITIZE = 35.0  # not acceptable as it stands
BLOCK = 65.0


def combined_score(results: list[DetectorResult]) -> float:
    """The worst detector sets the score and the others add a little, so one serious hit is not
    averaged away by detectors that found nothing."""
    scores = sorted((r.score * WEIGHTS[r.detector] for r in results), reverse=True)
    return min(100.0, scores[0] + 0.15 * sum(scores[1:])) if scores else 0.0


def risk_contribution(results: list[DetectorResult], cap: float) -> float:
    """What a group of related detectors adds to an action's 0-1 risk score. Here scores add up in
    full, so two separate signs of an attack weigh more than one. Any single finding at SANITIZE or
    above adds at least 0.35, which on top of any action's base risk needs a person's approval."""
    score = sum(r.score * WEIGHTS[r.detector] for r in results)
    return min(cap, score / 100) if score >= FLAG else 0.0


def verdict(results: list[DetectorResult]) -> str:
    """allow, flag, sanitize or block. Redacting only removes personal data and secrets, so
    "sanitize" is offered only when nothing else in the text is a reason to stop it."""
    score = combined_score(results)
    if score >= BLOCK:
        return "block"
    if score >= SANITIZE:
        rest = combined_score([r for r in results if r.redacted_text is None])
        redactable = any(r.redacted_text is not None for r in results)
        return "sanitize" if redactable and rest < SANITIZE else "block"
    return "flag" if score >= FLAG else "allow"

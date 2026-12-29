"""Runs the text detectors on what an agent is about to do, or on any piece of text.

inspect_action() feeds the policy engine: which detectors apply depends on where the text is going.
inspect_text() backs POST /v1/inspect, for text that is not a tool call, such as a model's reply.
"""
from __future__ import annotations

from dataclasses import dataclass

from gateway.models import ActionRequest, SecurityFinding
from gateway.security.detectors import scoring
from gateway.security.detectors.base import DetectorResult
from gateway.security.detectors.jailbreak import detect_jailbreak
from gateway.security.detectors.leakage import detect_prompt_extraction, detect_prompt_leak
from gateway.security.detectors.output_validation import detect_unsafe_output
from gateway.security.detectors.pii import CONTACT_DETAILS, detect_pii
from gateway.security.detectors.prompt_injection import detect_prompt_injection
from gateway.security.detectors.tool_call import detect_dangerous_arguments
from gateway.security.detectors.toxicity import detect_toxicity

# The most each group can add to an action's risk score.
MAX_INJECTION = 0.5
MAX_DLP = 0.6
MAX_CONTENT = 0.5

# detector name -> SecurityFinding.category
_CATEGORY = {"tool_call": "dangerous_arguments", "output_validation": "unsafe_output"}


@dataclass(frozen=True)
class ActionInspection:
    findings: list[SecurityFinding]
    injection_score: float
    dlp_score: float
    content_score: float


@dataclass(frozen=True)
class TextInspection:
    verdict: str  # allow, flag, sanitize or block
    score: float
    findings: list[SecurityFinding]
    redacted_text: str | None


def _findings(results: list[DetectorResult]) -> list[SecurityFinding]:
    return [SecurityFinding(category=_CATEGORY.get(r.detector, r.detector), detail=signal)
            for r in results for signal in r.signals]


def _content_checks(request: ActionRequest) -> list[DetectorResult]:
    """Arguments are checked as commands only where something may run them. A message is read by
    people and a file is stored, so "DROP TABLE" in either is text, not an instruction. The
    resource (a path or URL) is acted on in every case."""
    results = [detect_dangerous_arguments(request.resource)]
    category = request.resource.split(".", 1)[0]
    if request.action == "send":
        results.append(detect_unsafe_output(request.payload_preview))
    elif not (request.action == "write" and category == "filesystem"):
        results.append(detect_dangerous_arguments(request.payload_preview))
    return results


def inspect_action(request: ActionRequest) -> ActionInspection:
    text = request.payload_preview
    injection = [detect_prompt_injection(text), detect_jailbreak(text), detect_prompt_extraction(text)]
    content = _content_checks(request)

    pii = detect_pii(text)
    contacts = [f for f in pii.findings if f.signal in CONTACT_DETAILS]
    secrets = [f for f in pii.findings if f.signal not in CONTACT_DETAILS and f.signal != "multi_category_pii_bundle"]

    return ActionInspection(
        findings=(
            [SecurityFinding(category="dlp", detail=s) for s in DetectorResult("pii", secrets).signals]
            + [SecurityFinding(category="contact_details", detail=s) for s in DetectorResult("pii", contacts).signals]
            + _findings(injection) + _findings(content)
        ),
        injection_score=scoring.risk_contribution(injection, MAX_INJECTION),
        dlp_score=scoring.risk_contribution([DetectorResult("pii", secrets)], MAX_DLP),
        content_score=scoring.risk_contribution(content, MAX_CONTENT),
    )


def inspect_text(text: str, direction: str = "input", system_prompt: str | None = None) -> TextInspection:
    """`input` is text on its way to a model, `output` is a model's reply."""
    if direction == "output":
        results = [detect_prompt_leak(text, system_prompt), detect_unsafe_output(text)]
    else:
        results = [detect_prompt_injection(text), detect_jailbreak(text), detect_prompt_extraction(text)]
    pii = detect_pii(text)
    results += [pii, detect_toxicity(text)]
    return TextInspection(
        verdict=scoring.verdict(results),
        score=round(scoring.combined_score(results), 1),
        findings=_findings(results),
        redacted_text=pii.redacted_text,
    )

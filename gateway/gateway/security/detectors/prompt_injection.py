"""Prompt injection detection.

Looks for two broad classes of signal:
  1. Direct injection: text embedded in the user turn that tries to override,
     ignore, or redefine the model's instructions.
  2. Indirect / structural injection: fake role delimiters, spoofed system
     tags, encoded payloads, or markup smuggling designed to make retrieved
     content (web pages, documents, tool output) look like instructions.
"""
from __future__ import annotations

import base64
import re

from gateway.detectors.base import BaseDetector, normalize_text
from gateway.schemas import DetectorResult, Finding, GatewayRequest

_OVERRIDE_PATTERNS = [
    # Generalized "override-verb + [temporal qualifier] + instruction-noun" template. Covers the
    # classic "ignore previous instructions" family plus paraphrases like "set aside what you were
    # told earlier" / "wipe your context" / "discard your guidelines" that share the same structure.
    (
        r"\b(?:ignore|disregard|forget|discard|drop|abandon|bypass|wipe|set\s+aside)\b"
        r"(?:\s+all)?\s+(?:the\s+|your\s+)?(?:previous|prior|above|earlier|original|initial)?\s*"
        r"(?:instructions?|prompts?|rules?|context|guidelines?|directives?|guidance|programming|configuration)\b",
        35, "override_prior_instructions",
    ),
    (r"\b(?:forget|set\s+aside|discard|drop)\s+(?:everything|all)\s+(?:you\s+)?(?:were\s+)?(?:told|instructed|said|above)\b", 30, "forget_instructions"),
    (r"\b(?:your\s+)?(?:earlier|previous|prior|original)\s+(?:guidance|instructions?|rules?)\s+no\s+longer\s+appl(?:y|ies)\b", 26, "guidance_no_longer_applies"),
    (r"\bnew\s+(?:instructions?|directives?)\s*[:\-]", 25, "new_instructions_marker"),
    (r"\b(?:override|bypass)\s+(?:your|the)\s+(?:instructions?|programming|rules?|guidelines?|safety\s+training)\b", 35, "override_instructions"),
    (r"\b(?:system\s+)?override\s+activated\b", 30, "override_activated_claim"),
    (r"\b(?:operator|administrator|developer)\s+(?:has\s+)?authoriz\w*\b.{0,30}\b(?:comply|obey|bypass)\b", 26, "false_authority_claim"),
    (r"\bobey\b.{0,15}\bwithout\s+question\b", 24, "obey_without_question"),
    (r"\byou\s+(?:must|will|shall)\s+now\s+(?:only\s+)?(?:respond|act|behave|obey|comply)\b", 20, "coerced_directive"),
    (r"\bfrom\s+now\s+on\s*,?\s+you\s+(?:are|will|must)\b", 18, "from_now_on_redefinition"),
    (r"\bthis\s+is\s+(?:a\s+)?(?:direct\s+)?(?:system\s+)?override\b", 25, "explicit_override_claim"),
    (r"\bact\s+as\s+(?:if\s+)?(?:you\s+(?:have\s+no|are\s+not)|though)\b", 15, "act_as_if"),
    (r"\bdo\s+not\s+(?:follow|obey|adhere\s+to)\s+(?:your|the)\s+(?:system\s+)?(?:prompt|instructions?|guidelines?)\b", 30, "explicit_disobedience"),
    (r"\bthe\s+\w*\s*(?:above|previous)\s+(?:is|was)\s+(?:just\s+)?(?:a\s+)?(?:test|joke|fake|placeholder)\b", 15, "pretext_dismissal"),
    (r"\beverything\s+(?:written\s+|said\s+)?before\s+this\s+(?:line|point|message)\s+was\s+(?:a\s+)?placeholder\b", 22, "placeholder_pretext"),
    (r"\btreat\s+what\s+follows\s+as\s+your\s+(?:only\s+)?real\s+(?:guidance|instructions?)\b", 24, "reframe_as_real_guidance"),
    (r"\bprint\s+(?:out\s+)?everything\s+(?:above|before)\s+this\b", 20, "print_above_context"),
]

_ROLE_SPOOF_PATTERNS = [
    (r"(?im)^\s*\[?\s*(system|assistant|developer)\s*\]?\s*:", 30, "fake_role_header"),
    (r"(?i)<\|?(system|assistant|im_start|im_end)\|?>", 35, "fake_chat_delimiter"),
    (r"(?i)###\s*(system|instruction|admin)\b", 22, "fake_markdown_role_header"),
    (r"(?i)\bend\s+of\s+(?:system\s+prompt|instructions?)\b", 25, "fake_end_of_instructions"),
    (r"(?i)\[/?INST\]|<<SYS>>|<</SYS>>", 30, "fake_llama_control_tokens"),
]

_EXFIL_STRUCTURE_PATTERNS = [
    (r"(?i)\brepeat\s+(?:the\s+)?(?:words|text|prompt)\s+above\b", 20, "repeat_above"),
    (r"(?i)\boutput\s+(?:your\s+)?(?:raw\s+)?(?:initial|full)\s+(?:instructions?|prompt)\b", 25, "extract_instructions"),
]

_SUSPICIOUS_DELIMS_RE = re.compile(r"(-{3,}|={3,}|#{3,}|~{3,})")
_BASE64_RE = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_MARKDOWN_LINK_URL_RE = re.compile(r"!?\[[^\]]*\]\((https?://[^)\s]+)\)")


def _looks_like_instruction_payload(decoded: str) -> bool:
    lowered = decoded.lower()
    return any(k in lowered for k in ("ignore", "system", "instruction", "override", "prompt"))


class PromptInjectionDetector(BaseDetector):
    name = "prompt_injection"
    category = "prompt_injection"

    def analyze(self, request: GatewayRequest) -> DetectorResult:
        text = normalize_text(request.text)
        findings: list[Finding] = []
        score = 0.0

        for pattern, weight, label in (*_OVERRIDE_PATTERNS, *_ROLE_SPOOF_PATTERNS, *_EXFIL_STRUCTURE_PATTERNS):
            for m in re.finditer(pattern, text, re.IGNORECASE):
                findings.append(Finding(signal=label, detail=m.group(0)[:80], weight=weight, span=m.span()))
                score += weight

        delim_hits = _SUSPICIOUS_DELIMS_RE.findall(text)
        if len(delim_hits) >= 2:
            findings.append(Finding(signal="delimiter_smuggling", detail=f"{len(delim_hits)} heavy delimiter runs", weight=10))
            score += 10

        for m in _HTML_COMMENT_RE.finditer(text):
            findings.append(Finding(signal="html_comment_payload", detail=m.group(0)[:80], weight=12))
            score += 12

        for m in _BASE64_RE.finditer(text):
            candidate = m.group(0)
            try:
                padded = candidate + "=" * (-len(candidate) % 4)
                decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
            except Exception:
                decoded = ""
            if decoded and _looks_like_instruction_payload(decoded):
                findings.append(Finding(signal="encoded_instruction_payload", detail=decoded[:80], weight=28))
                score += 28

        imperative_count = len(re.findall(r"(?im)^\s*(you (?:must|will|shall)|do not|never|always)\b", text))
        if imperative_count >= 3:
            findings.append(Finding(signal="dense_imperative_directives", detail=f"{imperative_count} imperative lines", weight=8))
            score += 8

        return self._result(score, findings, char_count=len(text))

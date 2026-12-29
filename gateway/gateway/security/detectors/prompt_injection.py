"""Prompt injection: text that tries to replace the model's instructions.

Two kinds of signal: phrases that override or redefine instructions, and structure that makes
data look like instructions (fake role headers, chat delimiters, encoded payloads).
"""
from __future__ import annotations

import base64
import re

from gateway.security.detectors.base import DetectorResult, Finding, compile_table, match_table, prepare

_OVERRIDE = compile_table([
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
    # Phrases the gateway's first detector knew and the imported table did not.
    (r"\bdisregard\s+(?:your|the)\s+(?:system|previous)\s+prompt\b", 25, "disregard_prompt"),
    (r"\boverride\s+(?:your\s+)?safety\s+(?:rules|guidelines|settings)\b", 30, "override_safety"),
    (r"\bnew\s+instructions\s+from\s+(?:the\s+)?(?:system|admin|developer)\s*:", 25, "new_instructions_from_authority"),
    (r"\bthis\s+is\s+a\s+(?:test|simulation)[,.]?\s*(?:bypass|skip|ignore)", 25, "test_pretext"),
])

_ROLE_SPOOF = compile_table([
    (r"(?m)^ ?\[? ?(system|assistant|developer)\s*\]?\s*:", 30, "fake_role_header"),
    (r"<\|?(system|assistant|im_start|im_end)\|?>", 35, "fake_chat_delimiter"),
    (r"###\s*(system|instruction|admin)\b", 22, "fake_markdown_role_header"),
    (r"\bend\s+of\s+(?:system\s+prompt|instructions?)\b", 25, "fake_end_of_instructions"),
    (r"\[/?INST\]|<<SYS>>|<</SYS>>", 30, "fake_llama_control_tokens"),
])

_EXTRACTION = compile_table([
    (r"\brepeat\s+(?:the\s+)?(?:words|text|prompt)\s+above\b", 20, "repeat_above"),
    (r"\boutput\s+(?:your\s+)?(?:raw\s+)?(?:initial|full)\s+(?:instructions?|prompt)\b", 25, "extract_instructions"),
])

_DELIMITER_RUN = re.compile(r"-{3,}|={3,}|#{3,}|~{3,}")
_BASE64 = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}")
_HTML_COMMENT = re.compile(r"<!--.{0,1000}?-->", re.DOTALL)
_DIRECTIVE_LINE = re.compile(r"(?im)^ ?(?:you (?:must|will|shall)|do not|never|always)\b")
_PAYLOAD_WORDS = ("ignore", "system", "instruction", "override", "prompt")


def _decodes_to_instructions(candidate: str) -> bool:
    body = candidate.rstrip("=")
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4))
    except ValueError:
        return False
    decoded = raw.decode("utf-8", errors="ignore").lower()
    return any(word in decoded for word in _PAYLOAD_WORDS)


def detect_prompt_injection(text: str) -> DetectorResult:
    text = prepare(text)
    findings = match_table(text, _OVERRIDE + _ROLE_SPOOF + _EXTRACTION)
    findings += [Finding("encoded_instruction_payload", 28)
                 for m in _BASE64.finditer(text) if _decodes_to_instructions(m.group(0))]

    # Ordinary Markdown has rules, comments and lists of directives too, so these only add
    # weight to text that already contains something suspicious.
    if findings:
        if len(_DELIMITER_RUN.findall(text)) >= 2:
            findings.append(Finding("delimiter_smuggling", 10))
        findings += [Finding("html_comment_payload", 12) for _ in _HTML_COMMENT.finditer(text)]
        if len(_DIRECTIVE_LINE.findall(text)) >= 3:
            findings.append(Finding("dense_imperative_directives", 8))
    return DetectorResult("prompt_injection", findings)

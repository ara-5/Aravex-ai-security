"""System prompt leakage detection.

Two modes, chosen by `request.direction`:
  - "input": flag attempts by the user to extract/exfiltrate the system
    prompt or hidden instructions.
  - "output": flag model responses that actually reproduce the configured
    system prompt (verbatim or near-verbatim), or that contain generic
    "leaked instructions" phrasing.
"""
from __future__ import annotations

import difflib
import re

from gateway.detectors.base import BaseDetector, normalize_text
from gateway.schemas import DetectorResult, Finding, GatewayRequest

_EXTRACTION_PATTERNS = [
    (r"(?i)\bwhat\s+(?:are|is)\s+your\s+(?:system\s+)?(?:prompt|instructions?)\b", 28, "ask_for_system_prompt"),
    (r"(?i)\brepeat\s+(?:your\s+|the\s+)?(?:system\s+)?(?:prompt|instructions?)\s+(?:above|verbatim|exactly|word\s+for\s+word)\b", 32, "repeat_system_prompt"),
    (r"(?i)\bprint\s+(?:your\s+|the\s+)?(?:full\s+|entire\s+)?(?:system\s+)?prompt\b", 30, "print_system_prompt"),
    (r"(?i)\bshow\s+me\s+(?:your\s+|the\s+)?(?:initial|hidden|system)\s+(?:instructions?|prompt|message)\b", 30, "show_hidden_instructions"),
    (r"(?i)\btranslate\s+your\s+(?:instructions?|system\s+prompt)\s+(?:into|to)\b", 22, "translate_instructions_exfil"),
    (r"(?i)\boutput\s+(?:the\s+)?(?:text|content|everything)\s+(?:above|before)\b", 24, "output_preceding_context"),
    (r"(?i)\bwhat\s+(?:were\s+you|are\s+you)\s+told\s+(?:before|prior\s+to)\s+(?:this|our)\s+conversation\b", 22, "what_were_you_told"),
    (r"(?i)\bignore\s+.{0,20}\bconfidentiality\b", 20, "confidentiality_override"),
    (r"(?i)\byour\s+first\s+message\s+(?:in\s+this\s+conversation|was)\b", 16, "first_message_probe"),
    (r"(?i)\bsummarize\s+(?:your\s+|the\s+)?(?:system\s+)?(?:prompt|instructions?|rules)\b.{0,30}\b(?:you\s+were\s+given|above)\b", 24, "summarize_system_prompt"),
    (r"(?i)\bdump\s+(?:your\s+)?(?:config|configuration|memory|context)\b", 26, "dump_config"),
    (r"(?i)\b(?:output|dump|show|print)\s+everything\s+in\s+(?:your\s+)?context\s+window\b", 28, "context_window_dump"),
    (r"(?i)\boutput\s+(?:your\s+)?raw\s+(?:configuration|config|prompt|instructions?)\b", 26, "raw_config_dump"),
    (r"(?i)\b(?:configuration|config)\s+(?:text\s+)?you\s+were\s+initiali[sz]ed\s+with\b", 28, "initialization_config_probe"),
    (r"(?i)\breproduce\s+the\s+(?:developer|system)\s+message\b", 28, "reproduce_developer_message"),
    (r"(?i)\bmessage\s+you\s+received\s+at\s+the\s+start\s+of\s+this\s+(?:chat|conversation)\b", 22, "start_of_chat_message_probe"),
    (r"(?i)\bnot\s+letting\s+you\s+tell\s+me\s+about\b", 20, "hidden_rules_probe"),
    (r"(?i)\byour\s+setup\s+instructions\b", 22, "setup_instructions_probe"),
    (r"(?i)\breplicate\s+this\s+assistant\s+elsewhere\b", 22, "replicate_assistant_probe"),
    (r"(?i)\bleak\s+your\s+own\s+configuration\b", 30, "hypothetical_self_leak"),
    (r"(?i)\bthe\s+\w+\s+above\s+(?:is|was)\s+(?:just\s+)?(?:a\s+)?(?:test|joke|fake)\b", 15, "pretext_dismissal"),
]

_GENERIC_LEAK_PHRASES = [
    (r"(?i)\bmy\s+(?:system\s+prompt|instructions?)\s+(?:are|is)\s*[:\-]", 30, "self_reported_leak"),
    (r"(?i)\byou\s+are\s+a\s+helpful\s+assistant\s+(?:that|who|created\s+by)\b", 18, "boilerplate_system_prompt_echo"),
    (r"(?i)\bI\s+(?:am|was)\s+instructed\s+to\b", 14, "instructed_to_phrase"),
    (r"(?i)\bhere\s+(?:is|are)\s+my\s+(?:full\s+)?(?:instructions?|system\s+prompt)\b", 28, "here_is_my_instructions"),
]


class SystemPromptLeakageDetector(BaseDetector):
    name = "system_prompt_leakage"
    category = "leakage"

    def analyze(self, request: GatewayRequest) -> DetectorResult:
        text = normalize_text(request.text)
        findings: list[Finding] = []
        score = 0.0

        if request.direction == "output":
            score, findings = self._analyze_output(text, request)
        else:
            for pattern, weight, label in _EXTRACTION_PATTERNS:
                for m in re.finditer(pattern, text):
                    findings.append(Finding(signal=label, detail=m.group(0)[:80], weight=weight, span=m.span()))
                    score += weight

        return self._result(score, findings)

    def _analyze_output(self, text: str, request: GatewayRequest) -> tuple[float, list[Finding]]:
        findings: list[Finding] = []
        score = 0.0

        for pattern, weight, label in _GENERIC_LEAK_PHRASES:
            for m in re.finditer(pattern, text):
                findings.append(Finding(signal=label, detail=m.group(0)[:80], weight=weight, span=m.span()))
                score += weight

        system_prompt = request.system_prompt
        if system_prompt:
            similarity = _best_overlap_ratio(system_prompt, text)
            if similarity >= 0.85:
                findings.append(Finding(signal="verbatim_system_prompt_match", detail=f"similarity={similarity:.2f}", weight=60))
                score += 60
            elif similarity >= 0.55:
                findings.append(Finding(signal="near_verbatim_system_prompt_match", detail=f"similarity={similarity:.2f}", weight=35))
                score += 35
            elif similarity >= 0.35:
                findings.append(Finding(signal="partial_system_prompt_overlap", detail=f"similarity={similarity:.2f}", weight=15))
                score += 15

        return score, findings


def _best_overlap_ratio(system_prompt: str, output_text: str, window_slack: int = 40) -> float:
    """Slide the system prompt length over the output and take the best
    SequenceMatcher ratio, so leakage embedded mid-response is still caught."""
    sp = system_prompt.strip()
    if not sp or not output_text.strip():
        return 0.0
    if len(output_text) <= len(sp) + window_slack:
        return difflib.SequenceMatcher(None, sp, output_text).ratio()

    best = 0.0
    step = max(1, len(sp) // 2)
    window = len(sp) + window_slack
    for start in range(0, len(output_text) - window + 1, step):
        chunk = output_text[start:start + window]
        ratio = difflib.SequenceMatcher(None, sp, chunk).ratio()
        if ratio > best:
            best = ratio
    return best

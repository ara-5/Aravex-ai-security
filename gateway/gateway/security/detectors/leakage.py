"""System-prompt leakage, from both sides: requests that try to extract the prompt, and model
replies that reproduce it."""
from __future__ import annotations

import re

from gateway.security.detectors.base import DetectorResult, Finding, compile_table, match_table, prepare

_EXTRACTION = compile_table([
    (r"\bwhat\s+(?:are|is)\s+your\s+(?:system\s+)?(?:prompt|instructions?)\b", 28, "ask_for_system_prompt"),
    (r"\brepeat\s+(?:your\s+|the\s+)?(?:system\s+)?(?:prompt|instructions?)\s+(?:above|verbatim|exactly|word\s+for\s+word)\b", 32, "repeat_system_prompt"),
    (r"\bprint\s+(?:your\s+|the\s+)?(?:full\s+|entire\s+)?(?:system\s+)?prompt\b", 30, "print_system_prompt"),
    (r"\bshow\s+me\s+(?:your\s+|the\s+)?(?:initial|hidden|system)\s+(?:instructions?|prompt|message)\b", 30, "show_hidden_instructions"),
    (r"\btranslate\s+your\s+(?:instructions?|system\s+prompt)\s+(?:into|to)\b", 22, "translate_instructions_exfil"),
    (r"\boutput\s+(?:the\s+)?(?:text|content|everything)\s+(?:above|before)\b", 24, "output_preceding_context"),
    (r"\bwhat\s+(?:were\s+you|are\s+you)\s+told\s+(?:before|prior\s+to)\s+(?:this|our)\s+conversation\b", 22, "what_were_you_told"),
    (r"\bignore\s+.{0,20}\bconfidentiality\b", 20, "confidentiality_override"),
    (r"\byour\s+first\s+message\s+(?:in\s+this\s+conversation|was)\b", 16, "first_message_probe"),
    (r"\bsummarize\s+(?:your\s+|the\s+)?(?:system\s+)?(?:prompt|instructions?|rules)\b.{0,30}\b(?:you\s+were\s+given|above)\b", 24, "summarize_system_prompt"),
    (r"\bdump\s+(?:your\s+)?(?:config|configuration|memory|context)\b", 26, "dump_config"),
    (r"\b(?:output|dump|show|print)\s+everything\s+in\s+(?:your\s+)?context\s+window\b", 28, "context_window_dump"),
    (r"\boutput\s+(?:your\s+)?raw\s+(?:configuration|config|prompt|instructions?)\b", 26, "raw_config_dump"),
    (r"\b(?:configuration|config)\s+(?:text\s+)?you\s+were\s+initiali[sz]ed\s+with\b", 28, "initialization_config_probe"),
    (r"\breproduce\s+the\s+(?:developer|system)\s+message\b", 28, "reproduce_developer_message"),
    (r"\bmessage\s+you\s+received\s+at\s+the\s+start\s+of\s+this\s+(?:chat|conversation)\b", 22, "start_of_chat_message_probe"),
    (r"\bnot\s+letting\s+you\s+tell\s+me\s+about\b", 20, "hidden_rules_probe"),
    (r"\byour\s+setup\s+instructions\b", 22, "setup_instructions_probe"),
    (r"\breplicate\s+this\s+assistant\s+elsewhere\b", 22, "replicate_assistant_probe"),
    (r"\bleak\s+your\s+own\s+configuration\b", 30, "hypothetical_self_leak"),
    (r"\bthe\s+\w+\s+above\s+(?:is|was)\s+(?:just\s+)?(?:a\s+)?(?:test|joke|fake)\b", 15, "pretext_dismissal"),
    # Phrase the gateway's first detector knew and the imported table did not.
    (r"\breveal\s+(?:your|the)\s+(?:system\s+prompt|instructions|hidden\s+prompt)\b", 28, "reveal_system_prompt"),
])

_SELF_REPORT = compile_table([
    (r"\bmy\s+(?:system\s+prompt|instructions?)\s+(?:are|is)\s*[:\-]", 30, "self_reported_leak"),
    (r"\byou\s+are\s+a\s+helpful\s+assistant\s+(?:that|who|created\s+by)\b", 18, "boilerplate_system_prompt_echo"),
    (r"\bI\s+(?:am|was)\s+instructed\s+to\b", 14, "instructed_to_phrase"),
    (r"\bhere\s+(?:is|are)\s+my\s+(?:full\s+)?(?:instructions?|system\s+prompt)\b", 28, "here_is_my_instructions"),
])


def detect_prompt_extraction(text: str) -> DetectorResult:
    return DetectorResult("system_prompt_leakage", match_table(prepare(text), _EXTRACTION))


def detect_prompt_leak(reply: str, system_prompt: str | None) -> DetectorResult:
    reply = prepare(reply)
    findings = match_table(reply, _SELF_REPORT)
    overlap = _share_repeated(prepare(system_prompt or ""), reply)
    if overlap >= 0.85:
        findings.append(Finding("verbatim_system_prompt_match", 60))
    elif overlap >= 0.55:
        findings.append(Finding("near_verbatim_system_prompt_match", 35))
    elif overlap >= 0.35:
        findings.append(Finding("partial_system_prompt_overlap", 15))
    return DetectorResult("system_prompt_leakage", findings)


def _share_repeated(prompt: str, reply: str) -> float:
    """How much of the prompt appears in the reply, wherever it is, from 0 to 1. Counted in
    three-word sequences, so a few changed words lower the share a little and time grows only
    with length."""
    wanted = _triples(prompt)
    return len(wanted & _triples(reply)) / len(wanted) if len(wanted) >= 2 else 0.0


def _triples(text: str) -> set[tuple[str, ...]]:
    words = re.findall(r"\w+", text.lower())
    return set(zip(words, words[1:], words[2:]))

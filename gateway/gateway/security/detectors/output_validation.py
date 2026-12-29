"""Unsafe content on its way out: markup that would run where it is displayed, and Markdown links
or images that carry data to someone else's server (a common end point of indirect injection)."""
from __future__ import annotations

import re

from gateway.security.detectors.base import DetectorResult, Finding, compile_table, match_table, prepare

_UNSAFE = compile_table([
    (r"<script\b|\bjavascript:|\bon(?:error|load|click)\s?=(?!\s?\{)", 35, "markup_injection"),
    (r"!?\[[^\]\n]{0,200}\]\(https?://[^)\s]{1,2000}?[?&](?:data|token|secret|key|q|query|content|session|cmd)=",
     50, "markdown_exfiltration_attempt"),
])
_REPEATED_WORD = re.compile(r"\b(\w{1,40})(?:\s\1\b){6,}", re.IGNORECASE)


def detect_unsafe_output(text: str) -> DetectorResult:
    text = prepare(text)
    findings = match_table(text, _UNSAFE)
    if _REPEATED_WORD.search(text):
        findings.append(Finding("degenerate_repetition", 8))
    return DetectorResult("output_validation", findings)

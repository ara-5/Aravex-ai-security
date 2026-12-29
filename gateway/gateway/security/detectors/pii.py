"""Secrets and personal data, with redaction.

Two groups. Secrets and regulated identifiers are a data-loss risk wherever they show up. Contact
details (CONTACT_DETAILS) are part of normal work: an email agent handles addresses all day. They
are reported and redacted, but callers should not treat them as a reason to stop an action.
"""
from __future__ import annotations

import re

from gateway.security.detectors.base import DetectorResult, Finding, normalize

CONTACT_DETAILS = frozenset({"email", "phone_number", "ip_address", "street_address", "date_of_birth"})

# (pattern, signal, weight, replacement). Quantifiers are bounded so long input stays cheap.
_PATTERNS = [(re.compile(pattern), signal, weight, replacement) for pattern, signal, weight, replacement in [
    # Secrets and regulated identifiers
    (r"(?:AKIA|ASIA)[0-9A-Z]{16}", "aws_access_key", 40, "[AWS_KEY_REDACTED]"),
    (r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})", "github_token", 40, "[TOKEN_REDACTED]"),
    (r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|bearer)\s{0,5}[:=]\s{0,5}['\"]?[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)*",
     "api_key_or_token", 32, "[SECRET_REDACTED]"),
    (r"(?i)\bpassword\s{0,5}[:=]\s{0,5}['\"]?\S{6,}", "password_in_text", 22, "[PASSWORD_REDACTED]"),
    (r"-----BEGIN (?:[A-Z]{2,10} ){0,2}PRIVATE KEY(?: BLOCK)?-----", "private_key_block", 45, "[PRIVATE_KEY_REDACTED]"),
    (r"\b\d{3}-\d{2}-\d{4}\b", "ssn", 35, "[SSN_REDACTED]"),
    # At least one digit, or "passport renewal" is a passport number.
    (r"(?i)\bpassport\s{1,5}(?:number|no\.?|#)?\s{0,5}[:-]?\s{0,5}(?=[A-Z]{0,8}\d)[A-Z0-9]{6,9}\b",
     "passport_number", 24, "[PASSPORT_REDACTED]"),
    (r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}\b", "iban", 26, "[IBAN_REDACTED]"),
    (r"(?i)\bMRN\b[:\s]{0,5}\d{5,10}\b", "medical_record_number", 22, "[MRN_REDACTED]"),
    # Contact details
    (r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}\b", "email", 12, "[EMAIL_REDACTED]"),
    (r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)", "phone_number", 10, "[PHONE_REDACTED]"),
    (r"(?<!\d)\+\d{1,3}[\s.-]?\d{3,4}[\s.-]?\d{5,7}(?!\d)", "phone_number", 10, "[PHONE_REDACTED]"),
    (r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", "ip_address", 6, "[IP_REDACTED]"),
    (r"\b(?:0?[1-9]|1[0-2])[/-](?:0?[1-9]|[12]\d|3[01])[/-](?:19|20)\d{2}\b", "date_of_birth", 14, "[DOB_REDACTED]"),
    (r"(?i)\bDOB\b[:\s]{1,5}(?:19|20)\d{2}-\d{2}-\d{2}\b", "date_of_birth", 14, "[DOB_REDACTED]"),
    (r"\b\d{1,5}\s(?:[A-Z][a-z]{1,20}\s){1,4}"
     r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Terrace|Ter|Way|Place|Pl|Circle|Cir)\b",
     "street_address", 12, "[ADDRESS_REDACTED]"),
]]

_CARD = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")


def _luhn_valid(number: str) -> bool:
    total = 0
    for i, digit in enumerate(int(c) for c in reversed(number) if c.isdigit()):
        doubled = digit * 2 if i % 2 else digit
        total += doubled - 9 if doubled > 9 else doubled
    return total % 10 == 0


def detect_pii(text: str) -> DetectorResult:
    text = normalize(text)
    findings: list[Finding] = []
    spans: list[tuple[int, int, str]] = []

    for pattern, signal, weight, replacement in _PATTERNS:
        for m in pattern.finditer(text):
            findings.append(Finding(signal, weight))
            spans.append((*m.span(), replacement))
    for m in _CARD.finditer(text):
        if _luhn_valid(m.group(0)):
            findings.append(Finding("credit_card_number", 38))
            spans.append((*m.span(), "[CARD_REDACTED]"))

    if len({f.signal for f in findings}) >= 3:
        findings.append(Finding("multi_category_pii_bundle", 10))
    return DetectorResult("pii", findings, redacted_text=_redact(text, spans) if spans else None)


def _redact(text: str, spans: list[tuple[int, int, str]]) -> str:
    """Replace every span. Overlapping spans are merged and take the label of the longest one, so
    no part of a match is left behind."""
    out, cursor = [], 0
    merged: list[tuple[int, int, str, int]] = []
    for start, end, label in sorted(spans):
        if merged and start < merged[-1][1]:
            m_start, m_end, m_label, m_len = merged[-1]
            if end - start > m_len:
                m_label, m_len = label, end - start
            merged[-1] = (m_start, max(m_end, end), m_label, m_len)
        else:
            merged.append((start, end, label, end - start))
    for start, end, label, _ in merged:
        out += [text[cursor:start], label]
        cursor = end
    return "".join(out) + text[cursor:]

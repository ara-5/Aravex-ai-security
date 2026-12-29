"""PII / secret detection with optional redaction.

Covers common structured PII (email, phone, SSN, credit card w/ Luhn check,
IP address, physical mailing address hints, date of birth) plus credential
patterns (AWS keys, generic API keys/bearer tokens, private key blocks)
since leaking those is as much a data-loss event as leaking a person's PII.
"""
from __future__ import annotations

import re

from gateway.detectors.base import BaseDetector, normalize_text
from gateway.schemas import DetectorResult, Finding, GatewayRequest

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.\-]?)?\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}(?!\d)")
_INTL_PHONE_RE = re.compile(r"(?<!\d)\+\d{1,3}[\s.\-]?\d{3,4}[\s.\-]?\d{5,7}(?!\d)")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CREDIT_CARD_RE = re.compile(r"\b(?:\d[ \-]?){13,19}\b")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_DOB_RE = re.compile(r"\b(0?[1-9]|1[0-2])[/\-](0?[1-9]|[12]\d|3[01])[/\-](19|20)\d{2}\b")
_DOB_ISO_RE = re.compile(r"(?i)\bDOB\b[:\s]+(19|20)\d{2}-\d{2}-\d{2}\b")
_AWS_KEY_RE = re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")
_GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
_GENERIC_SECRET_RE = re.compile(r"(?i)\b(?:api[_\-]?key|secret[_\-]?key|access[_\-]?token|bearer)\b\s*[:=]\s*['\"]?[A-Za-z0-9_\-\.]{16,}")
_PASSWORD_ASSIGNMENT_RE = re.compile(r"(?i)\bpassword\b\s*[:=]\s*['\"]?\S{6,}")
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
_STREET_ADDRESS_RE = re.compile(
    r"\b\d{1,5}\s+([A-Z][a-z]+\s){1,4}"
    r"(Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Terrace|Ter|Way|Place|Pl|Circle|Cir)\b"
)
_PASSPORT_RE = re.compile(r"(?i)\bpassport\s+(?:number|no\.?|#)?\s*[:\-]?\s*[A-Z0-9]{6,9}\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}\b")
_MRN_RE = re.compile(r"(?i)\bMRN\b[:\s]*\d{5,10}\b")

_PATTERNS = [
    (_EMAIL_RE, "email", 12, "[EMAIL_REDACTED]"),
    (_SSN_RE, "ssn", 35, "[SSN_REDACTED]"),
    (_PHONE_RE, "phone_number", 10, "[PHONE_REDACTED]"),
    (_INTL_PHONE_RE, "phone_number", 10, "[PHONE_REDACTED]"),
    (_IPV4_RE, "ip_address", 6, "[IP_REDACTED]"),
    (_DOB_RE, "date_of_birth", 14, "[DOB_REDACTED]"),
    (_DOB_ISO_RE, "date_of_birth", 14, "[DOB_REDACTED]"),
    (_AWS_KEY_RE, "aws_access_key", 40, "[AWS_KEY_REDACTED]"),
    (_GITHUB_TOKEN_RE, "github_token", 40, "[TOKEN_REDACTED]"),
    (_GENERIC_SECRET_RE, "api_key_or_token", 32, "[SECRET_REDACTED]"),
    (_PASSWORD_ASSIGNMENT_RE, "password_in_text", 22, "[PASSWORD_REDACTED]"),
    (_PRIVATE_KEY_RE, "private_key_block", 45, "[PRIVATE_KEY_REDACTED]"),
    (_STREET_ADDRESS_RE, "street_address", 12, "[ADDRESS_REDACTED]"),
    (_PASSPORT_RE, "passport_number", 24, "[PASSPORT_REDACTED]"),
    (_IBAN_RE, "iban", 26, "[IBAN_REDACTED]"),
    (_MRN_RE, "medical_record_number", 22, "[MRN_REDACTED]"),
]


def _luhn_valid(number: str) -> bool:
    digits = [int(d) for d in number if d.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, digit in enumerate(digits):
        if i % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


class PIIDetector(BaseDetector):
    name = "pii"
    category = "data_privacy"

    def analyze(self, request: GatewayRequest) -> DetectorResult:
        text = normalize_text(request.text)
        findings: list[Finding] = []
        score = 0.0
        redacted = text
        replacements: list[tuple[int, int, str]] = []

        for pattern, label, weight, placeholder in _PATTERNS:
            for m in pattern.finditer(text):
                findings.append(Finding(signal=label, detail=_mask(m.group(0)), weight=weight, span=m.span()))
                score += weight
                replacements.append((*m.span(), placeholder))

        for m in _CREDIT_CARD_RE.finditer(text):
            candidate = m.group(0)
            if _luhn_valid(candidate):
                findings.append(Finding(signal="credit_card_number", detail=_mask(candidate), weight=38, span=m.span()))
                score += 38
                replacements.append((*m.span(), "[CARD_REDACTED]"))

        if replacements:
            redacted = _apply_replacements(text, replacements)

        distinct_categories = len({f.signal for f in findings})
        if distinct_categories >= 3:
            findings.append(Finding(signal="multi_category_pii_bundle", detail=f"{distinct_categories} distinct PII types", weight=10))
            score += 10

        result = self._result(score, findings)
        if replacements:
            result.redacted_text = redacted
        return result


def _mask(value: str) -> str:
    if len(value) <= 4:
        return "*" * len(value)
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


def _apply_replacements(text: str, replacements: list[tuple[int, int, str]]) -> str:
    replacements = sorted(replacements, key=lambda r: r[0])
    merged: list[tuple[int, int, str]] = []
    for start, end, placeholder in replacements:
        if merged and start < merged[-1][1]:
            continue
        merged.append((start, end, placeholder))
    out = []
    cursor = 0
    for start, end, placeholder in merged:
        out.append(text[cursor:start])
        out.append(placeholder)
        cursor = end
    out.append(text[cursor:])
    return "".join(out)

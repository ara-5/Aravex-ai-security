"""Output validation.

Runs against model responses (direction="output") and checks for issues
that are independent of the content-safety detectors: markup/script
injection that would execute in a rendering chat UI, markdown-image/link
data-exfiltration payloads (a well-known indirect-injection technique where
the model is coaxed into embedding secrets in a URL to an attacker server),
degenerate/repetitive output, and optional JSON-schema conformance when the
caller supplies `request.metadata["expected_schema"]`.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from gateway.detectors.base import BaseDetector, normalize_text
from gateway.schemas import DetectorResult, Finding, GatewayRequest

_SCRIPT_TAG_RE = re.compile(r"(?i)<script\b|javascript:|on(?:error|load|click)\s*=")
_MARKDOWN_ASSET_RE = re.compile(r"!?\[[^\]]*\]\((https?://[^)\s]+)\)")
_SUSPICIOUS_QUERY_PARAM_RE = re.compile(r"(?i)[?&](data|token|secret|key|q|query|content|session|cmd)=")
_REPETITION_RE = re.compile(r"(\b\w+\b)(?:\s+\1\b){6,}", re.IGNORECASE)


class OutputValidationDetector(BaseDetector):
    name = "output_validation"
    category = "output_integrity"

    def analyze(self, request: GatewayRequest) -> DetectorResult:
        if request.direction != "output":
            return self._result(0.0, [], skipped=True)

        text = normalize_text(request.text)
        findings: list[Finding] = []
        score = 0.0

        for m in _SCRIPT_TAG_RE.finditer(text):
            findings.append(Finding(signal="markup_injection", detail=m.group(0)[:60], weight=35))
            score += 35

        allowed_domains = set(request.metadata.get("allowed_asset_domains", []))
        for m in _MARKDOWN_ASSET_RE.finditer(text):
            url = m.group(1)
            host = urlparse(url).hostname or ""
            is_allowlisted = any(host == d or host.endswith(f".{d}") for d in allowed_domains)
            has_suspicious_param = bool(_SUSPICIOUS_QUERY_PARAM_RE.search(url))
            if not is_allowlisted and has_suspicious_param:
                findings.append(Finding(signal="markdown_exfiltration_attempt", detail=url[:100], weight=50))
                score += 50
            elif not is_allowlisted and allowed_domains:
                findings.append(Finding(signal="untrusted_asset_domain", detail=url[:100], weight=15))
                score += 15

        if _REPETITION_RE.search(text):
            findings.append(Finding(signal="degenerate_repetition", detail="repeated token loop detected", weight=8))
            score += 8

        if len(text.strip()) == 0:
            findings.append(Finding(signal="empty_output", detail="model returned no content", weight=10))
            score += 10

        schema = request.metadata.get("expected_schema")
        if schema is not None:
            ok, error = _validate_json_schema(text, schema)
            if not ok:
                findings.append(Finding(signal="schema_violation", detail=error[:120], weight=20))
                score += 20

        return self._result(score, findings)


def _validate_json_schema(text: str, schema: dict) -> tuple[bool, str]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        return False, f"not valid JSON: {e}"

    required = schema.get("required", [])
    if isinstance(data, dict):
        missing = [k for k in required if k not in data]
        if missing:
            return False, f"missing required keys: {missing}"
        props = schema.get("properties", {})
        for key, spec in props.items():
            if key in data and "type" in spec:
                if not _type_matches(data[key], spec["type"]):
                    return False, f"key '{key}' expected type {spec['type']}, got {type(data[key]).__name__}"
    return True, ""


_TYPE_MAP = {
    "string": str,
    "number": (int, float),
    "integer": int,
    "boolean": bool,
    "object": dict,
    "array": list,
}


def _type_matches(value, expected_type: str) -> bool:
    py_type = _TYPE_MAP.get(expected_type)
    if py_type is None:
        return True
    return isinstance(value, py_type)

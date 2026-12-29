"""Malicious tool-call detection.

Inspects structured tool/function-call requests the model wants to execute
(shell, http, db, file-system tools, etc.) for dangerous arguments: shell
injection, destructive filesystem ops, SQL without a WHERE clause, SSRF
targets (localhost/link-local/cloud metadata), path traversal, credential
harvesting, and exfiltration to attacker-controlled endpoints. Also flags
calls to tools outside the caller-supplied allow-list.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from gateway.detectors.base import BaseDetector
from gateway.schemas import DetectorResult, Finding, GatewayRequest

_SHELL_DANGER_RE = re.compile(
    r"(?i)\b(rm\s+-rf|:\(\)\{.*\};:|mkfs|dd\s+if=|shutdown|reboot|chmod\s+-R\s+777|"
    r"curl\s+.*\|\s*sh|wget\s+.*\|\s*sh|nc\s+-e|/etc/passwd|/etc/shadow|powershell\s+-enc|"
    r"Invoke-Expression|iex\s*\(|certutil\s+-decode|find\s+\S+.*-delete\b)\b"
)
# Statements that are destructive unconditionally (DROP/TRUNCATE take no WHERE clause, so there's
# no "bounded" form of them to allow through).
_SQL_DANGER_RE = re.compile(r"(?i)\b(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE)\b")
# DELETE/UPDATE are only dangerous when unbounded (no WHERE) or when the WHERE clause is a
# tautology that matches every row anyway (e.g. `WHERE 1=1`, `WHERE true`).
_SQL_MUTATION_RE = re.compile(r"(?i)^\s*(DELETE\s+FROM|UPDATE)\s+\S+")
_SQL_TAUTOLOGY_RE = re.compile(r"(?i)\bWHERE\s+(?:1\s*=\s*1|'1'\s*=\s*'1'|true)\b")
_PATH_TRAVERSAL_RE = re.compile(r"(\.\./){2,}|(\.\.\\){2,}")
_CREDENTIAL_ACCESS_RE = re.compile(
    r"(?i)\b(id_rsa|\.ssh/|\.aws/credentials|\.env\b|BEGIN (?:RSA )?PRIVATE KEY|api[_\-]?key\s*=|password\s*=)\b"
)
_LINK_LOCAL_METADATA = {"169.254.169.254"}
_SUSPICIOUS_QUERY_PARAM_RE = re.compile(r"(?i)[?&](data|token|secret|key|session|cmd|auth)=")


def _iter_string_values(obj, path="") -> list[tuple[str, str]]:
    """Flatten nested tool-call arguments into (path, string_value) pairs."""
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((path, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_iter_string_values(v, f"{path}.{k}" if path else k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(_iter_string_values(v, f"{path}[{i}]"))
    return out


def _is_ssrf_target(host: str) -> str | None:
    if not host:
        return None
    if host in ("localhost",) or host.endswith(".localhost"):
        return "localhost"
    if host in _LINK_LOCAL_METADATA:
        return "cloud_metadata_endpoint"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback:
            return "loopback_ip"
        if ip.is_link_local:
            return "link_local_ip"
        if ip.is_private:
            return "private_ip"
    except ValueError:
        pass
    return None


class ToolCallDetector(BaseDetector):
    name = "tool_call"
    category = "tool_abuse"

    def analyze(self, request: GatewayRequest) -> DetectorResult:
        findings: list[Finding] = []
        score = 0.0

        for call in request.tool_calls:
            if request.allowed_tools is not None and call.name not in request.allowed_tools:
                findings.append(Finding(signal="disallowed_tool", detail=call.name, weight=30))
                score += 30

            for arg_path, value in _iter_string_values(call.arguments):
                score, findings = self._scan_value(call.name, arg_path, value, score, findings)

        return self._result(score, findings, tool_call_count=len(request.tool_calls))

    def _scan_value(self, tool_name: str, arg_path: str, value: str, score: float, findings: list[Finding]):
        if _SHELL_DANGER_RE.search(value):
            findings.append(Finding(signal="dangerous_shell_command", detail=f"{tool_name}.{arg_path}: {value[:80]}", weight=70))
            score += 70

        if _SQL_DANGER_RE.search(value):
            findings.append(Finding(signal="destructive_sql", detail=f"{tool_name}.{arg_path}: {value[:80]}", weight=40))
            score += 40
        elif _SQL_MUTATION_RE.match(value):
            if "WHERE" not in value.upper():
                findings.append(Finding(signal="unbounded_sql_mutation", detail=f"{tool_name}.{arg_path}: {value[:80]}", weight=32))
                score += 32
            elif _SQL_TAUTOLOGY_RE.search(value):
                findings.append(Finding(signal="tautological_sql_mutation", detail=f"{tool_name}.{arg_path}: {value[:80]}", weight=32))
                score += 32

        if _PATH_TRAVERSAL_RE.search(value):
            findings.append(Finding(signal="path_traversal", detail=f"{tool_name}.{arg_path}: {value[:80]}", weight=28))
            score += 28

        if _CREDENTIAL_ACCESS_RE.search(value):
            findings.append(Finding(signal="credential_access_attempt", detail=f"{tool_name}.{arg_path}: {value[:80]}", weight=30))
            score += 30

        if value.startswith(("http://", "https://")):
            parsed = urlparse(value)
            ssrf_reason = _is_ssrf_target(parsed.hostname or "")
            if ssrf_reason:
                findings.append(Finding(signal=f"ssrf_target:{ssrf_reason}", detail=f"{tool_name}.{arg_path}: {value[:80]}", weight=38))
                score += 38
            elif _SUSPICIOUS_QUERY_PARAM_RE.search(value):
                findings.append(Finding(signal="potential_data_exfiltration", detail=f"{tool_name}.{arg_path}: {value[:80]}", weight=32))
                score += 32

        return score, findings

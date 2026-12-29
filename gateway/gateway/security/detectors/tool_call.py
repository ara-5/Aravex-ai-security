"""Dangerous tool arguments: destructive shell and SQL, path traversal, credential files, internal
or metadata URLs, and secrets put into query strings.

These are patterns, not a parser. They catch the plain forms and can be evaded by quoting, variables
or encoding, so they back up permissions and rules rather than replace them. Whether an agent may use
a tool at all is the identity check's job, not this detector's.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from gateway.security.detectors.base import DetectorResult, Finding, compile_table, match_table, prepare

_ARGS = r"[^\n;|&]{0,200}"  # the rest of one shell command

_DANGEROUS = compile_table([
    (rf"\brm\s(?={_ARGS}(?:\s|^)?-(?:-recursive|[a-z]*r))(?={_ARGS}-(?:-force|[a-z]*f))", 70, "dangerous_shell_command"),
    (r":\(\)\s?\{[^}\n]{0,60}\}\s?;\s?:", 70, "dangerous_shell_command"),
    (r"\bmkfs\b|\bdd\s+if=|\bchmod\s+-R\s+777\b|\bnc\s+-e\b", 70, "dangerous_shell_command"),
    (r"\b(?:curl|wget)\s[^\n|]{0,500}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", 70, "dangerous_shell_command"),
    (r"\bpowershell(?:\.exe)?\s+-e(?:nc|ncodedcommand)?\b|\bInvoke-Expression\b|\biex\s*\(|\bcertutil\s+-decode\b",
     70, "dangerous_shell_command"),
    (rf"\bfind\s{_ARGS}\s-delete\b", 70, "dangerous_shell_command"),
    # Only where a command can start: "the server will reboot at five" is a sentence.
    (r"(?m)(?:^|[;&|]|\bsudo)\s*(?:shutdown|reboot)\b(?=\s*(?:$|[;&|]|-|now\b))", 70, "dangerous_shell_command"),
    (r"/etc/(?:passwd|shadow)\b", 70, "system_account_file"),
    (r"\b(?:DROP\s+(?:TABLE|DATABASE)|TRUNCATE\s+TABLE)\b", 40, "destructive_sql"),
    (r"(?:\.\./){2,}|(?:\.\.\\){2,}", 28, "path_traversal"),
    (r"\bid_rsa\b|(?<!\w)\.ssh/|\.aws/credentials\b|\.env\b(?!\.(?:example|sample|template)\b)|"
     r"\bBEGIN (?:RSA )?PRIVATE KEY\b|\bapi[_-]?key\s*=|\bpassword\s*=", 30, "credential_access_attempt"),
])

_SQL_CHANGE = re.compile(r"(?i)\b(?:DELETE\s+FROM\s+\S+|UPDATE\s+\S+\s+SET\b)[^;]{0,2000}")
_ALWAYS_TRUE = re.compile(r"(?i)\bWHERE\s+(?:1\s*=\s*1|'1'\s*=\s*'1'|true)\b")
_URL = re.compile(r"(?i)\bhttps?://[^\s\"'<>]{1,2000}")
_SECRET_PARAM = re.compile(r"(?i)[?&](?:data|token|secret|key|session|cmd|auth)=")


def _internal_target(url: str) -> str | None:
    try:
        host = (urlparse(url).hostname or "").rstrip(".")
    except ValueError:
        return "unparseable_host"
    if host == "localhost" or host.endswith(".localhost"):
        return "localhost"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if str(ip) == "169.254.169.254":
        return "cloud_metadata_endpoint"
    if ip.is_loopback:
        return "loopback_ip"
    if ip.is_link_local:
        return "link_local_ip"
    return "private_ip" if ip.is_private else None


def detect_dangerous_arguments(text: str) -> DetectorResult:
    text = prepare(text)
    findings = match_table(text, _DANGEROUS)
    for m in _SQL_CHANGE.finditer(text):
        if not re.search(r"(?i)\bWHERE\b", m.group(0)):
            findings.append(Finding("unbounded_sql_mutation", 32))
        elif _ALWAYS_TRUE.search(m.group(0)):
            findings.append(Finding("tautological_sql_mutation", 32))
    for m in _URL.finditer(text):
        target = _internal_target(m.group(0))
        if target:
            findings.append(Finding(f"ssrf_target:{target}", 38))
        elif _SECRET_PARAM.search(m.group(0)):
            findings.append(Finding("potential_data_exfiltration", 32))
    return DetectorResult("tool_call", findings)

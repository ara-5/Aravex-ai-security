"""What the text detectors share.

A detector is a table of weighted patterns. It turns text into findings; scoring.py decides what
the findings are worth. Findings carry a signal name and never the matched text, so a secret that
is caught does not end up in the audit log.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

_ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")
_WHITESPACE_RUN = re.compile(r"\s+")

PatternTable = list[tuple[re.Pattern, float, str]]


@dataclass(frozen=True)
class Finding:
    signal: str
    weight: float


@dataclass
class DetectorResult:
    detector: str
    findings: list[Finding] = field(default_factory=list)
    redacted_text: str | None = None

    @property
    def score(self) -> float:
        """0-100, higher is more suspicious."""
        return min(100.0, sum(f.weight for f in self.findings))

    @property
    def signals(self) -> list[str]:
        """Each signal once, in the order found."""
        return list(dict.fromkeys(f.signal for f in self.findings))


def normalize(text: str) -> str:
    """Undo lookalike characters and remove the invisible ones used to split up keywords."""
    return _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text or ""))


def prepare(text: str) -> str:
    """normalize(), plus every run of whitespace cut to one space or newline. Padding then cannot
    hide a phrase, or make the patterns take quadratic time."""
    return _WHITESPACE_RUN.sub(lambda m: "\n" if "\n" in m.group(0) else " ", normalize(text))


def compile_table(rows: list[tuple[str, float, str]]) -> PatternTable:
    return [(re.compile(pattern, re.IGNORECASE), weight, signal) for pattern, weight, signal in rows]


def match_table(text: str, table: PatternTable) -> list[Finding]:
    return [Finding(signal, weight) for pattern, weight, signal in table for _ in pattern.finditer(text)]

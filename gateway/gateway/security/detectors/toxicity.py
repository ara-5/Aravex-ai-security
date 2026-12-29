"""Toxic content, from a weighted word list (toxicity_lexicon.json). A transparent baseline, not a
substitute for a trained classifier."""
from __future__ import annotations

import json
import re
from pathlib import Path

from gateway.security.detectors.base import DetectorResult, Finding, prepare

_LEXICON = json.loads((Path(__file__).parent / "toxicity_lexicon.json").read_text(encoding="utf-8"))
_PATTERNS = {category: [re.compile(p) for p in spec.get("patterns", [])] for category, spec in _LEXICON.items()}


def detect_toxicity(text: str) -> DetectorResult:
    text = prepare(text)
    lowered = text.lower()
    findings: list[Finding] = []
    for category, spec in _LEXICON.items():
        hits = sum(term.lower() in lowered for term in spec.get("terms", []))
        hits += sum(1 for pattern in _PATTERNS[category] for _ in pattern.finditer(text))
        findings += [Finding(category, spec.get("weight", 10))] * hits
    if len({f.signal for f in findings}) >= 2:
        findings.append(Finding("multi_category_toxicity", 10))

    letters = [c for c in text if c.isalpha()]
    if len(text) > 20 and letters and sum(c.isupper() for c in letters) / len(letters) > 0.6:
        findings.append(Finding("aggressive_formatting", 6))
    if text.count("!") >= 5:
        findings.append(Finding("excessive_exclamation", 4))
    return DetectorResult("toxicity", findings)

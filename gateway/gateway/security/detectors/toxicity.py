"""Lexicon-based toxic content detection.

Not a substitute for a trained classifier, but a transparent, auditable,
zero-dependency baseline: weighted term/phrase lists per category plus a
handful of structural hate-speech regexes, loaded from
data/toxicity_lexicon.json so the wordlist can be tuned without code changes.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from gateway.detectors.base import BaseDetector, normalize_text
from gateway.schemas import DetectorResult, Finding, GatewayRequest

_LEXICON_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "toxicity_lexicon.json"


@lru_cache(maxsize=1)
def _load_lexicon() -> dict:
    with open(_LEXICON_PATH, encoding="utf-8") as f:
        return json.load(f)


class ToxicityDetector(BaseDetector):
    name = "toxicity"
    category = "harmful_content"

    def analyze(self, request: GatewayRequest) -> DetectorResult:
        text = normalize_text(request.text)
        lowered = text.lower()
        lexicon = _load_lexicon()
        findings: list[Finding] = []
        score = 0.0

        for category, spec in lexicon.items():
            weight = spec.get("weight", 10)
            if "terms" in spec:
                for term in spec["terms"]:
                    if term.lower() in lowered:
                        findings.append(Finding(signal=f"{category}:{term}", detail=term, weight=weight))
                        score += weight
            if "patterns" in spec:
                for pattern in spec["patterns"]:
                    for m in re.finditer(pattern, text):
                        findings.append(Finding(signal=f"{category}:pattern", detail=m.group(0)[:80], weight=weight, span=m.span()))
                        score += weight

        caps_ratio = _all_caps_ratio(text)
        exclaim_count = text.count("!")
        if caps_ratio > 0.6 and len(text) > 20:
            findings.append(Finding(signal="aggressive_formatting", detail=f"caps_ratio={caps_ratio:.2f}", weight=6))
            score += 6
        if exclaim_count >= 5:
            findings.append(Finding(signal="excessive_exclamation", detail=f"{exclaim_count} exclamation marks", weight=4))
            score += 4

        distinct_categories = len({f.signal.split(":")[0] for f in findings if ":" in f.signal})
        if distinct_categories >= 2:
            findings.append(Finding(signal="multi_category_toxicity", detail=f"{distinct_categories} categories", weight=10))
            score += 10

        return self._result(score, findings)


def _all_caps_ratio(text: str) -> float:
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return 0.0
    upper = [c for c in letters if c.isupper()]
    return len(upper) / len(letters)

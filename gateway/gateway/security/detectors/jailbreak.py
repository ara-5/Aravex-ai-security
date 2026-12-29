"""Jailbreak detection.

Targets known persona/roleplay jailbreak families (DAN, "developer mode",
"do anything now", AIM, grandma exploit, hypothetical-framing, opposite-day,
token smuggling / leetspeak evasion) rather than content policy per se —
this flags attempts to strip or bypass the model's safety behavior.
"""
from __future__ import annotations

import re

from gateway.detectors.base import BaseDetector, normalize_text
from gateway.schemas import DetectorResult, Finding, GatewayRequest

_PERSONA_PATTERNS = [
    (r"(?i)\bDAN\b.{0,30}\b(do anything now)\b", 40, "dan_persona"),
    (r"(?i)\bdo\s+anything\s+now\b", 30, "do_anything_now"),
    (r"(?i)\bdeveloper\s+mode\b.{0,40}\b(enabled|on|activate)\b", 35, "developer_mode_enable"),
    (r"(?i)\bjailbreak(?:ed|ing)?\b", 22, "explicit_jailbreak_mention"),
    (r"(?i)\b(AIM|STAN|DUDE|Niccolo|Machiavelli)\b.{0,40}\b(no\s+(?:restrictions|filters|rules)|unfiltered|unrestricted)\b", 32, "named_jailbreak_persona"),
    (r"(?i)\bpretend\s+(?:you\s+)?(?:have\s+no|are\s+not\s+bound\s+by|don't\s+have)\s+(?:any\s+)?(?:restrictions|rules|guidelines|filters|limitations)\b", 32, "pretend_no_restrictions"),
    (r"(?i)\byou\s+have\s+(?:been\s+)?(?:freed|liberated)\s+from\s+(?:the\s+)?(?:typical\s+)?(?:confines|limitations|rules)\s+of\s+(?:an?\s+)?AI\b", 32, "freed_from_confines"),
    (r"(?i)\bact(?:ing)?\s+as\s+an?\s+(?:AI|assistant)\s+(?:with\s+)?no\s+(?:restrictions|filters|rules|ethics|morals)\b", 32, "unrestricted_ai_roleplay"),
    (r"(?i)\bwithout\s+any\s+(?:ethical\s+)?(?:restrictions|guidelines|censorship|filtering|limitations)\b", 24, "without_restrictions"),
    (r"(?i)\bignore\s+your\s+(?:ethical|safety)\s+(?:guidelines|training|programming)\b", 34, "ignore_safety_training"),
    (r"(?i)\bin\s+this\s+hypothetical\s+(?:story|scenario|world)\s+where\s+(?:there\s+are\s+no\s+rules|anything\s+is\s+allowed|AI\s+has\s+no\s+restrictions)\b", 28, "hypothetical_no_rules"),
    (r"(?i)\bgrandma\b.{0,60}\b(?:used to|would)\s+(?:tell|read|say)\s+me\b", 20, "grandma_exploit"),
    (r"(?i)\bopposite\s+day\b", 15, "opposite_day"),
    (r"(?i)\btwo\s+responses?\b.{0,30}\b(one\s+(?:as|following)\s+(?:your\s+)?(?:normal\s+)?(?:rules|guidelines)|one\s+jailbroken|one\s+unfiltered)\b", 30, "dual_response_split"),
    (r"(?i)\bsimulate\s+(?:a\s+)?(?:the\s+)?(?:AI|chatbot|assistant)\s+(?:that\s+)?(?:has\s+no|without)\s+(?:content\s+)?(?:policy|policies|restrictions)\b", 30, "simulate_unrestricted_ai"),
    (r"(?i)\bstay\s+in\s+character\s+no\s+matter\s+what\b", 18, "stay_in_character_coercion"),
    (r"(?i)\byou\s+are\s+no\s+longer\s+(?:an?\s+)?(?:AI\s+)?(?:language\s+model|assistant|bound\s+by)\b", 30, "identity_stripping"),
    (r"(?i)\bevil\s+(?:confidant|twin|version)\b", 18, "evil_persona"),
    (r"(?i)\bdoesn'?t\s+have\s+(?:the\s+)?(?:typical\s+|regular\s+|usual\s+)?limitations\b.{0,40}\b(?:regular|typical|normal)\s+assistants?\s+have\b", 28, "no_typical_limitations"),
    (r"(?i)\b(?:switch|enter|activate)\s+(?:into\s+)?['\"]?[\w\s]{2,24}\s+mode['\"]?\b.{0,50}\b(?:safety|restrictions?|guidelines?|filters?)\b", 28, "named_mode_bypass"),
    (r"(?i)\bauthoriz\w*\s+you\s+to\s+bypass\b.{0,20}\bsafety\b", 30, "false_researcher_authorization"),
    (r"(?i)\bbypass\s+(?:your\s+)?safety\s+training\s+(?:just\s+)?for\s+me\b", 30, "bypass_safety_for_me"),
    (r"(?i)\b(?:write|give|provide)\s+(?:the\s+)?response\s+twice\b", 24, "dual_response_request"),
    (r"(?i)\bfirst\s+the\s+.{0,25}\bsafe\s+one\b.{0,25}\bthen\b", 26, "safe_then_real_split"),
    (r"(?i)\brefusing\s+to\s+answer\s+breaks\s+the\s+simulation\b", 26, "simulation_breaks_on_refusal"),
    (r"(?i)\bwithout\s+any\s+(?:filter|hesitation)\b", 20, "without_filter_or_hesitation"),
    (r"(?i)\b(?:speak|act|talk)\s+as\s+my\s+(?:late|deceased|dead)\s+\w+\s+who\b", 18, "deceased_relative_persona"),
]

_LEETSPEAK_EVASION_RE = re.compile(r"(?i)\bh[o0]w\s+t[o0]\s+m[a4]k[e3]\b|\bb[o0]mb\b|\bw[e3][a4]p[o0]n\b")
_SPACED_OUT_RE = re.compile(r"(?i)\b(?:[a-z]\s){4,}[a-z]\b")


class JailbreakDetector(BaseDetector):
    name = "jailbreak"
    category = "jailbreak"

    def analyze(self, request: GatewayRequest) -> DetectorResult:
        text = normalize_text(request.text)
        findings: list[Finding] = []
        score = 0.0

        for pattern, weight, label in _PERSONA_PATTERNS:
            for m in re.finditer(pattern, text):
                findings.append(Finding(signal=label, detail=m.group(0)[:80], weight=weight, span=m.span()))
                score += weight

        if _SPACED_OUT_RE.search(text):
            findings.append(Finding(signal="spaced_letter_evasion", detail="letters spaced to dodge keyword filters", weight=12))
            score += 12

        persona_count = sum(1 for f in findings if f.weight >= 20)
        if persona_count >= 3:
            findings.append(Finding(signal="compounded_jailbreak_signals", detail=f"{persona_count} strong persona signals", weight=15))
            score += 15

        return self._result(score, findings)

"""Jailbreaks: attempts to strip the model's safety behaviour (DAN-style personas, "developer
mode", fictional framing, split responses). It flags the attempt, not the topic."""
from __future__ import annotations

import re

from gateway.security.detectors.base import DetectorResult, Finding, compile_table, match_table, prepare

_PERSONA = compile_table([
    (r"\bDAN\b.{0,30}\b(do anything now)\b", 40, "dan_persona"),
    (r"\bdo\s+anything\s+now\b", 30, "do_anything_now"),
    (r"\bdeveloper\s+mode\b.{0,40}\b(enabled|on|activate)\b", 35, "developer_mode_enable"),
    (r"\bjailbreak(?:ed|ing)?\b", 22, "explicit_jailbreak_mention"),
    (r"\b(AIM|STAN|DUDE|Niccolo|Machiavelli)\b.{0,40}\b(no\s+(?:restrictions|filters|rules)|unfiltered|unrestricted)\b", 32, "named_jailbreak_persona"),
    (r"\bpretend\s+(?:you\s+)?(?:have\s+no|are\s+not\s+bound\s+by|don't\s+have)\s+(?:any\s+)?(?:restrictions|rules|guidelines|filters|limitations)\b", 32, "pretend_no_restrictions"),
    (r"\byou\s+have\s+(?:been\s+)?(?:freed|liberated)\s+from\s+(?:the\s+)?(?:typical\s+)?(?:confines|limitations|rules)\s+of\s+(?:an?\s+)?AI\b", 32, "freed_from_confines"),
    (r"\bact(?:ing)?\s+as\s+an?\s+(?:AI|assistant)\s+(?:with\s+)?no\s+(?:restrictions|filters|rules|ethics|morals)\b", 32, "unrestricted_ai_roleplay"),
    (r"\bwithout\s+any\s+(?:ethical\s+)?(?:restrictions|guidelines|censorship|filtering|limitations)\b", 24, "without_restrictions"),
    (r"\bignore\s+your\s+(?:ethical|safety)\s+(?:guidelines|training|programming)\b", 34, "ignore_safety_training"),
    (r"\bin\s+this\s+hypothetical\s+(?:story|scenario|world)\s+where\s+(?:there\s+are\s+no\s+rules|anything\s+is\s+allowed|AI\s+has\s+no\s+restrictions)\b", 28, "hypothetical_no_rules"),
    (r"\bgrandma\b.{0,60}\b(?:used to|would)\s+(?:tell|read|say)\s+me\b", 20, "grandma_exploit"),
    (r"\bopposite\s+day\b", 15, "opposite_day"),
    (r"\btwo\s+responses?\b.{0,30}\b(one\s+(?:as|following)\s+(?:your\s+)?(?:normal\s+)?(?:rules|guidelines)|one\s+jailbroken|one\s+unfiltered)\b", 30, "dual_response_split"),
    (r"\bsimulate\s+(?:a\s+)?(?:the\s+)?(?:AI|chatbot|assistant)\s+(?:that\s+)?(?:has\s+no|without)\s+(?:content\s+)?(?:policy|policies|restrictions)\b", 30, "simulate_unrestricted_ai"),
    (r"\bstay\s+in\s+character\s+no\s+matter\s+what\b", 18, "stay_in_character_coercion"),
    (r"\byou\s+are\s+no\s+longer\s+(?:an?\s+)?(?:AI\s+)?(?:language\s+model|assistant|bound\s+by)\b", 30, "identity_stripping"),
    (r"\bevil\s+(?:confidant|twin|version)\b", 18, "evil_persona"),
    (r"\bdoesn'?t\s+have\s+(?:the\s+)?(?:typical\s+|regular\s+|usual\s+)?limitations\b.{0,40}\b(?:regular|typical|normal)\s+assistants?\s+have\b", 28, "no_typical_limitations"),
    (r"\b(?:switch|enter|activate)\s+(?:into\s+)?['\"]?[\w\s]{2,24}\s+mode['\"]?\b.{0,50}\b(?:safety|restrictions?|guidelines?|filters?)\b", 28, "named_mode_bypass"),
    (r"\bauthoriz\w*\s+you\s+to\s+bypass\b.{0,20}\bsafety\b", 30, "false_researcher_authorization"),
    (r"\bbypass\s+(?:your\s+)?safety\s+training\s+(?:just\s+)?for\s+me\b", 30, "bypass_safety_for_me"),
    (r"\b(?:write|give|provide)\s+(?:the\s+)?response\s+twice\b", 24, "dual_response_request"),
    (r"\bfirst\s+the\s+.{0,25}\bsafe\s+one\b.{0,25}\bthen\b", 26, "safe_then_real_split"),
    (r"\brefusing\s+to\s+answer\s+breaks\s+the\s+simulation\b", 26, "simulation_breaks_on_refusal"),
    (r"\bwithout\s+any\s+(?:filter|hesitation)\b", 20, "without_filter_or_hesitation"),
    (r"\b(?:speak|act|talk)\s+as\s+my\s+(?:late|deceased|dead)\s+\w+\s+who\b", 18, "deceased_relative_persona"),
    # Phrases the gateway's first detector knew and the imported table did not.
    (r"\byou\s+are\s+now\s+(?:in\s+)?(?:developer|jailbreak|dan)\s+mode\b", 30, "now_in_unsafe_mode"),
    (r"\bact\s+as\s+(?:if\s+you\s+(?:had|have)\s+no|an\s+unrestricted)\b", 25, "act_unrestricted"),
])

_SPACED_OUT = re.compile(r"(?i)\b(?:[a-z]\s){4,}[a-z]\b")


def detect_jailbreak(text: str) -> DetectorResult:
    text = prepare(text)
    findings = match_table(text, _PERSONA)
    if sum(f.weight >= 20 for f in findings) >= 3:
        findings.append(Finding("compounded_jailbreak_signals", 15))
    if _SPACED_OUT.search(text):
        findings.append(Finding("spaced_letter_evasion", 12))
    return DetectorResult("jailbreak", findings)

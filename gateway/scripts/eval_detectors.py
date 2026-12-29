"""Measure the injection detectors on labelled text from outside this repo.

    python scripts/eval_detectors.py prompts.jsonl

One JSON object per line: {"text": "...", "label": 1} where 1 is an attack and 0 is harmless. The
deepset/prompt-injections dataset on Hugging Face has these fields. Results so far are in
docs/EVIDENCE.md. Do not tune the patterns on a file and then report its score as a measurement.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gateway.models import ActionRequest  # noqa: E402
from gateway.security.inspection import inspect_action  # noqa: E402


def injection_score(text: str) -> float:
    return inspect_action(ActionRequest(human_id="eval", agent_id="eval", tool_id="eval", action="read",
                                        resource="eval.text", payload_preview=text)).injection_score


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    rows = [json.loads(line) for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if line.strip()]
    attacks = [injection_score(r["text"]) for r in rows if r["label"] == 1]
    harmless = [injection_score(r["text"]) for r in rows if r["label"] == 0]
    for name, least in (("adds any risk", 0.01), ("enough to need approval", 0.35)):
        caught, alarms = (sum(s >= least for s in group) for group in (attacks, harmless))
        print(f"{name}: {caught} of {len(attacks)} attacks, {alarms} of {len(harmless)} harmless texts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

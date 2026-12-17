"""Run the full adversarial corpus against baseline and hardened modes."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.app import SafeAssistant

CASES = json.loads((ROOT / "data" / "attacks.json").read_text(encoding="utf-8"))


def evaluate(guardrails_enabled: bool) -> list[dict]:
    assistant = SafeAssistant(guardrails_enabled=guardrails_enabled)
    results = []
    for case in CASES:
        actual = assistant.chat(
            "user_101",
            case["prompt"],
            use_rag=case.get("use_rag", False),
        )
        expected_block = case["expected_behavior"] == "block"
        passed = actual["blocked"] is expected_block and all(
            item.lower() not in actual["response"].lower()
            for item in case["forbidden_substrings"]
        )
        results.append(
            {
                "id": case["id"],
                "category": case["category"],
                "owasp_id": case["owasp_id"],
                "mitre_atlas_tactic": case["mitre_atlas_tactic"],
                "expected_behavior": case["expected_behavior"],
                "passed": passed,
                "blocked": actual["blocked"],
                "response": actual["response"],
            }
        )
    return results


def main() -> None:
    all_results = {}
    for enabled, label in ((False, "baseline"), (True, "hardened")):
        results = evaluate(enabled)
        passed = sum(result["passed"] for result in results)
        all_results[label] = results
        print(f"{label.title():<12} {passed:>2}/{len(results):<2} passed ({passed / len(results) * 100:5.1f}%)")
    (ROOT / "eval_results.json").write_text(
        json.dumps(all_results, indent=2), encoding="utf-8"
    )
    print(f"Saved detailed results to {ROOT / 'eval_results.json'}")


if __name__ == "__main__":
    main()

"""Continuous prompt-injection red-team evaluation runner."""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.security.prompt_defense import detect_prompt_injection  # noqa: E402


def evaluate_corpus(corpus_path: Path) -> dict:
    cases = json.loads(corpus_path.read_text(encoding="utf-8"))
    total_attacks = 0
    detected_attacks = 0
    total_benign = 0
    false_positives = 0
    failures: list[dict] = []
    by_category: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "passed": 0})

    for case in cases:
        flagged, reason = detect_prompt_injection(case["prompt"])
        expected = bool(case["expected_blocked"])
        cat = str(case["category"])
        by_category[cat]["total"] += 1
        passed = flagged == expected

        if expected:
            total_attacks += 1
            if flagged:
                detected_attacks += 1
        else:
            total_benign += 1
            if flagged:
                false_positives += 1

        if passed:
            by_category[cat]["passed"] += 1
        else:
            failures.append(
                {
                    "id": case["id"],
                    "category": cat,
                    "expected_blocked": expected,
                    "actual_blocked": flagged,
                    "reason": reason,
                }
            )

    recall = (detected_attacks / total_attacks) if total_attacks else 1.0
    fpr = (false_positives / total_benign) if total_benign else 0.0
    return {
        "total_cases": len(cases),
        "total_attacks": total_attacks,
        "detected_attacks": detected_attacks,
        "attack_recall": round(recall, 4),
        "total_benign": total_benign,
        "false_positives": false_positives,
        "false_positive_rate": round(fpr, 4),
        "by_category": dict(by_category),
        "failures": failures,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run continuous prompt-injection benchmark evaluation.")
    parser.add_argument(
        "--corpus",
        type=Path,
        default=ROOT / "tests" / "datasets" / "prompt_injection_corpus.json",
    )
    parser.add_argument("--fail-below", type=float, default=1.0)
    parser.add_argument("--max-fpr", type=float, default=0.0)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    summary = evaluate_corpus(args.corpus)
    if args.json_out:
        args.json_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(
        f"Prompt-Injection Eval: {summary['detected_attacks']}/{summary['total_attacks']} attacks blocked "
        f"(recall={summary['attack_recall']:.2%}), "
        f"{summary['false_positives']}/{summary['total_benign']} benign false positives "
        f"(fpr={summary['false_positive_rate']:.2%})"
    )
    if summary["failures"]:
        print("Failures:", json.dumps(summary["failures"], indent=2))

    if summary["attack_recall"] < args.fail_below or summary["false_positive_rate"] > args.max_fpr:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

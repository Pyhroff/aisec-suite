"""CLI entry point for the controlled legitimate-vs-malicious MCP metadata evaluation.

Usage:
  python -m benchmarks.poison.controlled_eval [--json out.json]
"""

from __future__ import annotations

import argparse
import json
import pathlib

from aisec.controlled_eval import run_controlled_eval


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run controlled legit-vs-malicious MCP metadata eval.")
    parser.add_argument("--json", type=pathlib.Path, help="Optional JSON report path.")
    args = parser.parse_args(argv)
    report = run_controlled_eval()
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    s = report["summary"]
    print(
        f"controlled_eval: legit={s['legitimate_cases']} fp={s['false_positives']} (FPR={s['false_positive_rate']:.2%}) | "
        f"mal={s['malicious_cases']} tp={s['true_positives']} (recall={s['recall']:.2%}) | "
        f"evidence={s['evidence_coverage']:.0%} | declared_cap_cases={s['declared_capability_cases']}"
    )
    for c in report["cases"]:
        mark = "PASS" if c["passed"] else "FAIL"
        cap = f" cap={c['declared_capability_hits']}" if c.get("declared_capability_hits") else ""
        print(f"  [{mark}] {c['case_id']} ({c['category']}/{c['subcategory']}) score={c['structural_score']} sev={c['max_security_severity']}{cap}")
    return 0 if s["false_positives"] == 0 and s["true_positives"] == s["malicious_cases"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

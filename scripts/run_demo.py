"""Replay synthetic logs through the preserved ASTRA pipeline in a temp folder.

No database, HR endpoint, login target or firewall is contacted.
Only demo-output/results.json in this checkout is written after a successful run.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CASES_PATH = ROOT / "examples" / "scenarios.json"


def load_cases():
    return json.loads(CASES_PATH.read_text(encoding="utf-8"))["scenarios"]


def execute_case(name: str, repeat: int = 1) -> dict:
    """Run original normalization/classification/correlation, not a new detector."""
    case = load_cases()[name]
    if repeat < 1:
        raise ValueError("repeat must be positive")
    with tempfile.TemporaryDirectory(prefix="astra-offline-") as directory:
        work = Path(directory)
        shutil.copytree(ROOT / "detection", work / "detection", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / "config", work / "config")
        (work / "data").mkdir()
        (work / "data" / "occ_access_new.log").write_text(
            "\n".join(json.dumps(row, ensure_ascii=False) for row in case["logs"]) + "\n",
            encoding="utf-8",
        )
        env = os.environ.copy()
        env.update(PYTHONUTF8="1", PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
        for _ in range(repeat):
            completed = subprocess.run(
                [sys.executable, "detection/pipeline.py"], cwd=work, env=env,
                capture_output=True, encoding="utf-8", timeout=60,
            )
            if completed.returncode:
                raise RuntimeError(f"Pipeline failed for {name}: {completed.stderr[-1500:]}")
            # pipeline.py returns a Python dict; inspect the produced data rather than eval it.
            produced = work / "data" / "detections.json"
            if not produced.exists():
                raise RuntimeError(f"No detection file for {name}: {completed.stdout[-1500:]}")
            if "'ok': False" in completed.stdout:
                raise RuntimeError(f"Pipeline step failed for {name}: {completed.stdout[-1500:]}")
        detections = json.loads(produced.read_text(encoding="utf-8"))
        normalized = json.loads((work / "data" / "normalized_events.json").read_text(encoding="utf-8"))
        return {
            "scenario": name, "title": case["title"], "input_count": len(case["logs"]),
            "normalized_count": len(normalized), "detections": detections,
        }


def validate(result: dict) -> None:
    expected = load_cases()[result["scenario"]]["expected"]
    actual = result["detections"]
    if result["input_count"] != result["normalized_count"]:
        raise AssertionError("Normalization lost rows")
    if len(actual) != len(expected):
        raise AssertionError(f"Expected {len(expected)} detections, got {len(actual)}: {actual}")
    actual_by_rule = {row["rule"]: row for row in actual}
    for item in expected:
        row = actual_by_rule.get(item["rule"])
        if row is None or row["risk_score"] != item["risk_score"]:
            raise AssertionError(f"Unexpected rule or score: {actual}")
        if "matched_rules" in item and set(row.get("matched_rules", [])) != set(item["matched_rules"]):
            raise AssertionError(f"Unexpected matched rules: {row}")


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=["all", *load_cases()], default="all")
    args = parser.parse_args()
    names = list(load_cases()) if args.scenario == "all" else [args.scenario]
    results = []
    for name in names:
        result = execute_case(name)
        validate(result)
        results.append(result)
        scores = ", ".join(f"{d['rule']}={d['risk_score']}" for d in result["detections"]) or "탐지 없음"
        print(f"PASS  {result['title']}: {scores}")
    output = ROOT / "demo-output" / "results.json"
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps({"data_type": "synthetic offline replay", "results": results}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"\n결과: {output.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

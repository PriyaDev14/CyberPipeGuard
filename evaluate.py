"""
evaluate.py - compare a pipeline run against ground_truth.json.

Usage:  python evaluate.py [run_id]      (defaults to the latest run)
Writes data/reports/<run_id>_evaluation.json and prints a metrics table.
"""
from __future__ import annotations

import json
import sys
from collections import Counter

from pipeline import latest_run_id
from schemas import GROUND_TRUTH_FILE, QUARANTINE_DIR, REPORTS_DIR, STAGING_DIR


def _load(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def evaluate(run_id: str | None = None) -> dict:
    run_id = run_id or latest_run_id()
    if not run_id:
        raise SystemExit("no run found - run the pipeline first")
    truth = json.loads(GROUND_TRUTH_FILE.read_text(encoding="utf-8"))["records"]
    report = json.loads(next(REPORTS_DIR.glob(f"{run_id}*_report.json")).read_text(encoding="utf-8"))
    if report.get("status") != "COMPLETE":
        return {"run_id": run_id, "status": report.get("status"), "note": "no evaluation for incomplete run"}

    survivors: dict[str, dict] = {}
    removed_refs: set[str] = set()
    for f in STAGING_DIR.glob(f"{run_id}*_clean_events.jsonl"):
        for r in _load(f):
            survivors[r["raw_ref"]] = r
    for f in STAGING_DIR.glob(f"{run_id}*_amber_candidates.jsonl"):
        for r in _load(f):
            survivors[r["raw_ref"]] = r
    for f in QUARANTINE_DIR.glob(f"{run_id}*_red_events.jsonl"):
        for r in _load(f):
            survivors[r["raw_ref"]] = r
    for r in survivors.values():
        removed_refs.update(r.get("duplicates", []))

    confusion: Counter = Counter()
    mismatches = []
    dup_expected = dup_correct = false_dups = 0
    for ref, t in truth.items():
        if t["expected"] == "DUPLICATE":
            dup_expected += 1
            if ref in removed_refs and ref not in survivors:
                dup_correct += 1
            else:
                mismatches.append({"raw_ref": ref, "expected": "DUPLICATE", "actual": "kept"})
            continue
        if ref in removed_refs:
            false_dups += 1
            mismatches.append({"raw_ref": ref, "expected": t["expected"], "actual": "removed_as_duplicate"})
            continue
        rec = survivors.get(ref)
        actual = rec["classification"] if rec else "MISSING"
        confusion[(t["expected"], actual)] += 1
        if actual != t["expected"]:
            mismatches.append({"raw_ref": ref, "cases": t["cases"], "expected": t["expected"],
                               "actual": actual, "score": rec["risk_score"] if rec else None,
                               "explanation": rec["explanation"] if rec else None})

    def c(e, a):
        return confusion.get((e, a), 0)

    classes = ["GREEN", "AMBER", "RED"]
    pred_green = sum(c(e, "GREEN") for e in classes)
    pred_red = sum(c(e, "RED") for e in classes)
    exp_amber = sum(c("AMBER", a) for a in classes + ["MISSING"])
    exp_red = sum(c("RED", a) for a in classes + ["MISSING"])
    total_surv = len(survivors)
    unsafe_green = c("AMBER", "GREEN") + c("RED", "GREEN")  # dangerous errors

    def ratio(n, d):
        return round(n / d, 4) if d else None

    metrics = {
        "run_id": run_id,
        "records_evaluated": sum(confusion.values()),
        "green_precision": ratio(c("GREEN", "GREEN"), pred_green),
        "amber_recall": ratio(c("AMBER", "AMBER"), exp_amber),
        "amber_or_red_recall (nothing risky auto-approved)": ratio(
            exp_amber + exp_red - unsafe_green, exp_amber + exp_red),
        "red_recall": ratio(c("RED", "RED"), exp_red),
        "red_precision": ratio(c("RED", "RED"), pred_red),
        "unsafe_auto_approvals (risky labelled GREEN)": unsafe_green,
        "duplicate_accuracy": ratio(dup_correct, dup_expected),
        "false_duplicate_removals": false_dups,
        "evidence_retention": report.get("evidence_retention_rate"),
        "automation_ratio": ratio(report["classification_counts"]["GREEN"], total_surv),
        "review_burden_events": report["classification_counts"]["AMBER"],
        "quarantined_events": report["classification_counts"]["RED"],
        "ai_call_reduction": report.get("ai_call_reduction"),
        "processing_seconds": report.get("duration_seconds"),
        "events_per_second": report.get("events_per_second"),
        "confusion": {f"{e}->{a}": n for (e, a), n in sorted(confusion.items())},
        "mismatches": mismatches,
    }
    (REPORTS_DIR / f"{run_id}_evaluation.json").write_text(json.dumps(metrics, indent=1), encoding="utf-8")
    return metrics


def print_metrics(m: dict) -> None:
    if "green_precision" not in m:
        print(m)
        return
    print(f"\n=== Evaluation for {m['run_id']} ===")
    for k, v in m.items():
        if k in ("confusion", "mismatches", "run_id"):
            continue
        print(f"  {k:<52} {v}")
    print("  confusion (expected->actual):", m["confusion"])
    print(f"  mismatches: {len(m['mismatches'])}")
    for x in m["mismatches"][:15]:
        print("   -", x)


if __name__ == "__main__":
    print_metrics(evaluate(sys.argv[1] if len(sys.argv) > 1 else None))

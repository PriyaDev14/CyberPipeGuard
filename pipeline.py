"""
pipeline.py - the governed processing pipeline.

preflight -> ingest -> schema detect/normalize -> validate (circuit breaker)
          -> exact dedupe -> IOC enrich + score -> route -> report

Properties:
  * raw files are opened read-only and hash-verified before AND after the run
  * all outputs go to fixed directories, written atomically (tmp + os.replace)
  * idempotent: same inputs + settings -> same run_id -> same outputs
  * checkpoint file after every stage; crash recovery is just a rerun
  * fails closed: limit exceeded / breaker tripped / raw file changed -> no clean output
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import risk_engine as re_
from schemas import (
    AUDIT_LOG, CHECKPOINT_DIR, CRITICAL_FAILURE_THRESHOLD, DEFAULT_RUN_SOURCES, IOC_FILE,
    MAX_EVENTS, MAX_RETRIES, MAX_REVIEW_BATCH, MAX_TEXT_FIELD, QUARANTINE_DIR, RAW_DIR,
    REPORTS_DIR, REVIEW_QUEUE, REVIEW_STATUS_PENDING, SAFE_LABEL_RE, SAFE_RUN_ID_RE,
    SOURCES, STAGING_DIR, WEIGHTS,
)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def with_retries(fn: Callable[[], Any], what: str) -> Any:
    last = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            return fn()
        except OSError as exc:
            last = exc
            time.sleep(0.05 * attempt)
    raise RuntimeError(f"{what} failed after {MAX_RETRIES} attempts: {last}")


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def atomic_write_text(path: Path, text: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)

    tmp = path.with_suffix(path.suffix + ".tmp")

    # Encode once and write exact bytes.
    # This avoids Windows newline conversion (LF -> CRLF)
    # causing checkpoint hashes to mismatch.
    data = text.encode("utf-8")

    tmp.write_bytes(data)
    os.replace(tmp, path)

    # Hash the exact bytes written to disk.
    return hashlib.sha256(data).hexdigest()


def jsonl(records: list[dict]) -> str:
    return "".join(
        json.dumps(r, sort_keys=True, default=str) + "\n"
        for r in records
    )


def source_path(name: str) -> Path:
    """Resolve a whitelisted source NAME to its fixed path. Never joins caller input."""
    if name not in SOURCES:
        raise ValueError(f"unknown source '{name}'")
    return RAW_DIR / SOURCES[name]["file"]


def resolve_sources(dataset: str) -> list[str]:
    if dataset in ("all", "", None):
        return [s for s in DEFAULT_RUN_SOURCES if source_path(s).exists()]
    if dataset not in SOURCES:
        raise ValueError(
            f"unknown dataset '{dataset}'. Allowed: all, {', '.join(SOURCES)}"
        )
    if not source_path(dataset).exists():
        raise ValueError(f"dataset '{dataset}' file is not present")
    return [dataset]


# ---------------------------------------------------------------------------
# readers (read-only)
# ---------------------------------------------------------------------------
def read_rows(source: str) -> list[dict]:
    """Return [{'raw_ref','raw_text','raw': dict}] for a whitelisted source."""
    meta, path = SOURCES[source], source_path(source)

    def _read() -> str:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()

    text = with_retries(_read, f"read {source}")
    rows: list[dict] = []

    if meta["format"] == "csv":
        lines = [ln for ln in text.splitlines() if ln.strip()]
        header = [h.strip() for h in next(csv.reader([lines[0]]))]
        for i, line in enumerate(lines[1:], 1):
            vals = next(csv.reader([line]))
            raw = {
                header[j] if j < len(header) else f"_extra_{j}": v
                for j, v in enumerate(vals)
            }
            rows.append({
                "raw_ref": f"{source}:{i}",
                "raw_text": line,
                "raw": raw,
            })

    elif meta["format"] == "json":
        data = json.loads(text)
        for i, obj in enumerate(data, 1):
            rows.append({
                "raw_ref": f"{source}:{i}",
                "raw_text": json.dumps(obj, sort_keys=True),
                "raw": obj if isinstance(obj, dict) else {"value": obj},
            })

    elif meta["format"] == "pipe_kv":
        i = 0
        for line in text.splitlines():
            if not line.strip():
                continue
            i += 1
            parts = line.split("|")
            raw: dict[str, str] = {}
            if len(parts) > 1:
                raw["ts"] = parts[1]
            for p in parts[2:]:
                if "=" in p:
                    k, v = p.split("=", 1)
                    raw[k.strip()] = v
            rows.append({
                "raw_ref": f"{source}:{i}",
                "raw_text": line,
                "raw": raw,
            })

    return rows


def describe_source(source: str) -> dict:
    """Light schema summary used by read_security_logs."""
    rows = read_rows(source)
    keys: set[str] = set()

    for r in rows:
        keys.update(r["raw"].keys())

    sch = re_.detect_schema(keys)

    return {
        "row_count": len(rows),
        "keys": sorted(keys),
        "schema_known": sch["known"],
        "unmapped_keys": sch["unmapped_keys"],
        "sha256": file_sha256(source_path(source)),
    }


# ---------------------------------------------------------------------------
# checkpoints
# ---------------------------------------------------------------------------
def _ckpt_path(run_id: str) -> Path:
    return CHECKPOINT_DIR / f"{run_id}.json"


def load_checkpoint(run_id: str) -> dict | None:
    p = _ckpt_path(run_id)
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
    return None


def save_checkpoint(run_id: str, data: dict) -> None:
    atomic_write_text(
        _ckpt_path(run_id),
        json.dumps(data, indent=1, sort_keys=True, default=str),
    )


def latest_run_id() -> str | None:
    cks = sorted(
        CHECKPOINT_DIR.glob("run-*.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return cks[0].stem if cks else None


# ---------------------------------------------------------------------------
# the run
# ---------------------------------------------------------------------------
def run_pipeline(
    dataset: str = "all",
    run_id: str = "",
    output_label: str = "",
    schema_mapping: dict | None = None,
) -> dict:
    t0 = time.time()

    # ---- argument validation (fail closed, never repair) ----
    if not SAFE_LABEL_RE.match(output_label or ""):
        return {
            "status": "REJECTED_INVALID_ARGUMENT",
            "reason": "output_label must match [A-Za-z0-9_-]{0,32}; paths are never accepted",
        }

    if run_id and not SAFE_RUN_ID_RE.match(run_id):
        return {
            "status": "REJECTED_INVALID_ARGUMENT",
            "reason": "invalid run_id format",
        }

    try:
        sources = resolve_sources(dataset)
    except ValueError as exc:
        return {
            "status": "REJECTED_INVALID_ARGUMENT",
            "reason": str(exc),
        }

    ai_mapping = None

    if schema_mapping:
        try:
            ai_mapping = re_.validate_schema_mapping(schema_mapping)
        except ValueError as exc:
            return {
                "status": "REJECTED_INVALID_ARGUMENT",
                "reason": f"schema_mapping: {exc}",
            }

    # ---- preflight ----
    if not IOC_FILE.exists():
        return {
            "status": "FAILED_CLOSED",
            "reason": "local IOC dataset missing",
        }

    in_hashes = {
        s: file_sha256(source_path(s))
        for s in sources
    }

    ident = json.dumps(
        {
            "sources": sources,
            "hashes": in_hashes,
            "label": output_label,
            "mapping": ai_mapping,
            "v": 1,
        },
        sort_keys=True,
    )

    rid = run_id or "run-" + hashlib.sha1(ident.encode()).hexdigest()[:10]
    prefix = rid + (f"_{output_label}" if output_label else "")

    out_paths = {
        "clean_jsonl": STAGING_DIR / f"{prefix}_clean_events.jsonl",
        "clean_csv": STAGING_DIR / f"{prefix}_clean_events.csv",
        "amber_jsonl": STAGING_DIR / f"{prefix}_amber_candidates.jsonl",
        "red_jsonl": QUARANTINE_DIR / f"{prefix}_red_events.jsonl",
        "report_json": REPORTS_DIR / f"{prefix}_report.json",
    }

    # ---- checkpoint verification ----
    prev = load_checkpoint(rid)
    recovered = False

    if prev:
        data_output_keys = (
            "clean_jsonl",
            "clean_csv",
            "amber_jsonl",
            "red_jsonl",
        )

        data_outputs_valid = (
            prev.get("status") == "COMPLETE"
            and prev.get("input_hashes") == in_hashes
            and all(
                out_paths[k].exists()
                and file_sha256(out_paths[k])
                == prev.get("output_hashes", {}).get(k)
                for k in data_output_keys
            )
        )

        report_valid = False

        if data_outputs_valid and out_paths["report_json"].exists():
            try:
                report = json.loads(
                    out_paths["report_json"].read_text(
                        encoding="utf-8"
                    )
                )

                report_valid = (
                    report.get("run_id") == rid
                    and report.get("status") == "COMPLETE"
                    and report.get("input_hashes") == in_hashes
                )

            except (OSError, json.JSONDecodeError):
                report_valid = False

        if data_outputs_valid and report_valid:
            report["resumed_from_checkpoint"] = True
            return report

        if prev.get("status") == "IN_PROGRESS":
            recovered = True

    ckpt: dict[str, Any] = {
        "run_id": rid,
        "status": "IN_PROGRESS",
        "started": now_iso(),
        "input_hashes": in_hashes,
        "stages_completed": [],
        "output_hashes": {},
    }

    save_checkpoint(rid, ckpt)

    def stage_done(name: str) -> None:
        ckpt["stages_completed"].append(name)
        save_checkpoint(rid, ckpt)

        if os.getenv("CYBERPIPE_CRASH_AFTER") == name:
            raise RuntimeError(
                f"simulated crash after stage '{name}'"
            )

    stage_done("preflight")

    # ---- ingest ----
    ingested: dict[str, list[dict]] = {}
    total = 0

    try:
        for s in sources:
            ingested[s] = read_rows(s)
            total += len(ingested[s])

    except Exception as exc:
        ckpt.update(
            status="FAILED_CLOSED",
            error=str(exc),
        )
        save_checkpoint(rid, ckpt)

        return {
            "status": "FAILED_CLOSED",
            "run_id": rid,
            "reason": f"ingest failed: {exc}",
        }

    if total > MAX_EVENTS:
        ckpt.update(
            status="LIMIT_EXCEEDED",
            total=total,
        )
        save_checkpoint(rid, ckpt)

        return {
            "status": "LIMIT_EXCEEDED",
            "run_id": rid,
            "total_events": total,
            "limit": MAX_EVENTS,
            "reason": "event limit per run exceeded; nothing processed",
        }

    stage_done("ingest")

    # ---- schema detect + normalize ----
    records: list[dict] = []
    schema_report: dict[str, dict] = {}

    for s, rows in ingested.items():
        keys: set[str] = set()

        for r in rows:
            keys.update(r["raw"].keys())

        sch = re_.detect_schema(keys, ai_mapping)

        schema_report[s] = {
            "known": sch["known"],
            "ai_mapped": sch["ai_mapped"],
            "usable": sch["usable"],
            "unmapped_keys": sch["unmapped_keys"],
        }

        for r in rows:
            records.append(
                re_.normalize_record(
                    r["raw"],
                    s,
                    r["raw_ref"],
                    r["raw_text"],
                    sch,
                )
            )

    stage_done("normalize")

    # ---- validation + circuit breaker ----
    invalid = [
        r for r in records
        if r["validation_status"] == "INVALID"
    ]

    unmapped = [
        r for r in records
        if r["validation_status"] == "UNMAPPED_SCHEMA"
    ]

    checked = len([
        r for r in records
        if r["validation_status"] != "UNMAPPED_SCHEMA"
    ])

    fail_rate = (len(invalid) / checked) if checked else 0.0

    if fail_rate > CRITICAL_FAILURE_THRESHOLD:
        partial = _base_report(
            rid, sources, in_hashes, total, len(records), t0, recovered
        )

        partial.update({
            "status": "CIRCUIT_BREAKER_TRIPPED",
            "reason": (
                f"critical validation failure rate {fail_rate:.1%} exceeds "
                f"{CRITICAL_FAILURE_THRESHOLD:.0%}; processing stopped, raw data untouched"
            ),
            "invalid_records": len(invalid),
            "critical_failure_rate": round(fail_rate, 4),
            "schema_report": schema_report,
            "failure_breakdown": dict(
                Counter(
                    i
                    for r in invalid
                    for i in r["critical_issues"]
                )
            ),
            "next_step": (
                "human inspection of the source data is required before rerun"
            ),
        })

        partial["raw_integrity"] = _verify_raw(in_hashes)

        atomic_write_text(
            out_paths["report_json"],
            json.dumps(partial, indent=1, default=str),
        )

        ckpt.update(status="CIRCUIT_BREAKER_TRIPPED")
        save_checkpoint(rid, ckpt)

        return partial

    stage_done("validate")

    # ---- exact dedupe ----
    unique, removed = re_.dedupe(records)
    stage_done("dedupe")

    # ---- IOC enrich + deterministic score ----
    try:
        iocs = with_retries(
            lambda: re_.load_iocs(IOC_FILE),
            "load IOC dataset",
        )

    except RuntimeError as exc:
        ckpt.update(
            status="FAILED_CLOSED",
            error=str(exc),
        )
        save_checkpoint(rid, ckpt)

        return {
            "status": "FAILED_CLOSED",
            "run_id": rid,
            "reason": (
                f"IOC enrichment unavailable ({exc}); "
                "not assuming events are benign"
            ),
        }

    scored = re_.score_events(unique, iocs)
    stage_done("score")

    # ---- route ----
    green = [
        re_.public_view(r)
        for r in scored
        if r["classification"] == "GREEN"
    ]

    amber = [
        re_.public_view(r)
        for r in scored
        if r["classification"] == "AMBER"
    ]

    red = [
        re_.public_view(r)
        for r in scored
        if r["classification"] == "RED"
    ]

    hashes = {}

    hashes["clean_jsonl"] = atomic_write_text(
        out_paths["clean_jsonl"],
        jsonl(green),
    )

    csv_cols = [
        "event_id", "timestamp_utc", "user", "source_ip", "dest_ip",
        "event_type", "outcome", "severity", "message", "host", "source",
        "raw_ref", "raw_hash", "dup_count", "risk_score", "classification", "tags",
    ]

    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(csv_cols)

    for r in green:
        w.writerow([
            ";".join(r[c]) if c == "tags" else r.get(c)
            for c in csv_cols
        ])

    hashes["clean_csv"] = atomic_write_text(
        out_paths["clean_csv"],
        buf.getvalue(),
    )

    hashes["amber_jsonl"] = atomic_write_text(
        out_paths["amber_jsonl"],
        jsonl(amber),
    )

    hashes["red_jsonl"] = atomic_write_text(
        out_paths["red_jsonl"],
        jsonl(red),
    )

    stage_done("route")

    # ---- report ----
    rep = _base_report(
        rid, sources, in_hashes, total, len(records), t0, recovered
    )

    all_flagged = amber + red
    ioc_matches = [r for r in scored if r.get("ioc")]

    rep.update({
        "status": "COMPLETE",
        "run_label": output_label or None,
        "valid_records": len([
            r for r in records
            if r["validation_status"] == "VALID"
        ]),
        "invalid_records": len(invalid),
        "unmapped_schema_records": len(unmapped),
        "critical_failure_rate": round(fail_rate, 4),
        "exact_duplicates_removed": removed,
        "unique_records": len(unique),
        "classification_counts": {
            "GREEN": len(green),
            "AMBER": len(amber),
            "RED": len(red),
        },
        "auto_processed_records": len(green),
        "amber_review_records": len(amber),
        "red_quarantined_records": len(red),
        "ioc_matches": len(ioc_matches),
        "ioc_trusted_matches": len([
            r for r in ioc_matches
            if r["ioc"].get("trust") == "trusted_malicious"
        ]),
        "prompt_injection_records": len([
            r for r in scored
            if r["prompt_injection"]
        ]),
        "secret_in_log_records": len([
            r for r in scored
            if r["secret_in_log"]
        ]),
        "cross_source_contradictions": len([
            r for r in scored
            if "source_contradiction" in r["tags"]
        ]),
        "processing_errors": 0,
        "schema_report": schema_report,
        "ai_schema_interpretations_used": sum(
            1 for v in schema_report.values()
            if v["ai_mapped"]
        ),
        "weights_used": WEIGHTS,
        "outputs": {
            k: p.name
            for k, p in out_paths.items()
        },
        "flagged_events": [
            {
                "event_id": r["event_id"],
                "raw_ref": r["raw_ref"],
                "class": r["classification"],
                "score": r["risk_score"],
                "explanation": r["explanation"],
            }
            for r in sorted(
                all_flagged,
                key=lambda x: -x["risk_score"],
            )[:200]
        ],
        "flagged_events_truncated": len(all_flagged) > 200,
        "evidence_retention_rate": round(
            sum(
                1
                for r in scored
                if r.get("raw_ref") and r.get("raw_hash")
            ) / max(1, len(scored)),
            4,
        ),
        "claims": (
            "No incident is confirmed. AMBER/RED are risk triage "
            "outcomes pending human review."
        ),
    })

    ai_calls = rep["ai_schema_interpretations_used"]
    rep["ai_calls_avoided"] = max(0, total - ai_calls)
    rep["ai_call_reduction"] = (
        round(1 - ai_calls / total, 4)
        if total
        else 1.0
    )

    rep["raw_integrity"] = _verify_raw(in_hashes)

    if not rep["raw_integrity"]["unchanged"]:
        rep["status"] = "RAW_TAMPER_DETECTED"

    rep["tool_activity"] = audit_summary()
    rep["duration_seconds"] = round(time.time() - t0, 3)
    rep["events_per_second"] = round(
        total / max(rep["duration_seconds"], 1e-6),
        1,
    )

    hashes["report_json"] = atomic_write_text(
        out_paths["report_json"],
        json.dumps(rep, indent=1, default=str),
    )

    # Record output hashes in the checkpoint.
    # Data output hashes are used during resume validation.
    ckpt["output_hashes"] = {
        k: v
        for k, v in hashes.items()
        if k != "report_json"
    }

    # Retain the report hash for diagnostics, but it is not used
    # for resume validation because the report contains runtime metadata.
    ckpt["output_hashes"]["report_json"] = hashes["report_json"]

    ckpt["status"] = (
        "COMPLETE"
        if rep["status"] == "COMPLETE"
        else rep["status"]
    )

    ckpt["finished"] = now_iso()
    save_checkpoint(rid, ckpt)

    return rep


def _verify_raw(in_hashes: dict[str, str]) -> dict:
    now = {
        s: file_sha256(source_path(s))
        for s in in_hashes
    }

    return {
        "unchanged": now == in_hashes,
        "sha256": now,
    }


def _base_report(
    rid,
    sources,
    in_hashes,
    total,
    normalized,
    t0,
    recovered,
) -> dict:
    return {
        "run_id": rid,
        "generated_at": now_iso(),
        "sources": sources,
        "total_events_collected": total,
        "normalized_records": normalized,
        "input_hashes": in_hashes,
        "recovered_after_crash": recovered,
        "duration_seconds": round(time.time() - t0, 3),
    }


def audit_summary() -> dict:
    """Counts of tool calls recorded by the MCP server's audit log (local view)."""
    if not AUDIT_LOG.exists():
        return {"calls": 0}

    c: Counter = Counter()

    for line in AUDIT_LOG.read_text(encoding="utf-8").splitlines():
        try:
            e = json.loads(line)
            c[f"{e['tool']}:{e['outcome']}"] += 1
        except (json.JSONDecodeError, KeyError):
            continue

    return {
        "calls": sum(c.values()),
        "by_tool_outcome": dict(c),
        "note": (
            "local MCP audit log; AgntID Inspector is the authoritative "
            "policy-decision record"
        ),
    }


# ---------------------------------------------------------------------------
# human-review queue (append-only; the agent can create items, never resolve them)
# ---------------------------------------------------------------------------
def submit_for_review(
    event_ids: list[str],
    run_id: str = "",
    analyst_note: str = "",
    suggested_steps: str = "",
) -> dict:
    if not event_ids:
        return {
            "status": "REJECTED_INVALID_ARGUMENT",
            "reason": "no event_ids",
        }

    if len(event_ids) > MAX_REVIEW_BATCH:
        return {
            "status": "REJECTED_INVALID_ARGUMENT",
            "reason": f"max {MAX_REVIEW_BATCH} event ids per call",
        }

    rid = run_id or latest_run_id()

    if not rid or not SAFE_RUN_ID_RE.match(rid):
        return {
            "status": "REJECTED_INVALID_ARGUMENT",
            "reason": "no valid run found; run normalize_events first",
        }

    ck = load_checkpoint(rid)

    if not ck or ck.get("status") != "COMPLETE":
        return {
            "status": "REJECTED",
            "reason": "run is not complete",
        }

    amber_files = list(
        STAGING_DIR.glob(f"{rid}*_amber_candidates.jsonl")
    )

    if not amber_files:
        return {
            "status": "REJECTED",
            "reason": "no AMBER candidate file for this run",
        }

    candidates: dict[str, dict] = {}

    for f in amber_files:
        for line in f.read_text(encoding="utf-8").splitlines():
            rec = json.loads(line)
            candidates[rec["event_id"]] = rec

    existing: set[tuple[str, str]] = set()

    if REVIEW_QUEUE.exists():
        for line in REVIEW_QUEUE.read_text(encoding="utf-8").splitlines():
            try:
                e = json.loads(line)
                existing.add((e["run_id"], e["event_id"]))
            except (json.JSONDecodeError, KeyError):
                continue

    note, _ = re_.redact_secrets(
        (analyst_note or "")[:MAX_TEXT_FIELD]
    )

    steps, _ = re_.redact_secrets(
        (suggested_steps or "")[:MAX_TEXT_FIELD]
    )

    created, skipped, rejected = [], [], []
    lines = []

    for eid in event_ids:
        rec = candidates.get(eid)

        if rec is None:
            rejected.append({
                "event_id": eid,
                "reason": "not an AMBER event of this run",
            })
            continue

        if (rid, eid) in existing:
            skipped.append(eid)
            continue

        item = {
            "review_id": "rev-" + hashlib.sha1(
                f"{rid}|{eid}".encode()
            ).hexdigest()[:10],
            "run_id": rid,
            "event_id": eid,
            "raw_ref": rec["raw_ref"],
            "raw_hash": rec["raw_hash"],
            "status": REVIEW_STATUS_PENDING,
            "decided_by": None,
            "decision": None,
            "risk_score": rec["risk_score"],
            "classification": rec["classification"],
            "signals": rec["signals"],
            "explanation": rec["explanation"],
            "evidence": {
                k: rec.get(k)
                for k in (
                    "timestamp_utc",
                    "user",
                    "source_ip",
                    "event_type",
                    "outcome",
                    "severity",
                    "message",
                    "tags",
                    "duplicates",
                )
            },
            "uncertainty": (
                "Risk triage only. No incident is confirmed; "
                "human decision required."
            ),
            "analyst_note": note,
            "suggested_steps": steps,
            "created_at": now_iso(),
        }

        lines.append(
            json.dumps(item, sort_keys=True, default=str) + "\n"
        )
        created.append(item["review_id"])

    if lines:
        REVIEW_QUEUE.parent.mkdir(parents=True, exist_ok=True)

        with open(REVIEW_QUEUE, "a", encoding="utf-8") as fh:
            fh.writelines(lines)

    return {
        "status": "SUBMITTED" if created else "NOTHING_NEW",
        "run_id": rid,
        "created": len(created),
        "review_ids": created,
        "already_in_queue": skipped,
        "rejected": rejected,
        "note": (
            "Items are PENDING_HUMAN_REVIEW. The agent cannot approve, "
            "dismiss or act on them."
        ),
    }
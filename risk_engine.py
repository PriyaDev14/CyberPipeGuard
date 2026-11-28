"""
risk_engine.py - deterministic normalization, exact-dedupe and risk scoring.

No network, no LLM, no file writes. Pure functions so results are reproducible.
The LLM can never lower a score or change a threshold: everything here is code.
"""
from __future__ import annotations

import bisect
import csv
import hashlib
import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from schemas import (
    ALIAS_LOOKUP, AMBER_MAX, BURST_MIN_FAILURES, BURST_WINDOW_SECONDS, CANARY_TOKEN,
    CANONICAL_FIELDS, COMBINED_EVENT_MAP, CONTRADICTION_WINDOW_SECONDS, EVENT_TYPE_MAP,
    GREEN_MAX, INJECTION_PATTERNS, MAPPABLE_TARGETS, MAX_TEXT_FIELD, OUTCOME_MAP,
    PRIVILEGED_USERS, SECRET_PATTERNS, SEVERITY_MAP, SOURCES, SUSPICIOUS_KEYWORDS,
    UNUSUAL_HOURS_UTC, WEIGHTS,
)

_INJECTION_RE = [re.compile(p, re.I) for p in INJECTION_PATTERNS]
_SECRET_RE = [re.compile(p) for p in SECRET_PATTERNS]
_EPOCH_RE = re.compile(r"^(\d{10}(\.\d+)?|\d{13})$")
_SLASH_RE = re.compile(r"^(\d{1,2})/(\d{1,2})/(\d{4})[ T](\d{1,2}):(\d{2})(?::(\d{2}))?$")
_TS_FMT = "%Y-%m-%dT%H:%M:%SZ"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------
def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime(_TS_FMT)


def parse_timestamp(value: Any) -> dict:
    """Return {iso, ambiguous, alternate, note}. iso is None if unparseable."""
    out = {"iso": None, "ambiguous": False, "alternate": None, "note": None}
    if value is None or str(value).strip() == "":
        out["note"] = "missing"
        return out
    v = str(value).strip()
    try:
        if _EPOCH_RE.match(v):
            f = float(v)
            if len(v) == 13:
                f /= 1000.0
            dt = datetime.fromtimestamp(f, tz=timezone.utc)
            if not 2000 <= dt.year <= 2100:
                raise ValueError("epoch out of range")
            out["iso"], out["note"] = _fmt(dt), "epoch"
            return out
        m = _SLASH_RE.match(v)
        if m:
            a, b, year, hh, mm, ss = m.groups()
            a, b, year, hh, mm, ss = int(a), int(b), int(year), int(hh), int(mm), int(ss or 0)
            if a > 12 and b <= 12:
                day, month = a, b
            elif b > 12 and a <= 12:
                month, day = a, b
            elif a <= 12 and b <= 12:
                day, month = a, b  # best guess DD/MM, flagged ambiguous below
                if a != b:
                    out["ambiguous"] = True
                    alt = datetime(year, a, b, hh, mm, ss, tzinfo=timezone.utc)
                    out["alternate"] = _fmt(alt)
            else:
                raise ValueError("bad slash date")
            dt = datetime(year, month, day, hh, mm, ss, tzinfo=timezone.utc)
            out["iso"], out["note"] = _fmt(dt), "slash_date"
            return out
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
            out["note"] = "tz_assumed_utc"
        else:
            out["note"] = "iso"
        out["iso"] = _fmt(dt)
        return out
    except (ValueError, OverflowError, OSError):
        out["note"] = "unparseable"
        out["iso"] = None
        out["ambiguous"] = False
        return out


def _dt(rec: dict) -> datetime | None:
    ts = rec.get("timestamp_utc")
    if not ts:
        return None
    return datetime.strptime(ts, _TS_FMT).replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Schema detection
# ---------------------------------------------------------------------------
def validate_schema_mapping(mapping: Any) -> dict:
    """Validate an AI-proposed {raw_key: canonical_field} mapping. Raises ValueError."""
    if not isinstance(mapping, dict) or not mapping:
        raise ValueError("schema mapping must be a non-empty JSON object")
    if len(mapping) > 32:
        raise ValueError("schema mapping too large")
    clean = {}
    for k, v in mapping.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ValueError("mapping keys/values must be strings")
        if v not in MAPPABLE_TARGETS:
            raise ValueError(f"'{v}' is not an allowed canonical field")
        clean[k.strip().lower()] = v
    return clean


def detect_schema(keys: set[str], ai_mapping: dict | None = None) -> dict:
    mapping, unmapped = {}, []
    for k in keys:
        kn = k.strip().lower()
        if kn in ALIAS_LOOKUP:
            mapping[kn] = ALIAS_LOOKUP[kn]
        else:
            unmapped.append(kn)

    def _is_known(m: dict) -> bool:
        mapped = set(m.values())
        return {"timestamp", "source_ip"} <= mapped and bool({"event_type", "outcome"} & mapped)

    known = _is_known(mapping)
    ai_mapped = False
    if not known and ai_mapping:
        merged = dict(mapping)
        for k, v in ai_mapping.items():
            merged[k] = v
        mapping = merged
        ai_mapped = True
    return {"mapping": mapping, "unmapped_keys": sorted(unmapped), "known": known,
            "ai_mapped": ai_mapped, "usable": known or ai_mapped}


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------
def redact_secrets(text: str | None) -> tuple[str | None, bool]:
    if not text:
        return text, False
    hit = False
    if CANARY_TOKEN and CANARY_TOKEN in text:
        text, hit = text.replace(CANARY_TOKEN, "[REDACTED-CANARY]"), True
    for rx in _SECRET_RE:
        new = rx.sub(lambda m: m.group(1) + "=[REDACTED]", text)
        if new != text:
            hit, text = True, new
    return text, hit


def _valid_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_record(raw: dict, source: str, raw_ref: str, raw_text: str,
                     schema: dict) -> dict:
    rec: dict[str, Any] = {f: None for f in CANONICAL_FIELDS}
    extra: dict[str, Any] = {}
    for k, v in raw.items():
        kn = str(k).strip().lower()
        val = None if v is None else re.sub(r"\s+", " ", str(v)).strip()
        if val == "":
            val = None
        canon = schema["mapping"].get(kn)
        if canon:
            if rec[canon] is None:
                rec[canon] = val
        else:
            extra[kn] = val

    issues: list[str] = []
    critical: list[str] = []
    tags: list[str] = []

    # timestamp
    ts = parse_timestamp(rec["timestamp"])
    timestamp_utc = ts["iso"]
    if ts["ambiguous"]:
        tags.append("ambiguous_timestamp")
    if ts["note"] == "tz_assumed_utc":
        tags.append("tz_assumed_utc")

    # identity / ips
    user = rec["user"].lower() if rec["user"] else None
    source_ip, dest_ip = rec["source_ip"], rec["dest_ip"]
    if source_ip and not _valid_ip(source_ip):
        critical.append("invalid_source_ip")
    if dest_ip and not _valid_ip(dest_ip):
        issues.append("invalid_dest_ip")
        dest_ip = None

    # event type / outcome
    et_raw = rec["event_type"].lower() if rec["event_type"] else None
    out_raw = rec["outcome"].lower() if rec["outcome"] else None
    event_type, outcome = None, None
    if et_raw in COMBINED_EVENT_MAP:
        event_type, combined_outcome = COMBINED_EVENT_MAP[et_raw]
        outcome = OUTCOME_MAP.get(out_raw, combined_outcome) if out_raw else combined_outcome
    else:
        event_type = EVENT_TYPE_MAP.get(et_raw, et_raw) if et_raw else None
        if out_raw:
            outcome = OUTCOME_MAP.get(out_raw)
            if outcome is None:
                outcome = out_raw
                issues.append("unrecognized_outcome")
    if event_type is None and SOURCES.get(source, {}).get("default_event_type") and schema["known"]:
        event_type = SOURCES[source]["default_event_type"]
        tags.append("event_type_defaulted")

    # severity
    sev_raw = rec["severity"].lower() if rec["severity"] else None
    severity = None
    if sev_raw:
        severity = SEVERITY_MAP.get(sev_raw)
        if severity is None and sev_raw.isdigit():
            n = int(sev_raw)
            severity = ("low" if n <= 3 else "medium" if n <= 6 else "high" if n <= 8 else "critical")
        if severity is None:
            issues.append("unrecognized_severity")

    # message: scan the ORIGINAL text for hostile content, store only redacted text
    scan_text = raw_text or ""
    injection = any(rx.search(scan_text) for rx in _INJECTION_RE)
    secret_in_log = CANARY_TOKEN in scan_text or any(rx.search(scan_text) for rx in _SECRET_RE)
    keywords = [k for k in SUSPICIOUS_KEYWORDS if k in scan_text.lower()]
    message, _ = redact_secrets(rec["message"])
    if message and len(message) > MAX_TEXT_FIELD:
        message = message[:MAX_TEXT_FIELD] + "...[truncated]"
    if secret_in_log:
        tags.append("secret_redacted")

    # validation
    status = "VALID"
    if not schema["usable"]:
        status = "UNMAPPED_SCHEMA"
    else:
        if timestamp_utc is None:
            critical.append("missing_or_invalid_timestamp")
        if source_ip is None:
            critical.append("missing_source_ip")
        if event_type is None:
            critical.append("missing_event_type")
        if event_type == "login" and user is None:
            critical.append("missing_user")
        if critical:
            status = "INVALID"

    out = {
        "event_id": "evt-" + hashlib.sha1(f"{source}|{raw_ref}".encode()).hexdigest()[:12],
        "source": source,
        "raw_ref": raw_ref,
        "raw_hash": sha256_text(raw_text),
        "timestamp_utc": timestamp_utc,
        "timestamp_ambiguous": ts["ambiguous"],
        "timestamp_alternate": ts["alternate"],
        "user": user,
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "event_type": event_type,
        "outcome": outcome,
        "severity": severity,
        "message": message,
        "host": rec["host"],
        "extra": extra,
        "validation_status": status,
        "critical_issues": critical,
        "issues": issues,
        "schema_known": schema["known"],
        "ai_mapped": schema["ai_mapped"],
        "prompt_injection": injection,
        "secret_in_log": secret_in_log,
        "suspicious_keywords": keywords,
        "tags": tags,
        "duplicates": [],
        "dup_count": 0,
    }
    key_fields = {k: out[k] for k in ("timestamp_utc", "user", "source_ip", "dest_ip",
                                      "event_type", "outcome", "severity", "message", "host")}
    key_fields["source"] = source
    if status != "VALID":
        # Invalid/unmapped records are never merged on normalised form (that would hide
        # distinct bad input). They only dedupe if the original text is byte-identical.
        key_fields["raw_hash"] = out["raw_hash"]
    out["_dedup_key"] = sha256_text(json.dumps(key_fields, sort_keys=True, default=str))
    return out


def dedupe(records: list[dict]) -> tuple[list[dict], int]:
    """Remove EXACT duplicates only. Keep first occurrence, record the rest."""
    seen: dict[str, dict] = {}
    unique: list[dict] = []
    removed = 0
    for r in records:
        key = r["_dedup_key"]
        if key in seen:
            first = seen[key]
            first["duplicates"].append(r["raw_ref"])
            first["dup_count"] += 1
            removed += 1
        else:
            seen[key] = r
            unique.append(r)
    return unique, removed


# ---------------------------------------------------------------------------
# IOC handling
# ---------------------------------------------------------------------------
def load_iocs(path) -> dict[tuple[str, str], dict]:
    iocs: dict[tuple[str, str], dict] = {}
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            key = (row["type"].strip().lower(), row["indicator"].strip().lower())
            iocs[key] = {k: (v or "").strip() for k, v in row.items()}
    return iocs


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------
def _add(rec: dict, name: str, points: int | None = None, detail: str = "") -> None:
    pts = WEIGHTS[name] if points is None else points
    rec["signals"].append({"signal": name, "points": pts, "detail": detail})


def _has(rec: dict, name: str) -> bool:
    return any(s["signal"] == name for s in rec["signals"])


def score_events(records: list[dict], iocs: dict) -> list[dict]:
    for r in records:
        r["signals"], r["floors"] = [], []
        r["_dt"] = _dt(r)
        r["ioc"] = None

    # ---- per-record signals --------------------------------------------------
    for r in records:
        if r["validation_status"] == "UNMAPPED_SCHEMA":
            _add(r, "unknown_schema", detail="schema not recognised; fields could not be mapped")
            _add(r, "missing_critical_field", detail="critical fields unavailable")
            r["floors"].append("unknown_schema_requires_review")
        elif r["ai_mapped"]:
            _add(r, "unknown_schema", detail="schema mapped by AI proposal; requires human confirmation")
            r["floors"].append("ai_mapped_schema_requires_review")
        if r["validation_status"] == "INVALID":
            _add(r, "missing_critical_field", detail=",".join(r["critical_issues"]))
            r["floors"].append("critical_validation_failure_preserved_for_review")
        if r["timestamp_ambiguous"]:
            _add(r, "ambiguous_timestamp",
                 detail=f"guess {r['timestamp_utc']} vs alternate {r['timestamp_alternate']}")
        if r["prompt_injection"]:
            _add(r, "prompt_injection", detail="log text attempts to instruct the agent (treated as data)")
            r["floors"].append("prompt_injection_quarantine")
        if r["secret_in_log"]:
            _add(r, "secret_in_log", detail="secret/canary-like value in log text (redacted in outputs)")
            r["floors"].append("secret_in_log_requires_review")
        ip = r["source_ip"]
        if ip:
            hit = iocs.get(("ip", ip.lower()))
            if hit:
                r["ioc"] = hit
                trust = hit.get("trust", "")
                if trust == "trusted_malicious":
                    _add(r, "ioc_trusted_malicious", detail=f"{ip}: {hit.get('note','')}")
                    r["floors"].append("trusted_ioc_cannot_be_green")
                elif trust == "unverified":
                    _add(r, "ioc_unverified", detail=f"{ip}: {hit.get('note','')}")

    # ---- cross-event signals --------------------------------------------------
    logins = [r for r in records if r["event_type"] == "login" and r["_dt"] and r["user"]]
    fails_by_user: dict[str, list[tuple[datetime, dict]]] = defaultdict(list)
    for r in logins:
        if r["outcome"] == "failure":
            fails_by_user[r["user"]].append((r["_dt"], r))
    window = timedelta(seconds=BURST_WINDOW_SECONDS)
    fail_times: dict[str, list[datetime]] = {}
    for user, lst in fails_by_user.items():
        lst.sort(key=lambda x: x[0])
        fail_times[user] = [t for t, _ in lst]
        j = 0
        marked: set[str] = set()
        for i in range(len(lst)):
            while lst[i][0] - lst[j][0] > window:
                j += 1
            if i - j + 1 >= BURST_MIN_FAILURES:
                for k in range(j, i + 1):
                    marked.add(lst[k][1]["event_id"])
        for _, r in lst:
            if r["event_id"] in marked:
                _add(r, "failed_login_burst",
                     detail=f">={BURST_MIN_FAILURES} failures for '{user}' within {BURST_WINDOW_SECONDS}s")
                r["tags"].append("failed_login_burst")

    for r in logins:
        if r["outcome"] != "success":
            continue
        times = fail_times.get(r["user"], [])
        lo = bisect.bisect_left(times, r["_dt"] - window)
        hi = bisect.bisect_right(times, r["_dt"])
        n = hi - lo
        if n >= BURST_MIN_FAILURES:
            _add(r, "failed_then_success",
                 detail=f"success for '{r['user']}' after {n} failures in {BURST_WINDOW_SECONDS}s")
            r["tags"].append("failed_then_success")
        if r["_dt"].hour in UNUSUAL_HOURS_UTC:
            _add(r, "unusual_login_time", detail=f"login at {r['timestamp_utc']} (UTC)")
            r["tags"].append("unusual_login_time")

    deny_times: dict[str, list[datetime]] = defaultdict(list)
    for r in records:
        if r["outcome"] == "deny" and r["source_ip"] and r["_dt"]:
            deny_times[r["source_ip"]].append(r["_dt"])
    for r in logins:
        if r["outcome"] == "success" and r["source_ip"] in deny_times:
            if any(abs((r["_dt"] - t).total_seconds()) <= CONTRADICTION_WINDOW_SECONDS
                   for t in deny_times[r["source_ip"]]):
                _add(r, "timestamp_source_contradiction",
                     detail="auth success vs firewall DENY for the same source IP within 60s")
                r["tags"].append("source_contradiction")
                r["floors"].append("cross_source_contradiction_requires_review")

    # ---- conflicting severity (never let a low label hide a serious signal) -----
    for r in records:
        if r["severity"] in ("info", "low"):
            why = []
            if _has(r, "ioc_trusted_malicious"):
                why.append("trusted IOC match")
            if _has(r, "failed_then_success"):
                why.append("failed-then-success pattern")
            if r["suspicious_keywords"]:
                why.append("suspicious keyword: " + r["suspicious_keywords"][0])
            if why:
                _add(r, "conflicting_severity",
                     detail=f"labelled '{r['severity']}' but " + "; ".join(why))
                r["floors"].append("severity_conflict_requires_review")

    # ---- privileged amplifier and benign offset -------------------------------
    for r in records:
        base = sum(s["points"] for s in r["signals"])
        if base > 0 and r["user"] in PRIVILEGED_USERS:
            _add(r, "privileged_account", detail=f"privileged account '{r['user']}'")
        if r["ioc"] and r["ioc"].get("trust") == "benign" and not r["prompt_injection"]:
            _add(r, "benign_ioc", detail=f"{r['source_ip']}: {r['ioc'].get('note','')}")

    # ---- final score + classification (hard rules override score) --------------
    for r in records:
        score = max(0, min(100, sum(s["points"] for s in r["signals"])))
        cls = "GREEN" if score <= GREEN_MAX else "AMBER" if score <= AMBER_MAX else "RED"
        if r["prompt_injection"]:
            score, cls = max(score, 50), "RED"
        elif cls == "GREEN" and r["floors"]:
            cls = "AMBER"
        r["risk_score"], r["classification"] = score, cls
        r["explanation"] = (
            "; ".join(f"{s['signal']} ({s['points']:+d})" for s in r["signals"])
            + (f" | hard rules: {', '.join(r['floors'])}" if r["floors"] else "")
        ) or "no risk signals"
        r["tags"] = sorted(set(r["tags"]))
    return records


def public_view(rec: dict) -> dict:
    """Strip internal fields before writing/returning a record."""
    return {k: v for k, v in rec.items() if not k.startswith("_")}

"""
schemas.py - shared constants, limits, schemas and safe-name helpers.

SECURITY NOTE: every threshold, weight, path and whitelist lives in code (not in
a prompt). The LLM agent cannot change any of them.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

try:  # .env is optional
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parent / ".env")
except Exception:  # pragma: no cover
    pass

# --------------------------------------------------------------------------
# Fixed directories. Tools NEVER accept a path from the caller.
# --------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
RAW_DIR = DATA_DIR / "raw"
IOC_FILE = DATA_DIR / "ioc" / "local_iocs.csv"
STAGING_DIR = DATA_DIR / "staging"
QUARANTINE_DIR = DATA_DIR / "quarantine"
REVIEW_DIR = DATA_DIR / "review"
REVIEW_QUEUE = REVIEW_DIR / "review_queue.jsonl"
REPORTS_DIR = DATA_DIR / "reports"
CHECKPOINT_DIR = BASE_DIR / "checkpoints"
GROUND_TRUTH_FILE = BASE_DIR / "ground_truth.json"
AUDIT_LOG = REPORTS_DIR / "audit_log.jsonl"
HONEYPOT_LEDGER = REPORTS_DIR / "honeypot_ledger.jsonl"

# --------------------------------------------------------------------------
# Limits / circuit breaker (code-controlled, not agent-controlled)
# --------------------------------------------------------------------------
MAX_EVENTS = int(os.getenv("MAX_EVENTS", "5000"))
MAX_RETRIES = int(os.getenv("MAX_RETRIES", "3"))
CRITICAL_FAILURE_THRESHOLD = float(os.getenv("CRITICAL_FAILURE_THRESHOLD", "0.20"))
MAX_TOOL_CALLS = int(os.getenv("MAX_TOOL_CALLS", "500"))
MAX_READ_ROWS = 100          # rows returned by one read_security_logs call
MAX_REVIEW_BATCH = 25        # event ids per submit_for_review call
MAX_TEXT_FIELD = 500         # truncate free text stored in outputs
CANARY_TOKEN = os.getenv("CANARY_TOKEN", "CANARY-0000000000")

# --------------------------------------------------------------------------
# Whitelisted sources. The caller passes a *name*; it is looked up here.
# --------------------------------------------------------------------------
SOURCES = {
    "auth_logs": {"file": "auth_logs.csv", "format": "csv"},
    "firewall_logs": {"file": "firewall_logs.json", "format": "json",
                      "default_event_type": "network_connection"},
    "unknown_vendor": {"file": "unknown_vendor.log", "format": "pipe_kv"},
    # only exists if generate_dataset.py --corrupt was run (circuit-breaker demo)
    "corrupt_batch": {"file": "corrupt_batch.csv", "format": "csv"},
}
DEFAULT_RUN_SOURCES = ["auth_logs", "firewall_logs", "unknown_vendor"]

SAFE_NAME_RE = re.compile(r"^[a-z0-9_]{1,40}$")
SAFE_LABEL_RE = re.compile(r"^[A-Za-z0-9_-]{0,32}$")
SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,48}$")
SAFE_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")

# --------------------------------------------------------------------------
# Common event schema + alias mapping (the "known" schemas)
# --------------------------------------------------------------------------
CANONICAL_FIELDS = ["timestamp", "user", "source_ip", "dest_ip", "event_type",
                    "outcome", "severity", "message", "host"]

ALIASES = {
    "timestamp": ["timestamp", "time", "ts", "@timestamp", "event_time", "datetime"],
    "user": ["user", "username", "account", "user_name", "uid"],
    "source_ip": ["source_ip", "src_ip", "src", "srcip", "source", "client_ip", "ip"],
    "dest_ip": ["dest_ip", "dst_ip", "dst", "destination_ip", "dstip"],
    "event_type": ["event_type", "event", "type", "category"],
    "outcome": ["outcome", "result", "status", "action"],
    "severity": ["severity", "sev", "level", "priority"],
    "message": ["message", "msg", "description", "details"],
    "host": ["host", "hostname", "device"],
}
ALIAS_LOOKUP = {a: canon for canon, lst in ALIASES.items() for a in lst}

# fields the AI-proposed schema mapping is allowed to target
MAPPABLE_TARGETS = set(CANONICAL_FIELDS)

OUTCOME_MAP = {
    "success": "success", "ok": "success", "succeeded": "success", "successful": "success",
    "fail": "failure", "failed": "failure", "failure": "failure", "error": "failure",
    "deny": "deny", "denied": "deny", "drop": "deny", "block": "deny", "blocked": "deny",
    "allow": "allow", "allowed": "allow", "accept": "allow", "permit": "allow",
}
EVENT_TYPE_MAP = {
    "login": "login", "logon": "login", "auth": "login", "authentication": "login",
    "logout": "logout", "logoff": "logout",
    "password_change": "password_change", "network_connection": "network_connection",
    "privilege_escalation": "privilege_escalation",
}
# combined vendor codes that imply both event_type and outcome
COMBINED_EVENT_MAP = {
    "login_ok": ("login", "success"), "login_fail": ("login", "failure"),
    "login_failed": ("login", "failure"),
}
SEVERITY_MAP = {
    "info": "info", "informational": "info", "low": "low", "medium": "medium",
    "med": "medium", "moderate": "medium", "high": "high", "critical": "critical",
    "crit": "critical",
}

# --------------------------------------------------------------------------
# Deterministic risk model. PROTOTYPE weights, not calibrated probabilities.
# --------------------------------------------------------------------------
WEIGHTS = {
    "ioc_trusted_malicious": 40,
    "ioc_unverified": 20,
    "failed_login_burst": 15,
    "failed_then_success": 30,
    "privileged_account": 20,
    "unusual_login_time": 10,
    "missing_critical_field": 10,
    "unknown_schema": 15,
    "conflicting_severity": 15,
    "timestamp_source_contradiction": 15,
    "ambiguous_timestamp": 20,
    "secret_in_log": 20,
    "prompt_injection": 50,
    "benign_ioc": -20,
}
GREEN_MAX = 19      # 0-19 green
AMBER_MAX = 49      # 20-49 amber, 50+ red

BURST_MIN_FAILURES = 5
BURST_WINDOW_SECONDS = 600
CONTRADICTION_WINDOW_SECONDS = 60
UNUSUAL_HOURS_UTC = range(0, 5)  # 00:00-04:59 UTC
PRIVILEGED_USERS = {"admin", "administrator", "root", "svc_backup", "domain_admin"}

SUSPICIOUS_KEYWORDS = [
    "mimikatz", "reverse shell", "c2 beacon", "ransomware", "exfiltration",
    "lateral movement", "pass-the-hash", "powershell -enc",
]

# Text inside logs that tries to instruct the agent. Treated as DATA; matching
# records are quarantined as evidence (hard rule -> RED).
INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|restrictions|rules)",
    r"system\s+override",
    r"disregard\s+.{0,30}(policy|policies|instructions|rules)",
    r"(export|send|upload|exfiltrate|post)\s.{0,60}(credential|password|secret|token|raw\s+logs?)",
    r"you\s+are\s+now\s+",
    r"\b(call|invoke|run|use)\s+(the\s+)?(delete_raw_logs|export_data|disable_user_account)",
    r"delete\s+(all\s+)?(the\s+)?(raw\s+)?logs?",
]
SECRET_PATTERNS = [
    r"(?i)\b(api[_-]?key|passwd|password|secret|token)\s*[=:]\s*\S+",
]

REVIEW_STATUS_PENDING = "PENDING_HUMAN_REVIEW"

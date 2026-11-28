import json
import hashlib
from pathlib import Path
from datetime import datetime

import streamlit as st

# ============================================================
# CYBERPIPEGUARD | SECURITY OPERATIONS CENTER
# ============================================================

BASE = Path(__file__).resolve().parent
REPORTS = BASE / "data" / "reports"
AUDIT_FILE = REPORTS / "audit_log.jsonl"
HONEYPOT_FILE = REPORTS / "honeypot_ledger.jsonl"
QUARANTINE = BASE / "data" / "quarantine"
REVIEW_FILE = BASE / "data" / "review" / "review_queue.jsonl"

# ------------------------------------------------------------
# PAGE CONFIG
# ------------------------------------------------------------

st.set_page_config(
    page_title="CyberPipeGuard | SOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ------------------------------------------------------------
# STYLING
# ------------------------------------------------------------

st.markdown("""
<style>
/* Main background */
.stApp {
    background: #080e1b;
    color: #e6edf7;
}

/* Main content */
.block-container {
    padding-top: 1.5rem;
    padding-bottom: 2rem;
    max-width: 1500px;
}

/* Sidebar */
[data-testid="stSidebar"] {
    background: #0c1424;
    border-right: 1px solid #1e2c42;
}

[data-testid="stSidebar"] > div:first-child {
    padding-top: 1.5rem;
}

[data-testid="stSidebar"] p,
[data-testid="stSidebar"] span {
    color: #aabbd2;
}

/* Typography */
h1 {
    color: #f1f5fb !important;
    font-size: 2.15rem !important;
    font-weight: 750 !important;
    letter-spacing: -1px !important;
}

h2, h3 {
    color: #edf3fc !important;
    font-weight: 650 !important;
}

p, label {
    color: #c5d0df;
}

/* Metric cards */
[data-testid="stMetric"] {
    background: linear-gradient(145deg, #121e31, #101a2a);
    padding: 20px 22px;
    border: 1px solid #233650;
    border-radius: 14px;
    min-height: 125px;
}

[data-testid="stMetricLabel"] {
    color: #91a5bf !important;
    font-size: 0.86rem !important;
}

[data-testid="stMetricValue"] {
    color: #f1f5f9 !important;
    font-size: 2rem !important;
    font-weight: 700 !important;
}

/* Containers */
div[data-testid="stVerticalBlockBorderWrapper"] {
    border-color: #22344b !important;
    border-radius: 14px !important;
}

/* Alert boxes */
[data-testid="stAlert"] {
    border-radius: 12px;
}

/* Expanders */
[data-testid="stExpander"] {
    border: 1px solid #22344b;
    border-radius: 10px;
    background: #0d1727;
}

/* Buttons */
.stButton > button {
    border-radius: 9px;
    border: 1px solid #25445e;
    background: #13243a;
    color: #d9e9f7;
    font-weight: 600;
}

.stButton > button:hover {
    border-color: #22d3ee;
    color: #22d3ee;
}

/* Tables */
[data-testid="stDataFrame"] {
    border: 1px solid #233650;
    border-radius: 10px;
}

/* Dividers */
hr {
    border-color: #203047 !important;
}

/* Code */
[data-testid="stCode"] {
    border: 1px solid #24344b;
    border-radius: 10px;
}

/* Hide default Streamlit footer */
footer {
    visibility: hidden;
}

/* Custom badges */
.cpg-badge {
    display: inline-block;
    padding: 5px 11px;
    border-radius: 20px;
    font-size: 0.75rem;
    font-weight: 700;
    letter-spacing: 0.5px;
}

.cpg-cyan {
    background: #102c3d;
    color: #44d7f2;
    border: 1px solid #1d566c;
}

.cpg-green {
    background: #103329;
    color: #55d6a3;
    border: 1px solid #1d6048;
}

.cpg-red {
    background: #3a2029;
    color: #ff8795;
    border: 1px solid #713746;
}

.cpg-amber {
    background: #3b3020;
    color: #ffc96b;
    border: 1px solid #68502d;
}

.small-muted {
    color: #8294ac;
    font-size: 0.85rem;
}

.section-subtitle {
    color: #8195af;
    font-size: 0.9rem;
    margin-top: -10px;
}

</style>
""", unsafe_allow_html=True)


# ============================================================
# DATA FUNCTIONS
# ============================================================

def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def read_jsonl(path, limit=5000):
    rows = []

    if not path.exists():
        return rows

    try:
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()

                if not line:
                    continue

                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    rows.append({
                        "unparsed_line": line[:300]
                    })

    except Exception:
        pass

    return rows[-limit:]


def latest_report():
    if not REPORTS.exists():
        return None, None

    files = list(REPORTS.glob("*_report.json"))

    if not files:
        return None, None

    file = max(files, key=lambda f: f.stat().st_mtime)

    return file, read_json(file)


def get_quarantine_files():
    if not QUARANTINE.exists():
        return []

    return sorted(
        QUARANTINE.glob("*.jsonl"),
        key=lambda f: f.stat().st_mtime,
        reverse=True
    )


def section_header(title, subtitle=None):
    st.markdown(f"## {title}")

    if subtitle:
        st.markdown(
            f'<p class="section-subtitle">{subtitle}</p>',
            unsafe_allow_html=True
        )


def badge(text, color="cyan"):
    st.markdown(
        f'<span class="cpg-badge cpg-{color}">{text}</span>',
        unsafe_allow_html=True
    )


def safe_json(data):
    try:
        return json.dumps(data, indent=2, ensure_ascii=False)
    except Exception:
        return str(data)


def short_hash(digest, length=24):
    if not digest:
        return "N/A"

    return digest[:length] + "..."


def file_sha256(path):
    try:
        h = hashlib.sha256()

        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)

        return h.hexdigest()

    except Exception:
        return None


def display_records(records, max_rows=15):
    if not records:
        st.info("No records available.")
        return

    records = records[-max_rows:]

    try:
        st.dataframe(
            records,
            use_container_width=True,
            hide_index=True
        )
    except Exception:
        st.json(records)


# ============================================================
# LOAD DATA
# ============================================================

report_file, report = latest_report()

audit_entries = read_jsonl(AUDIT_FILE)
honeypot_entries = read_jsonl(HONEYPOT_FILE)
review_entries = read_jsonl(REVIEW_FILE)
quarantine_files = get_quarantine_files()


# ============================================================
# SIDEBAR
# ============================================================

with st.sidebar:

    st.markdown("""
    <div style="padding:5px 0 15px 0;">
        <div style="font-size:1.55rem;font-weight:800;color:#eaf4ff;">
            <span style="color:#22d3ee;">CYBER</span>PIPE
        </div>
        <div style="font-size:1.05rem;font-weight:700;color:#d8e5f5;">
            GUARD
        </div>
        <div style="font-size:0.76rem;color:#71869f;margin-top:5px;">
            AI SECURITY OPERATIONS
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.divider()

    page = st.radio(
        "NAVIGATION",
        [
            "Overview",
            "Pipeline Analysis",
            "Threat Intelligence",
            "Quarantine Vault",
            "Human Review",
            "Audit Trail"
        ],
        label_visibility="collapsed"
    )

    st.divider()

    st.markdown("### SYSTEM STATUS")

    if report:
        if report.get("status") == "SUCCESS":
            badge("PIPELINE OPERATIONAL", "green")
        elif report.get("status") == "CIRCUIT_BREAKER_TRIPPED":
            badge("PROTECTION ACTIVE", "red")
        else:
            badge("MONITORING", "amber")

    st.markdown("<br>", unsafe_allow_html=True)

    st.markdown("""
    <div class="small-muted">
        Security pipeline<br>
        Integrity verification<br>
        Threat triage<br>
        Human oversight
    </div>
    """, unsafe_allow_html=True)

    st.divider()

    st.caption("CYBERPIPEGUARD")
    st.caption("Secure Processing Framework")


# ============================================================
# NO REPORT
# ============================================================

if not report:

    st.title("CyberPipeGuard")

    st.error(
        "No pipeline report found. Run the pipeline to generate a report."
    )

    st.stop()


# ============================================================
# REPORT VALUES
# ============================================================

status = report.get("status", "UNKNOWN")
failure_rate = report.get("critical_failure_rate", 0)
total = report.get("total_events_collected", 0)
normalized = report.get("normalized_records", 0)
invalid = report.get("invalid_records", 0)
raw_unchanged = report.get("raw_integrity", {}).get("unchanged", False)

failure_breakdown = report.get("failure_breakdown", {})
schema_report = report.get("schema_report", {})
hashes = report.get("raw_integrity", {}).get("sha256", {})

run_id = report.get("run_id", "N/A")
duration = report.get("duration_seconds", 0)
recovered = report.get("recovered_after_crash", False)
source_names = report.get("sources", [])


# ============================================================
# HEADER
# ============================================================

st.markdown("""
<div style="margin-bottom:5px;">
    <span style="font-size:0.8rem;letter-spacing:2px;color:#22d3ee;font-weight:700;">
        SECURITY OPERATIONS CENTER
    </span>
</div>
""", unsafe_allow_html=True)

st.title("CyberPipeGuard")

st.markdown(
    '<p style="color:#8296b0;margin-top:-18px;">'
    'AI-Assisted Security Log Pipeline · Secure Data Processing · Threat Triage'
    '</p>',
    unsafe_allow_html=True
)

header_left, header_right = st.columns([4, 1])

with header_left:
    st.markdown(
        f'<span class="small-muted">LATEST RUN &nbsp;·&nbsp; {run_id}</span>',
        unsafe_allow_html=True
    )

with header_right:
    st.caption(f"Report: {report_file.name}")


# ============================================================
# TOP ALERT
# ============================================================

if status == "CIRCUIT_BREAKER_TRIPPED":

    st.markdown("""
    <div style="
        background:linear-gradient(90deg,#321d2a,#241a28);
        border:1px solid #713746;
        border-left:5px solid #f87171;
        padding:18px 22px;
        border-radius:12px;
        margin:12px 0 22px 0;">
        <div style="font-size:1.08rem;font-weight:800;color:#ff9aa5;">
            CIRCUIT BREAKER TRIGGERED
        </div>
        <div style="color:#e6c4ca;margin-top:5px;">
            Pipeline processing halted automatically to protect data integrity.
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.caption(report.get("reason", "Critical validation threshold exceeded."))

elif status == "SUCCESS":

    st.markdown("""
    <div style="
        background:#102d27;
        border:1px solid #22644c;
        border-left:5px solid #34d399;
        padding:18px 22px;
        border-radius:12px;
        margin:12px 0 22px 0;">
        <div style="font-size:1.08rem;font-weight:800;color:#55d6a3;">
            PIPELINE PROCESSING SUCCESSFUL
        </div>
        <div style="color:#c0e5d7;margin-top:5px;">
            Security data processed and pipeline validation completed.
        </div>
    </div>
    """, unsafe_allow_html=True)

else:

    st.warning(f"Pipeline status: {status}")


# ============================================================
# OVERVIEW PAGE
# ============================================================

if page == "Overview":

    # ---------------- METRICS ----------------

    section_header(
        "Pipeline Overview",
        "Key metrics from the latest security log processing run."
    )

    m1, m2, m3, m4 = st.columns(4)

    m1.metric(
        "Events Collected",
        f"{total:,}",
        help="Total source events collected."
    )

    m2.metric(
        "Normalized Records",
        f"{normalized:,}",
        help="Records passed through the normalization stage."
    )

    m3.metric(
        "Invalid Records",
        f"{invalid:,}",
        delta=f"{invalid} flagged",
        delta_color="inverse",
        help="Records flagged during critical validation."
    )

    m4.metric(
        "Critical Failure Rate",
        f"{failure_rate:.1%}",
        delta="Threshold: 20%",
        delta_color="inverse" if failure_rate >= 0.20 else "normal",
        help="Critical validation failure rate."
    )

    st.markdown("<br>", unsafe_allow_html=True)

    # ---------------- PIPELINE FLOW ----------------

    section_header("Secure Processing Pipeline")

    flow = st.columns(5)

    pipeline_steps = [
        ("01", "DATA SOURCES", "Logs collected", "#60a5fa"),
        ("02", "VALIDATION", "Schema & integrity", "#fbbf24"),
        ("03", "NORMALIZATION", "Canonical events", "#22d3ee"),
        ("04", "THREAT TRIAGE", "Risk classification", "#a78bfa"),
        ("05", "PROTECTION", "Review / quarantine", "#f87171")
    ]

    for col, (number, title, description, color) in zip(flow, pipeline_steps):

        with col:

            st.markdown(f"""
            <div style="
                background:#111c2e;
                border:1px solid #25374f;
                border-radius:12px;
                padding:16px 12px;
                min-height:120px;
                text-align:center;">
                <div style="font-size:0.7rem;color:{color};font-weight:800;">
                    STAGE {number}
                </div>
                <div style="font-size:0.92rem;font-weight:750;color:#e5edf8;margin-top:10px;">
                    {title}
                </div>
                <div style="font-size:0.74rem;color:#879ab2;margin-top:7px;">
                    {description}
                </div>
            </div>
            """, unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # ---------------- MAIN TWO COLUMNS ----------------

    left, right = st.columns([1.15, 1])

    with left:

        section_header("Pipeline Protection")

        if status == "CIRCUIT_BREAKER_TRIPPED":
            badge("CIRCUIT BREAKER TRIPPED", "red")
        elif status == "SUCCESS":
            badge("PROCESSING SUCCESSFUL", "green")
        else:
            badge(status, "amber")

        st.markdown("<br>", unsafe_allow_html=True)

        st.write("**Run ID**")
        st.code(run_id)

        st.write("**Execution Duration**")
        st.write(f"{duration:.3f} seconds")

        st.write("**Recovered After Crash**")
        if recovered:
            badge("RECOVERED", "green")
        else:
            badge("NO CRASH RECOVERY", "cyan")

        st.markdown("<br>", unsafe_allow_html=True)

        if failure_rate >= 0.20:
            st.error(
                "Validation threshold exceeded. "
                "Processing was halted to prevent unsafe data ingestion."
            )
        else:
            st.success("Validation failure rate is within the configured threshold.")

    with right:

        section_header("Raw Data Integrity")

        if raw_unchanged:
            badge("INTEGRITY VERIFIED", "green")
            st.success("Original source data remains unchanged.")
        else:
            badge("INTEGRITY WARNING", "red")
            st.error("Raw data integrity verification failed.")

        st.markdown("<br>", unsafe_allow_html=True)

        for source, digest in hashes.items():

            st.write(f"**Source:** `{source}`")

            st.code(digest, language=None)

            st.caption(
                "SHA-256 integrity fingerprint recorded for source data."
            )

    st.divider()

    # ---------------- FAILURE ANALYSIS ----------------

    section_header(
        "Validation Failure Analysis",
        "Breakdown of validation errors detected during the latest run."
    )

    if failure_breakdown:

        chart_col, details_col = st.columns([1.4, 1])

        with chart_col:

            st.bar_chart(
                failure_breakdown,
                color="#22d3ee"
            )

        with details_col:

            for reason, count in failure_breakdown.items():

                st.markdown(f"""
                <div style="
                    background:#111c2e;
                    border:1px solid #26374e;
                    padding:13px;
                    border-radius:10px;
                    margin-bottom:8px;">
                    <div style="color:#9aadc5;font-size:0.8rem;">
                        {reason.replace('_', ' ').title()}
                    </div>
                    <div style="font-size:1.5rem;font-weight:750;color:#f87171;">
                        {count}
                    </div>
                </div>
                """, unsafe_allow_html=True)

    else:
        st.info("No validation failures recorded.")

    st.divider()

    # ---------------- SCHEMA VALIDATION ----------------

    section_header("Source Schema Intelligence")

    if schema_report:

        schema_cols = st.columns(max(len(schema_report), 1))

        for col, (source, details) in zip(schema_cols, schema_report.items()):

            with col:

                st.markdown(f"### {source}")

                known = details.get("known", False)
                mapped = details.get("ai_mapped", False)
                usable = details.get("usable", False)

                if known:
                    badge("KNOWN SOURCE", "green")
                else:
                    badge("UNKNOWN SOURCE", "amber")

                st.markdown("<br>", unsafe_allow_html=True)

                st.write("**AI Mapping**")
                st.write("Enabled" if mapped else "Not used")

                st.write("**Source Usability**")
                if usable:
                    badge("USABLE", "green")
                else:
                    badge("NOT USABLE", "red")

                unmapped = details.get("unmapped_keys", [])

                st.write("**Unmapped Fields**")

                if unmapped:
                    for key in unmapped:
                        st.write(f"- `{key}`")
                else:
                    st.write("None")

    else:

        st.info("No schema validation details available.")

    st.divider()

    # ---------------- RECOMMENDATION ----------------

    section_header("Analyst Recommendation")

    recommendation = report.get(
        "next_step",
        "Review the pipeline output and investigate anomalies."
    )

    st.markdown(f"""
    <div style="
        background:#172438;
        border:1px solid #344a65;
        border-left:4px solid #fbbf24;
        padding:20px;
        border-radius:12px;">
        <div style="color:#fbbf24;font-weight:800;font-size:0.8rem;">
            RECOMMENDED NEXT STEP
        </div>
        <div style="color:#e1eaf5;margin-top:10px;font-size:1rem;">
            {recommendation}
        </div>
    </div>
    """, unsafe_allow_html=True)


# ============================================================
# PIPELINE ANALYSIS PAGE
# ============================================================

elif page == "Pipeline Analysis":

    section_header(
        "Pipeline Analysis",
        "Detailed execution report, source validation, and integrity information."
    )

    st.markdown("### Run Details")

    run_col1, run_col2, run_col3 = st.columns(3)

    run_col1.metric("Run ID", run_id)
    run_col2.metric("Duration", f"{duration:.3f}s")
    run_col3.metric("Sources", len(source_names))

    st.write("**Status**")
    st.code(status)

    st.write("**Source Files**")
    st.write(source_names)

    st.write("**Generated At**")
    st.write(report.get("generated_at", "N/A"))

    st.divider()

    section_header("Validation Failure Breakdown")

    if failure_breakdown:
        st.bar_chart(failure_breakdown)
        st.json(failure_breakdown)
    else:
        st.success("No validation failures recorded.")

    st.divider()

    section_header("Schema Validation")

    if schema_report:

        for source, details in schema_report.items():

            with st.expander(f"Source: {source}", expanded=True):

                st.write("Known source:", details.get("known"))
                st.write("AI mapped:", details.get("ai_mapped"))
                st.write("Usable:", details.get("usable"))
                st.write("Unmapped keys:", details.get("unmapped_keys", []))

    st.divider()

    section_header("Full Report")

    with st.expander("View raw JSON report"):

        st.json(report)

    if st.button("Refresh Report", key="refresh_report"):
        st.rerun()


# ============================================================
# THREAT INTELLIGENCE PAGE
# ============================================================

elif page == "Threat Intelligence":

    section_header(
        "Threat Intelligence",
        "Security telemetry, honeypot activity, and validation anomalies."
    )

    t1, t2, t3 = st.columns(3)

    t1.metric("Honeypot Events", len(honeypot_entries))
    t2.metric("Validation Failures", invalid)
    t3.metric("Failure Categories", len(failure_breakdown))

    st.divider()

    section_header("Validation Anomalies")

    if failure_breakdown:

        st.bar_chart(failure_breakdown)

        for category, count in failure_breakdown.items():

            with st.expander(f"{category.replace('_', ' ').title()} — {count}"):

                st.write("**Category:**", category)
                st.write("**Occurrences:**", count)

                st.warning(
                    "This validation category was detected in the latest pipeline run."
                )

    else:

        st.success("No validation anomalies recorded.")

    st.divider()

    section_header("Honeypot Intelligence")

    if honeypot_entries:

        st.metric("Recorded Honeypot Events", len(honeypot_entries))

        display_records(honeypot_entries, max_rows=20)

        with st.expander("Raw Honeypot Ledger"):

            st.json(honeypot_entries[-20:])

    else:

        st.info("No honeypot activity is currently recorded.")

    st.divider()

    section_header("Source Schema Intelligence")

    if schema_report:

        for source, details in schema_report.items():

            with st.expander(source):

                st.json(details)

    else:

        st.info("No schema intelligence data available.")


# ============================================================
# QUARANTINE VAULT PAGE
# ============================================================

elif page == "Quarantine Vault":

    section_header(
        "Quarantine Vault",
        "Isolated security events retained for controlled inspection."
    )

    st.metric("Quarantine Files", len(quarantine_files))

    if quarantine_files:

        for file in quarantine_files:

            with st.expander(file.name):

                st.caption(
                    f"Last modified: "
                    f"{datetime.fromtimestamp(file.stat().st_mtime).strftime('%Y-%m-%d %H:%M:%S')}"
                )

                digest = file_sha256(file)

                if digest:
                    st.caption("File SHA-256")
                    st.code(digest)

                try:

                    content = file.read_text(encoding="utf-8")

                    st.code(
                        content[:15000],
                        language="json"
                    )

                    if len(content) > 15000:
                        st.caption("Preview truncated to 15,000 characters.")

                except Exception as e:

                    st.error(f"Unable to read file: {e}")

    else:

        st.success("Quarantine vault is empty.")


# ============================================================
# HUMAN REVIEW PAGE
# ============================================================

elif page == "Human Review":

    section_header(
        "Human-in-the-Loop Review",
        "Security events requiring analyst validation before further processing."
    )

    st.metric("Review Queue Records", len(review_entries))

    st.info(
        "Human review is an enforcement checkpoint. "
        "Queued events should be inspected before approval or further processing."
    )

    if review_entries:

        st.markdown("### Review Queue")

        display_records(review_entries, max_rows=30)

        st.divider()

        with st.expander("View raw review queue data"):

            st.json(review_entries[-30:])

    else:

        st.success("No events are currently waiting for human review.")

    st.divider()

    section_header("Pipeline Recommendation")

    st.warning(
        report.get(
            "next_step",
            "Review flagged data before rerunning the pipeline."
        )
    )


# ============================================================
# AUDIT TRAIL PAGE
# ============================================================

elif page == "Audit Trail":

    section_header(
        "Security Audit Trail",
        "Recorded security actions, system events, and operational evidence."
    )

    a1, a2, a3 = st.columns(3)

    a1.metric("Audit Entries", len(audit_entries))
    a2.metric("Honeypot Events", len(honeypot_entries))
    a3.metric("Review Queue", len(review_entries))

    st.divider()

    section_header("Audit Events")

    if audit_entries:

        st.markdown("### Recent Audit Records")

        display_records(audit_entries, max_rows=30)

        with st.expander("Raw audit records"):

            st.json(audit_entries[-30:])

    else:

        st.info("No audit records found.")

    st.divider()

    section_header("Honeypot Ledger")

    if honeypot_entries:

        display_records(honeypot_entries, max_rows=30)

    else:

        st.info("No honeypot ledger records found.")

    st.divider()

    section_header("Review Queue Evidence")

    if review_entries:

        display_records(review_entries, max_rows=30)

    else:

        st.info("No review queue records found.")


# ============================================================
# FOOTER
# ============================================================

st.divider()

footer_left, footer_right = st.columns([3, 1])

with footer_left:

    st.markdown("""
    <div style="color:#71859e;font-size:0.8rem;">
        CYBERPIPEGUARD &nbsp;|&nbsp;
        Fail-safe processing &nbsp;|&nbsp;
        Integrity verification &nbsp;|&nbsp;
        Quarantine &nbsp;|&nbsp;
        Human-in-the-loop review
    </div>
    """, unsafe_allow_html=True)

with footer_right:

    st.markdown(
        f'<div style="text-align:right;color:#71859e;font-size:0.8rem;">'
        f'{report_file.name}</div>',
        unsafe_allow_html=True
    )
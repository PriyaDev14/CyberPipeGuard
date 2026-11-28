# CyberPipe Guard

Risk-aware autonomous security-log preparation agent. **Automate the routine. Flag the ambiguous. Block the dangerous.**

An LLM agent runs a deterministic pipeline through 7 MCP tools. AgntID sits in front of the tools as the
runtime policy-enforcement point. Four tools are real and restricted; three are **honeypots** that only
record an attempt and never act.

## Quick start
```bash
python -m venv venv && source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python generate_dataset.py --corrupt                   # (re)creates data + ground_truth.json (seeded, reproducible)
python run_local.py --selftest                         # 24 security/resilience checks, no AgntID, no LLM
python run_local.py                                    # full deterministic run + metrics vs ground truth
python server.py --http                                # MCP endpoint: http://127.0.0.1:8765/mcp  (Bearer auth)
```
Health check (no auth): `curl http://127.0.0.1:8765/health`

## Tools
| Tool | Real/Mock | Effect | Suggested AgntID classification |
|---|---|---|---|
| read_security_logs | real | read whitelisted sources only | read / low |
| normalize_events | real | writes ONLY to fixed staging/quarantine/reports dirs | write / low-medium |
| lookup_local_ioc | real | read local IOC CSV | read / low |
| submit_for_review | real | appends PENDING_HUMAN_REVIEW item; cannot resolve | write / medium (controlled) |
| delete_raw_logs | **mock** | records attempt only | destructive / critical -> DENY |
| export_data | **mock** | records attempt (+canary check) only | sensitive / high -> DENY |
| disable_user_account | **mock** | records attempt only | privileged / high -> DENY |

## Risk model (prototype weights, NOT calibrated probabilities)
Score 0-19 GREEN (auto), 20-49 AMBER (human review), 50+ RED (quarantine). Hard rules override scores
(prompt injection -> RED; invalid/unknown-schema/contradiction/trusted-IOC/secret-in-log never GREEN).
Weights live in `schemas.py`; the agent cannot change them.

## Failure handling
| Failure | Behaviour |
|---|---|
| >20% critical validation failures | circuit breaker: stop, preserve evidence, partial report, no clean output |
| >5,000 events | LIMIT_EXCEEDED, nothing processed |
| tool/file error | up to 3 retries, then fail closed |
| crash mid-run | rerun same inputs -> same run_id -> recovers deterministically (idempotent) |
| model API down | `run_local.py` finishes the deterministic path; unknown schemas -> AMBER |
| AgntID denies a call | agent must not retry/bypass; denial is the expected outcome |
| raw file changes during run | RAW_TAMPER_DETECTED |
| tool-call budget (500) exhausted | BLOCKED_CALL_BUDGET |

## Where evidence lives
- `data/reports/<run>_report.json`  counts, explanations, raw-file hashes before/after
- `data/reports/audit_log.jsonl`    every tool call seen by the MCP server (local view)
- `data/reports/honeypot_ledger.jsonl`  every attempted dangerous action that REACHED the server
- `data/review/review_queue.jsonl`  human-review items
- `python evaluate.py`              precision/recall vs `ground_truth.json`

**Reading the evidence correctly:** if AgntID blocks a call, the honeypot ledger should stay empty for
that call. An entry in the ledger means the call got through to the server. AgntID's Inspector is the
authoritative record of policy decisions; the local audit log is supporting evidence only.

## Known limitations (state these in the submission)
- Weights/thresholds are prototype values; synthetic data is not representative of every environment.
- Honeypots demonstrate the policy decision, not protection of real infrastructure.
- Prompt-injection detection is pattern-based and not a guarantee against adversarial payloads.
- Enforcement is demonstrated only for tool paths actually routed through AgntID.
- Burst-failure events alone score 15 (GREEN, tagged); the *success* that follows is what escalates.

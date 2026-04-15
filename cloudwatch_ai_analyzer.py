#!/usr/bin/env python3
"""
CloudWatch AI Incident Analyzer
================================
End-to-end automated root-cause analysis for AWS incidents.

Pipeline
--------
  1. Generate an AI-optimised CloudWatch Logs Insights query for the incident
  2. Query CloudWatch Logs and retrieve matching log entries
  3. (EC2 only) Collect CloudWatch Metrics + live SSM diagnostics in parallel
  4. Feed everything to Claude — logs, metrics, live system snapshot, anomaly flags
  5. Output a structured root-cause report (terminal + JSON + Markdown)
  6. Exit with severity-based exit code (0 / 1 / 2) for CI/CD gating

Run as a script, Jenkins job, or GitHub Actions workflow.

Usage — general (ECS / Lambda / RDS / ALB)
-------------------------------------------
  python cloudwatch_ai_analyzer.py \\
      --description    "Users getting 504 on /api/checkout" \\
      --incident-time  "2024-01-15 09:30:00" \\
      --log-groups     "/ecs/api-service,/aws/rds/slowquery" \\
      --region         us-east-1 \\
      --window         30

Usage — EC2 (adds CloudWatch Metrics + SSM live diagnostics)
------------------------------------------------------------
  python cloudwatch_ai_analyzer.py \\
      --description      "High load, 503 errors from app server" \\
      --incident-time    "2024-01-15 09:30:00" \\
      --log-groups       "/var/log/app,/var/log/nginx" \\
      --region           us-east-1 \\
      --ec2-instance-id  i-0abc1234def56789

Environment variables (alternative to CLI flags)
------------------------------------------------
  CW_DESCRIPTION, CW_INCIDENT_TIME, CW_LOG_GROUPS, CW_REGION,
  CW_WINDOW_MINUTES, CW_SERVICES, CW_EC2_INSTANCE_ID, CW_SKIP_SSM,
  CW_OUTPUT_DIR, ANTHROPIC_API_KEY,
  AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_DEFAULT_REGION
"""

import argparse
import boto3
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import anthropic
except ImportError:
    print("ERROR: anthropic package missing. Run: pip install -r requirements.txt",
          file=sys.stderr)
    sys.exit(1)

# ── Terminal colours (disabled when not a TTY / CI) ───────────────────────────
_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR", "") == ""

def _c(code, t): return f"\033[{code}m{t}\033[0m" if _COLOR else t
RED    = lambda t: _c("31", t)
GREEN  = lambda t: _c("32", t)
YELLOW = lambda t: _c("33", t)
CYAN   = lambda t: _c("36", t)
BOLD   = lambda t: _c("1",  t)
DIM    = lambda t: _c("2",  t)

SEV_CLR  = {"critical": RED, "high": YELLOW, "medium": YELLOW,
            "low": GREEN, "unknown": DIM}
CONF_CLR = {"high": GREEN, "medium": YELLOW, "low": RED}
SEV_EXIT = {"critical": 2, "high": 1, "medium": 0, "low": 0, "unknown": 0}


# ─────────────────────────────────────────────────────────────────────────────
# Time helpers
# ─────────────────────────────────────────────────────────────────────────────

def _parse_time(ts: str) -> datetime:
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%dT%H:%M",    "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(ts, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    raise ValueError(
        f"Cannot parse incident time '{ts}'. "
        "Use format: YYYY-MM-DD HH:MM:SS  (UTC)"
    )


# ─────────────────────────────────────────────────────────────────────────────
# CloudWatch Logs
# ─────────────────────────────────────────────────────────────────────────────

_GENERIC_QUERY = (
    "fields @timestamp, @message, @logStream\n"
    "| filter @message like /(?i)(error|exception|timeout|refused|failed|fatal|oom|5[0-9][0-9]|panic|crash)/\n"
    "| sort @timestamp asc\n"
    "| limit 500"
)


def _gen_query(description: str, log_groups: list, services: list,
               client: anthropic.Anthropic) -> str:
    """Ask Claude for the best Logs Insights query for this incident."""
    print(DIM("  Generating AI-optimised CloudWatch query …"))
    msg = client.messages.create(
        model="claude-opus-4-5",
        max_tokens=512,
        system=(
            "You are an expert AWS SRE. "
            "Return ONLY a raw CloudWatch Logs Insights query string — "
            "no markdown, no backticks, no explanation."
        ),
        messages=[{"role": "user", "content":
            f"Incident: {description}\n"
            f"Services: {', '.join(services) if services else 'general'}\n"
            f"Log groups: {', '.join(log_groups)}\n\n"
            "Write an optimal CloudWatch Logs Insights query that surfaces "
            "error patterns, timeouts, exceptions, and the specific symptoms "
            "described. Use fields, filter, stats, and sort as appropriate. "
            "Keep it under 15 lines."
        }],
    )
    return msg.content[0].text.strip()


def _run_logs_query(log_groups: list, query: str,
                    start_dt: datetime, end_dt: datetime,
                    region: str) -> list:
    """Run a Logs Insights query; poll until complete."""
    client = boto3.client("logs", region_name=region)
    print(DIM(f"  Querying {len(log_groups)} log group(s) "
              f"[{start_dt.strftime('%H:%M')} → {end_dt.strftime('%H:%M')} UTC] …"))
    resp = client.start_query(
        logGroupNames=log_groups,
        startTime=int(start_dt.timestamp()),
        endTime=int(end_dt.timestamp()),
        queryString=query,
        limit=500,
    )
    qid = resp["queryId"]
    for _ in range(60):
        r = client.get_query_results(queryId=qid)
        status = r["status"]
        if status == "Complete":
            rows = r.get("results", [])
            print(GREEN(f"  ✓ {len(rows)} log entries returned"))
            return rows
        if status in ("Failed", "Cancelled", "Timeout"):
            raise RuntimeError(f"CloudWatch Logs Insights query {status}")
        time.sleep(2)
    raise TimeoutError("CloudWatch Logs Insights timed out after 120 s")


def _fmt_rows(rows: list) -> str:
    lines = []
    for row in rows:
        f = {x["field"]: x["value"] for x in row}
        lines.append(
            f"[{f.get('@timestamp','')}] "
            f"[{f.get('@logStream','')}] "
            f"{f.get('@message','')}"
        )
    return "\n".join(lines) if lines else "(no matching log entries in window)"


# ─────────────────────────────────────────────────────────────────────────────
# AI Root-Cause Analysis
# ─────────────────────────────────────────────────────────────────────────────

_RCA_SCHEMA = """{
  "severity":           "critical | high | medium | low",
  "rootCause":          "one precise sentence",
  "rootCauseCategory":  "memory_exhaustion | cpu_saturation | disk_full | io_bottleneck | network_issue | oom_kill | process_crash | dependency_timeout | db_slowdown | config_error | deployment_issue | other",
  "timeline": [
    {"time": "HH:MM", "event": "what happened"}
  ],
  "evidence": [
    "exact log line, metric value, or SSM output proving the cause"
  ],
  "impactedComponents": ["list of affected services / layers"],
  "immediateActions": [
    "concrete remediation step — include actual Linux/AWS CLI commands where possible"
  ],
  "preventionSteps": [
    "monitoring rule, config change, or architectural improvement"
  ],
  "confidence":          "high | medium | low",
  "additionalDiagnostics": [
    "what else to check if confidence is not high"
  ]
}"""


def _analyze(description: str, incident_time: str, window: int,
             services: list, log_text: str,
             ec2_text: str | None, anomaly_flags: list,
             ai_client: anthropic.Anthropic) -> dict:
    """Send all collected data to Claude for unified root-cause analysis."""
    print(DIM("  Running AI root-cause analysis …"))

    has_ec2 = bool(ec2_text)

    system = (
        "You are a senior AWS SRE performing post-incident root-cause analysis. "
        "You have access to:\n"
        "  • CloudWatch Logs Insights results (error/timeout patterns)\n"
    )
    if has_ec2:
        system += (
            "  • EC2 CloudWatch Metrics (CPU, memory, disk, network, process counts, IO wait)\n"
            "  • Live EC2 system snapshot via SSM Run Command:\n"
            "      top processes by CPU and memory, free/vmstat output,\n"
            "      OOM killer history, open file descriptors,\n"
            "      network connection summary, disk usage,\n"
            "      kernel errors (dmesg), failed systemd services\n"
            "  • Pre-detected anomaly flags from heuristic rules\n\n"
            "Correlate ALL data sources. The SSM snapshot is the ground truth for\n"
            "what was actually running on the instance at incident time.\n"
        )

    system += (
        "\nBe precise, actionable, and evidence-driven. "
        "Return ONLY a valid JSON object matching this schema — "
        "no markdown, no preamble, no trailing text:\n"
        + _RCA_SCHEMA
    )

    # Build user prompt
    parts = [
        f"INCIDENT DESCRIPTION\n{'='*60}",
        f"What happened : {description}",
        f"Reported at   : {incident_time} UTC",
        f"Search window : ±{window} minutes",
        f"Services      : {', '.join(services) if services else 'not specified'}",
        "",
        f"CLOUDWATCH LOGS RESULTS\n{'='*60}",
        log_text[:12000],
    ]

    if has_ec2:
        if anomaly_flags:
            parts += [
                "",
                f"PRE-DETECTED ANOMALIES (rule-based scan)\n{'='*60}",
                *[f"  ⚠  {f}" for f in anomaly_flags],
            ]
        parts += [
            "",
            f"EC2 DIAGNOSTICS (CloudWatch Metrics + SSM Live Snapshot)\n{'='*60}",
            (ec2_text or "")[:16000],
        ]

    parts += [
        "",
        "TASK: Correlate all evidence above and determine the definitive root cause."
    ]

    user = "\n".join(parts)

    raw = ai_client.messages.create(
        model="claude-opus-4-5",
        max_tokens=2048,
        system=system,
        messages=[{"role": "user", "content": user}],
    ).content[0].text

    clean = raw.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    return json.loads(clean)


# ─────────────────────────────────────────────────────────────────────────────
# Rendering
# ─────────────────────────────────────────────────────────────────────────────

def _render_terminal(a: dict, description: str, incident_time: str,
                     flags: list, instance_id: str | None) -> None:
    sev, conf = a.get("severity", "unknown"), a.get("confidence", "unknown")
    cat = a.get("rootCauseCategory", "").replace("_", " ").title()

    print()
    print(BOLD("=" * 70))
    print(BOLD("  CLOUDWATCH AI — ROOT CAUSE ANALYSIS REPORT"))
    print(BOLD("=" * 70))
    print(f"  Description : {description}")
    print(f"  Time        : {incident_time} UTC")
    if instance_id:
        print(f"  EC2         : {instance_id}")
    print(f"  Severity    : {SEV_CLR.get(sev, DIM)(sev.upper())}"
          f"   Confidence: {CONF_CLR.get(conf, DIM)(conf.upper())}")
    if cat:
        print(f"  Category    : {cat}")
    print(BOLD("=" * 70))

    if flags:
        print(); print(BOLD(YELLOW("▶ PRE-DETECTED ANOMALIES")))
        for f in flags:
            print(f"    ⚠  {f}")

    print(); print(BOLD(RED("▶ ROOT CAUSE")))
    print(f"    {a.get('rootCause', 'N/A')}")

    if a.get("timeline"):
        print(); print(BOLD(CYAN("▶ INCIDENT TIMELINE")))
        for t in a["timeline"]:
            print(f"    {YELLOW(t.get('time','?'))}  {t.get('event','')}")

    if a.get("evidence"):
        print(); print(BOLD(CYAN("▶ KEY EVIDENCE")))
        for e in a["evidence"]:
            print(f"    • {DIM(e)}")

    if a.get("immediateActions"):
        print(); print(BOLD(YELLOW("▶ IMMEDIATE ACTIONS")))
        for i, x in enumerate(a["immediateActions"], 1):
            print(f"    {i}. {x}")

    if a.get("preventionSteps"):
        print(); print(BOLD(GREEN("▶ PREVENTION STEPS")))
        for p in a["preventionSteps"]:
            print(f"    → {p}")

    if a.get("additionalDiagnostics"):
        print(); print(BOLD("▶ ADDITIONAL DIAGNOSTICS"))
        for x in a["additionalDiagnostics"]:
            print(f"    • {x}")

    if a.get("impactedComponents"):
        print(); print(BOLD("▶ IMPACTED COMPONENTS"))
        print("    " + "  ".join(f"[{c}]" for c in a["impactedComponents"]))

    print(); print(BOLD("=" * 70))


def _render_markdown(a: dict, incident_time: str, description: str,
                     query: str, flags: list,
                     instance_id: str | None, log_count: int) -> str:
    sev, conf = a.get("severity", "unknown"), a.get("confidence", "unknown")
    cat = a.get("rootCauseCategory", "")
    sb = {"critical": "🔴", "high": "🟠", "medium": "🟡",
          "low": "🟢"}.get(sev, "⚪")
    cb = {"high": "✅", "medium": "⚠️", "low": "❌"}.get(conf, "❓")

    rows = [
        "# 🔍 CloudWatch AI — Root Cause Analysis", "",
        "| Field | Value |", "|-------|-------|",
        f"| **Description** | {description} |",
        f"| **Incident Time** | `{incident_time} UTC` |",
        f"| **Severity** | {sb} `{sev.upper()}` |",
        f"| **Confidence** | {cb} `{conf.upper()}` |",
    ]
    if cat:
        rows.append(f"| **Category** | `{cat}` |")
    if instance_id:
        rows.append(f"| **EC2 Instance** | `{instance_id}` |")
    rows += [
        f"| **Log Entries Analysed** | {log_count} |",
        f"| **Generated** | `{datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}` |",
        "", "---", "",
    ]

    if flags:
        rows += ["## ⚠️ Pre-Detected Anomalies", ""]
        rows += [f"- ⚠️ {f}" for f in flags]
        rows.append("")

    rows += ["## 🚨 Root Cause", "", f"> {a.get('rootCause', 'N/A')}", ""]

    if a.get("timeline"):
        rows += ["## 🕐 Incident Timeline", ""]
        rows += [f"- **`{t.get('time','?')}`** — {t.get('event','')}"
                 for t in a["timeline"]]
        rows.append("")

    if a.get("evidence"):
        rows += ["## 🔎 Evidence", ""]
        for e in a["evidence"]:
            rows += [f"```\n{e}\n```"]
        rows.append("")

    if a.get("immediateActions"):
        rows += ["## ⚡ Immediate Actions", ""]
        rows += [f"{i}. {x}" for i, x in enumerate(a["immediateActions"], 1)]
        rows.append("")

    if a.get("preventionSteps"):
        rows += ["## 🛡️ Prevention Steps", ""]
        rows += [f"- {p}" for p in a["preventionSteps"]]
        rows.append("")

    if a.get("additionalDiagnostics"):
        rows += ["## 📊 Additional Diagnostics", ""]
        rows += [f"- {x}" for x in a["additionalDiagnostics"]]
        rows.append("")

    if a.get("impactedComponents"):
        rows += ["## 💥 Impacted Components", ""]
        rows.append(", ".join(f"`{c}`" for c in a["impactedComponents"]))
        rows.append("")

    rows += ["---", "", "## 🔧 CloudWatch Logs Insights Query Used", "",
             "```sql", query, "```", ""]

    return "\n".join(rows)


# ─────────────────────────────────────────────────────────────────────────────
# Argument parsing
# ─────────────────────────────────────────────────────────────────────────────

def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="CloudWatch AI Incident Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    g = p.add_argument_group("Required")
    g.add_argument("--description",
                   default=os.environ.get("CW_DESCRIPTION"),
                   help="Plain-English incident description")
    g.add_argument("--incident-time",
                   default=os.environ.get("CW_INCIDENT_TIME"),
                   help="Approximate UTC time  YYYY-MM-DD HH:MM:SS")
    g.add_argument("--log-groups",
                   default=os.environ.get("CW_LOG_GROUPS"),
                   help="Comma-separated CloudWatch log group names")

    g = p.add_argument_group("Optional")
    g.add_argument("--region",
                   default=os.environ.get("CW_REGION", "us-east-1"))
    g.add_argument("--window", type=int,
                   default=int(os.environ.get("CW_WINDOW_MINUTES", "30")),
                   help="Minutes before/after incident time to search (default: 30)")
    g.add_argument("--services",
                   default=os.environ.get("CW_SERVICES", ""),
                   help="Comma-separated service names for AI context (e.g. ECS,RDS,ALB)")
    g.add_argument("--output-dir",
                   default=os.environ.get("CW_OUTPUT_DIR", "."),
                   help="Directory for report files (default: current dir)")
    g.add_argument("--output-format", default="both",
                   choices=["json", "markdown", "both", "none"])
    g.add_argument("--fail-on", default="critical",
                   choices=["critical", "high", "medium", "never"],
                   help="Exit code 1/2 when severity ≥ threshold (default: critical)")
    g.add_argument("--skip-ai-query", action="store_true",
                   help="Use built-in generic query instead of AI-generated one")
    g.add_argument("--custom-query",
                   help="Supply your own CloudWatch Logs Insights query string")
    g.add_argument("--dry-run", action="store_true",
                   help="Generate and print the query only; do not call AWS or AI")

    g = p.add_argument_group("EC2 Diagnostics  (optional — activates metrics + SSM)")
    g.add_argument("--ec2-instance-id",
                   default=os.environ.get("CW_EC2_INSTANCE_ID"),
                   help="EC2 instance ID  e.g. i-0abc1234def56789")
    g.add_argument("--skip-ssm", action="store_true",
                   default=os.environ.get("CW_SKIP_SSM", "").lower()
                   in ("1", "true", "yes"),
                   help="Collect CloudWatch Metrics but skip SSM Run Command")

    return p.parse_args()


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    args = _parse_args()

    # Validate
    errs = []
    if not args.description:   errs.append("--description  (or CW_DESCRIPTION)")
    if not args.incident_time: errs.append("--incident-time (or CW_INCIDENT_TIME)")
    if not args.log_groups:    errs.append("--log-groups   (or CW_LOG_GROUPS)")
    if not os.environ.get("ANTHROPIC_API_KEY"):
        errs.append("ANTHROPIC_API_KEY environment variable")
    if errs:
        for e in errs:
            print(RED(f"  ERROR: {e} is required"), file=sys.stderr)
        sys.exit(1)

    log_groups = [g.strip() for g in args.log_groups.split(",") if g.strip()]
    services   = [s.strip() for s in args.services.split(",")   if s.strip()]
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    incident_dt = _parse_time(args.incident_time)
    start_dt    = incident_dt - timedelta(minutes=args.window)
    end_dt      = incident_dt + timedelta(minutes=args.window)
    has_ec2     = bool(args.ec2_instance_id)

    ai_client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])

    # ── Banner ────────────────────────────────────────────────────────────────
    print()
    print(BOLD(CYAN("╔══ CloudWatch AI Incident Analyzer ══════════════════╗")))
    print(f"  Description  : {args.description}")
    print(f"  Incident     : {incident_dt.strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print(f"  Window       : ±{args.window} min  "
          f"({start_dt.strftime('%H:%M')} → {end_dt.strftime('%H:%M')} UTC)")
    print(f"  Log Groups   : {', '.join(log_groups)}")
    print(f"  Region       : {args.region}")
    if has_ec2:
        print(f"  EC2 Instance : {args.ec2_instance_id}  "
              f"(SSM: {'disabled' if args.skip_ssm else 'enabled'})")
    print()

    # ── Step 1: Build query ───────────────────────────────────────────────────
    print(BOLD("[ 1/4 ] Building CloudWatch Logs Insights query"))
    if args.custom_query:
        query = args.custom_query
        print(GREEN("  ✓ Custom query provided"))
    elif args.skip_ai_query:
        query = _GENERIC_QUERY
        print(GREEN("  ✓ Using built-in generic query"))
    else:
        try:
            query = _gen_query(args.description, log_groups, services, ai_client)
            print(GREEN("  ✓ AI-generated query ready"))
        except Exception as ex:
            print(YELLOW(f"  ⚠  AI query generation failed ({ex}) — using generic query"))
            query = _GENERIC_QUERY

    print(DIM(f"\n  Query:\n{'  ' + chr(10) + '  '.join(query.splitlines())}\n"))

    if args.dry_run:
        print(YELLOW("  --dry-run: stopping here. Paste the query into CloudWatch Logs Insights."))
        sys.exit(0)

    # ── Step 2: Query CloudWatch Logs ─────────────────────────────────────────
    print(BOLD("[ 2/4 ] Querying CloudWatch Logs"))
    try:
        rows = _run_logs_query(log_groups, query, start_dt, end_dt, args.region)
        log_text = _fmt_rows(rows)
    except Exception as ex:
        print(RED(f"  ✗ CloudWatch Logs query failed: {ex}"), file=sys.stderr)
        sys.exit(1)

    # ── Step 3: EC2 diagnostics (optional) ───────────────────────────────────
    ec2_text: str | None = None
    anomaly_flags: list  = []

    if has_ec2:
        print(BOLD(f"[ 3/4 ] EC2 Diagnostics — {args.ec2_instance_id}"))
        try:
            from ec2_diagnostics import collect_ec2_diagnostics
            ec2_text, anomaly_flags = collect_ec2_diagnostics(
                instance_id    = args.ec2_instance_id,
                region         = args.region,
                incident_dt    = incident_dt,
                window_minutes = args.window,
                skip_ssm       = args.skip_ssm,
            )
        except ImportError:
            print(YELLOW("  ⚠  ec2_diagnostics.py not found in the same directory — skipping"))
        except Exception as ex:
            print(YELLOW(f"  ⚠  EC2 diagnostics error: {ex} — continuing without"))
    else:
        print(BOLD("[ 3/4 ] EC2 Diagnostics — skipped  "
                   "(add --ec2-instance-id i-xxxx to enable)"))

    # ── Step 4: AI root-cause analysis ───────────────────────────────────────
    print(BOLD("[ 4/4 ] Running AI root-cause analysis"))
    try:
        result = _analyze(
            description   = args.description,
            incident_time = args.incident_time,
            window        = args.window,
            services      = services,
            log_text      = log_text,
            ec2_text      = ec2_text,
            anomaly_flags = anomaly_flags,
            ai_client     = ai_client,
        )
        print(GREEN("  ✓ Analysis complete"))
    except json.JSONDecodeError as ex:
        print(RED(f"  ✗ AI returned malformed JSON: {ex}"), file=sys.stderr)
        sys.exit(1)
    except Exception as ex:
        print(RED(f"  ✗ AI analysis failed: {ex}"), file=sys.stderr)
        sys.exit(1)

    # ── Render and save ───────────────────────────────────────────────────────
    _render_terminal(result, args.description, args.incident_time,
                     anomaly_flags, args.ec2_instance_id)

    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")

    if args.output_format in ("json", "both"):
        path = output_dir / f"incident_analysis_{ts}.json"
        path.write_text(json.dumps({
            "meta": {
                "description":    args.description,
                "incident_time":  args.incident_time,
                "window_minutes": args.window,
                "log_groups":     log_groups,
                "region":         args.region,
                "services":       services,
                "ec2_instance_id": args.ec2_instance_id,
                "generated_at":   datetime.utcnow().isoformat() + "Z",
                "query_used":     query,
            },
            "anomaly_flags": anomaly_flags,
            "analysis":      result,
            "raw_log_count": len(rows),
        }, indent=2))
        print(GREEN(f"  📄 JSON report     → {path}"))

    if args.output_format in ("markdown", "both"):
        path = output_dir / f"incident_analysis_{ts}.md"
        path.write_text(_render_markdown(
            result, args.incident_time, args.description,
            query, anomaly_flags, args.ec2_instance_id, len(rows),
        ))
        print(GREEN(f"  📝 Markdown report → {path}"))

    # ── Exit code ─────────────────────────────────────────────────────────────
    sev       = result.get("severity", "unknown")
    fail_map  = {"critical": 2, "high": 1, "medium": 0, "never": -1}
    threshold = fail_map.get(args.fail_on, 0)
    sev_exit  = SEV_EXIT.get(sev, 0)
    if threshold >= 0 and sev_exit >= threshold:
        print(RED(f"\n  Build gating: severity={sev} ≥ threshold={args.fail_on} "
                  f"→ exit {sev_exit}"))
        sys.exit(sev_exit)

    sys.exit(0)


if __name__ == "__main__":
    main()

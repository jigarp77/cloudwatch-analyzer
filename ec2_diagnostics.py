#!/usr/bin/env python3
"""
ec2_diagnostics.py
──────────────────
Collects EC2 health data from two sources when --ec2-instance-id is provided:

  Source A — CloudWatch Metrics API
      Standard:  CPU, network, disk I/O, EC2 status checks
      CW Agent:  memory %, swap %, disk %, process counts,
                 IO wait, steal, TCP connections

  Source B — AWS SSM Run Command  (no SSH needed)
      Live snapshot: top processes by CPU/mem, memory breakdown,
      OOM killer history, disk usage, open file descriptors,
      network connection summary, kernel errors, systemd failures,
      zombie processes, IO/CPU wait stats

The combined text is returned to cloudwatch_ai_analyzer.py and fed
to Claude along with the CloudWatch Logs for a unified root-cause analysis.
"""

import time
from datetime import datetime, timedelta, timezone
from typing import Optional


# ── CloudWatch Metrics definitions ────────────────────────────────────────────

# Always available (no agent required)
STANDARD_METRICS = [
    # (namespace, metric_name, unit, stat)
    ("AWS/EC2", "CPUUtilization",              "Percent", "Average"),
    ("AWS/EC2", "NetworkIn",                   "Bytes",   "Sum"),
    ("AWS/EC2", "NetworkOut",                  "Bytes",   "Sum"),
    ("AWS/EC2", "DiskReadBytes",               "Bytes",   "Sum"),
    ("AWS/EC2", "DiskWriteBytes",              "Bytes",   "Sum"),
    ("AWS/EC2", "DiskReadOps",                 "Count",   "Sum"),
    ("AWS/EC2", "DiskWriteOps",                "Count",   "Sum"),
    ("AWS/EC2", "StatusCheckFailed",           "Count",   "Maximum"),
    ("AWS/EC2", "StatusCheckFailed_System",    "Count",   "Maximum"),
    ("AWS/EC2", "StatusCheckFailed_Instance",  "Count",   "Maximum"),
    ("AWS/EC2", "CPUCreditBalance",            "Count",   "Average"),   # T-family only
    ("AWS/EC2", "CPUCreditUsage",              "Count",   "Average"),
]

# Requires CloudWatch Agent to be installed on the instance
AGENT_METRICS = [
    ("CWAgent", "mem_used_percent",        "Percent", "Average"),
    ("CWAgent", "mem_available_percent",   "Percent", "Average"),
    ("CWAgent", "swap_used_percent",       "Percent", "Average"),
    ("CWAgent", "disk_used_percent",       "Percent", "Maximum"),
    ("CWAgent", "disk_inodes_used",        "Count",   "Maximum"),
    ("CWAgent", "processes_running",       "Count",   "Average"),
    ("CWAgent", "processes_sleeping",      "Count",   "Average"),
    ("CWAgent", "processes_zombies",       "Count",   "Maximum"),
    ("CWAgent", "processes_blocked",       "Count",   "Maximum"),
    ("CWAgent", "cpu_usage_iowait",        "Percent", "Average"),
    ("CWAgent", "cpu_usage_steal",         "Percent", "Average"),
    ("CWAgent", "cpu_usage_user",          "Percent", "Average"),
    ("CWAgent", "cpu_usage_system",        "Percent", "Average"),
    ("CWAgent", "netstat_tcp_established", "Count",   "Maximum"),
    ("CWAgent", "netstat_tcp_time_wait",   "Count",   "Maximum"),
    ("CWAgent", "netstat_tcp_close_wait",  "Count",   "Maximum"),
]


def _fetch_one_metric(cw, namespace, metric_name, unit, stat,
                      instance_id, start_dt, end_dt, period=60):
    """Pull one metric time series. Returns [] if metric has no data."""
    try:
        resp = cw.get_metric_statistics(
            Namespace=namespace,
            MetricName=metric_name,
            Dimensions=[{"Name": "InstanceId", "Value": instance_id}],
            StartTime=start_dt,
            EndTime=end_dt,
            Period=period,
            Statistics=[stat],
            Unit=unit,
        )
        pts = sorted(resp["Datapoints"], key=lambda p: p["Timestamp"])
        return [{"time": p["Timestamp"].strftime("%H:%M:%S"),
                 "value": round(p[stat], 2)} for p in pts]
    except Exception:
        return []


def _sparkline(values):
    """ASCII sparkline for a list of numeric values."""
    if not values:
        return ""
    mx = max(values) or 1
    chars = "▁▂▃▄▅▆▇█"
    return "".join(chars[min(7, int(v / mx * 7))] for v in values[-12:])


def _summarize_metrics(metrics: dict) -> str:
    """Render metrics dict as a readable text block with anomaly flags."""
    if not metrics:
        return ("CloudWatch Metrics: no data retrieved.\n"
                "Possible reasons: wrong instance ID, no data in time window, "
                "or insufficient IAM permissions (cloudwatch:GetMetricStatistics).")

    lines = ["=" * 60, "CLOUDWATCH METRICS", "=" * 60]

    for name, pts in metrics.items():
        if not pts:
            continue
        vals = [p["value"] for p in pts]
        avg  = round(sum(vals) / len(vals), 2)
        peak = max(vals)
        peak_time = next(p["time"] for p in pts if p["value"] == peak)

        # Anomaly annotations
        flag = ""
        if name == "CPUUtilization"              and peak > 85:  flag = " ⚠ HIGH CPU"
        if name == "mem_used_percent"            and peak > 85:  flag = " ⚠ HIGH MEMORY"
        if name == "swap_used_percent"           and peak > 30:  flag = " ⚠ SWAP PRESSURE"
        if name == "cpu_usage_iowait"            and avg  > 15:  flag = " ⚠ IO WAIT"
        if name == "cpu_usage_steal"             and avg  > 10:  flag = " ⚠ CPU STEAL (noisy neighbor)"
        if name == "processes_zombies"           and peak > 5:   flag = " ⚠ ZOMBIES"
        if name == "processes_blocked"           and peak > 5:   flag = " ⚠ BLOCKED PROCESSES"
        if name == "disk_used_percent"           and peak > 90:  flag = " ⚠ DISK NEARLY FULL"
        if name == "disk_inodes_used"            and peak > 90:  flag = " ⚠ INODE EXHAUSTION"
        if name == "netstat_tcp_established"     and peak > 5000: flag = " ⚠ HIGH CONNECTIONS"
        if "StatusCheckFailed" in name           and peak > 0:   flag = " 🚨 STATUS CHECK FAILED"

        lines.append(f"\n{name}{flag}")
        lines.append(f"  avg={avg}  peak={peak} at {peak_time}  samples={len(pts)}")
        spark = _sparkline(vals)
        if spark:
            lines.append(f"  trend [{pts[0]['time']}→{pts[-1]['time']}]: {spark}")

    return "\n".join(lines)


def fetch_all_metrics(cw, instance_id, start_dt, end_dt) -> dict:
    results = {}
    for ns, name, unit, stat in STANDARD_METRICS + AGENT_METRICS:
        pts = _fetch_one_metric(cw, ns, name, unit, stat,
                                instance_id, start_dt, end_dt)
        if pts:
            results[name] = pts
    return results


# ── SSM Run Command ───────────────────────────────────────────────────────────

# Sections to collect — each becomes its own labelled block
SSM_COMMANDS = [
    ("System load and uptime",
     "uptime && echo '---' && cat /proc/loadavg"),

    ("Memory breakdown",
     "free -h && echo '---' && "
     "cat /proc/meminfo | grep -E 'MemTotal|MemFree|MemAvailable|Buffers:|Cached:|SwapTotal|SwapFree|Dirty:|Writeback:|Shmem:|HugePages'"),

    ("Top 20 processes by CPU",
     "ps aux --sort=-%cpu | head -21"),

    ("Top 20 processes by memory",
     "ps aux --sort=-%mem | head -21"),

    ("Zombie and blocked processes",
     "echo 'Zombie count:'; ps aux | awk '$8==\"Z\"' | wc -l; "
     "echo 'Zombie list:'; ps aux | awk '$8==\"Z\"'; "
     "echo 'Blocked (D-state) count:'; ps aux | awk '$8==\"D\"' | wc -l; "
     "echo 'Blocked list:'; ps aux | awk '$8==\"D\"'"),

    ("Disk usage and IO stats",
     "df -hT && echo '---' && "
     "(iostat -xz 1 3 2>/dev/null || echo 'iostat not available')"),

    ("Open file descriptors",
     "echo 'Kernel fd limit:'; cat /proc/sys/fs/file-max; "
     "echo 'Current fd usage:'; cat /proc/sys/fs/file-nr; "
     "echo 'Top fd consumers (top 10 processes):'; "
     "lsof 2>/dev/null | awk '{print $1}' | sort | uniq -c | sort -rn | head -10 || echo 'lsof unavailable'"),

    ("Network connections",
     "ss -s && echo '---' && "
     "echo 'Active connections by state:'; ss -tan | awk 'NR>1{print $1}' | sort | uniq -c | sort -rn && "
     "echo '---' && echo 'Top remote IPs:'; ss -tn | awk 'NR>1{print $5}' | cut -d: -f1 | sort | uniq -c | sort -rn | head -15"),

    ("Listening services",
     "ss -tlnp"),

    ("OOM killer history",
     "echo 'From dmesg:'; dmesg --ctime 2>/dev/null | grep -iE 'oom|killed process|out of memory|memory pressure' | tail -40; "
     "echo '---From syslog:'; grep -iE 'oom|killed process|out of memory' /var/log/syslog 2>/dev/null | tail -20 || "
     "grep -iE 'oom|killed process|out of memory' /var/log/messages 2>/dev/null | tail -20 || echo 'No syslog found'"),

    ("Kernel errors (dmesg)",
     "dmesg --ctime 2>/dev/null | grep -iE 'error|warn|fail|panic|segfault|hung_task|soft lockup|RCU|EXT4|XFS|NFS|nvme|ata[0-9]' | tail -40"),

    ("Failed systemd services",
     "systemctl --failed --no-legend 2>/dev/null || echo 'systemctl not available'"),

    ("Recent system errors (journal/syslog)",
     "journalctl -p err..crit -n 60 --no-pager 2>/dev/null || "
     "tail -60 /var/log/syslog 2>/dev/null || "
     "tail -60 /var/log/messages 2>/dev/null || echo 'No system log accessible'"),

    ("CPU steal and IO wait stats",
     "mpstat -P ALL 1 3 2>/dev/null | tail -20 || vmstat 1 5 || echo 'vmstat/mpstat unavailable'"),

    ("System resource limits",
     "ulimit -a && echo '---' && "
     "cat /proc/sys/kernel/threads-max 2>/dev/null && "
     "cat /proc/sys/vm/overcommit_memory 2>/dev/null && "
     "cat /proc/sys/vm/swappiness 2>/dev/null"),

    ("Recently modified config files (last 2 hours)",
     "find /etc /usr/local/etc -name '*.conf' -newer /tmp -mmin -120 2>/dev/null | head -20 || echo 'none found'"),

    ("Active cron and scheduled jobs",
     "ps aux | grep -E 'cron|anacron|at ' | grep -v grep; "
     "crontab -l 2>/dev/null | grep -v '^#' | grep -v '^$' || echo 'no user crontab'"),
]


def _run_ssm(ssm, instance_id) -> dict:
    """
    Run all diagnostic commands as a single SSM invocation.
    Returns { section_label: output_text }
    """
    # Build one combined shell script
    script_parts = []
    for label, cmd in SSM_COMMANDS:
        script_parts.append(f"echo '###SECTION###{label}###'")
        script_parts.append(cmd)
        script_parts.append("echo ''")
    full_script = "\n".join(script_parts)

    try:
        resp = ssm.send_command(
            InstanceIds=[instance_id],
            DocumentName="AWS-RunShellScript",
            Parameters={"commands": [full_script]},
            TimeoutSeconds=120,
            Comment="CloudWatch AI Analyzer — incident diagnostics",
        )
        cmd_id = resp["Command"]["CommandId"]
    except Exception as e:
        err = str(e)
        hint = ""
        if "InvalidInstanceId" in err:
            hint = (" Verify the instance is running and SSM Agent is installed. "
                    "Check IAM role has AmazonSSMManagedInstanceCore policy.")
        elif "AccessDenied" in err:
            hint = " Caller needs ssm:SendCommand and ssm:GetCommandInvocation permissions."
        return {"⚠ SSM unavailable": err + hint}

    # Poll up to 90 seconds
    for _ in range(30):
        time.sleep(3)
        try:
            inv = ssm.get_command_invocation(CommandId=cmd_id, InstanceId=instance_id)
        except ssm.exceptions.InvocationDoesNotExist:
            continue
        except Exception as e:
            return {"⚠ SSM poll error": str(e)}

        status = inv["Status"]
        if status in ("Success", "Failed", "TimedOut", "Cancelled", "DeliveryTimedOut"):
            stdout = inv.get("StandardOutputContent", "")
            stderr = inv.get("StandardErrorContent", "")
            results = _parse_ssm_output(stdout)
            if stderr:
                results["stderr"] = stderr[:1000]
            if status != "Success":
                results["_status"] = f"SSM command finished with status: {status}"
            return results

    return {"⚠ SSM timeout": "Command did not complete within 90 seconds"}


def _parse_ssm_output(stdout: str) -> dict:
    """Split combined SSM stdout into labelled sections."""
    results = {}
    current_label = "general"
    current_lines = []

    for line in stdout.splitlines():
        if line.startswith("###SECTION###") and line.endswith("###"):
            if current_lines:
                results[current_label] = "\n".join(current_lines).strip()
            current_label = line[13:-3]
            current_lines = []
        else:
            current_lines.append(line)

    if current_lines:
        results[current_label] = "\n".join(current_lines).strip()

    return results


def _format_ssm(ssm_results: dict) -> str:
    if not ssm_results:
        return "SSM diagnostics: no output."

    lines = ["=" * 60, "EC2 LIVE SYSTEM DIAGNOSTICS (via SSM Run Command)", "=" * 60]
    for label, output in ssm_results.items():
        if label.startswith("_"):
            continue
        lines.append(f"\n── {label} ──")
        lines.append((output or "(empty)")[:3000])   # cap per section

    return "\n".join(lines)


# ── Heuristic anomaly detection (pre-AI) ─────────────────────────────────────

def _detect_anomalies(metrics: dict, ssm_results: dict) -> list:
    flags = []

    for name, pts in metrics.items():
        if not pts:
            continue
        vals = [p["value"] for p in pts]
        peak = max(vals)
        avg  = sum(vals) / len(vals)

        if name == "CPUUtilization"          and peak > 90:
            flags.append(f"CPU spike: peak {peak}% (avg {avg:.1f}%)")
        if name == "mem_used_percent"        and peak > 88:
            flags.append(f"Memory critical: peak {peak}% used")
        if name == "swap_used_percent"       and peak > 30:
            flags.append(f"Swap pressure: {peak}% — likely memory exhaustion")
        if name == "cpu_usage_iowait"        and avg > 15:
            flags.append(f"IO wait avg {avg:.1f}% — disk/NFS bottleneck suspected")
        if name == "cpu_usage_steal"         and avg > 10:
            flags.append(f"CPU steal avg {avg:.1f}% — hypervisor contention")
        if name == "disk_used_percent"       and peak > 90:
            flags.append(f"Disk usage critical: {peak}%")
        if name == "disk_inodes_used"        and peak > 90:
            flags.append(f"Inode exhaustion: {peak}% used")
        if name == "processes_zombies"       and peak > 5:
            flags.append(f"Zombie processes: {int(peak)} — possible parent crash")
        if name == "processes_blocked"       and peak > 5:
            flags.append(f"D-state (blocked) processes: {int(peak)} — IO deadlock likely")
        if "StatusCheckFailed" in name       and peak > 0:
            flags.append(f"EC2 STATUS CHECK FAILED: {name}")
        if name == "netstat_tcp_established" and peak > 5000:
            flags.append(f"High TCP connections: {int(peak)} established")
        if name == "netstat_tcp_time_wait"   and peak > 10000:
            flags.append(f"TCP TIME_WAIT flood: {int(peak)} — port exhaustion risk")

    for label, output in ssm_results.items():
        if not isinstance(output, str):
            continue
        low = output.lower()
        if any(kw in low for kw in ("oom", "out of memory", "killed process")):
            flags.append("OOM killer events found in dmesg/syslog")
        if "no space left" in low:
            flags.append("'No space left on device' in system logs — disk full")
        if "segfault" in low or "segmentation fault" in low:
            flags.append("Segmentation fault in kernel messages")
        if "hung_task" in low:
            flags.append("Hung task warning — likely IO deadlock")
        if "soft lockup" in low:
            flags.append("Soft lockup detected — kernel/CPU stall")
        if "connection refused" in low:
            flags.append("'Connection refused' in system output — service crash suspected")

    return flags


# ── Public entry point ────────────────────────────────────────────────────────

def collect_ec2_diagnostics(instance_id: str, region: str,
                             incident_dt: datetime, window_minutes: int,
                             skip_ssm: bool = False) -> tuple:
    """
    Called by cloudwatch_ai_analyzer.py.

    Returns:
        (combined_diagnostic_text: str, anomaly_flags: list[str])
    """
    import boto3

    cw  = boto3.client("cloudwatch", region_name=region)
    ssm = boto3.client("ssm",        region_name=region)

    start_dt = incident_dt - timedelta(minutes=window_minutes)
    end_dt   = incident_dt + timedelta(minutes=window_minutes)

    sections = []

    # ── A: CloudWatch Metrics ─────────────────────────────────────────────────
    print("    Fetching CloudWatch metrics …")
    metrics = fetch_all_metrics(cw, instance_id, start_dt, end_dt)
    metrics_text = _summarize_metrics(metrics)
    sections.append(metrics_text)

    std_found   = sum(1 for k in metrics if k in [m[1] for m in STANDARD_METRICS])
    agent_found = sum(1 for k in metrics if k in [m[1] for m in AGENT_METRICS])
    print(f"    ✓ {std_found} standard metrics, {agent_found} CloudWatch Agent metrics retrieved")
    if agent_found == 0:
        print("      ℹ  Install CloudWatch Agent on the instance for mem/process/disk metrics")

    # ── B: SSM Live Diagnostics ───────────────────────────────────────────────
    ssm_results = {}
    if skip_ssm:
        print("    SSM skipped (--skip-ssm)")
    else:
        print("    Running SSM live diagnostics (no SSH needed) …")
        ssm_results = _run_ssm(ssm, instance_id)
        if any(k.startswith("⚠") for k in ssm_results):
            err_key = next(k for k in ssm_results if k.startswith("⚠"))
            print(f"    ⚠  SSM issue: {ssm_results[err_key][:120]}")
            print("       Continuing with metrics only.")
        else:
            ok_sections = [k for k in ssm_results if not k.startswith("_")]
            print(f"    ✓ {len(ok_sections)} live diagnostic sections collected")
        sections.append(_format_ssm(ssm_results))

    # ── C: Heuristic anomaly flags ────────────────────────────────────────────
    anomalies = _detect_anomalies(metrics, ssm_results)
    if anomalies:
        flag_block = (
            "=" * 60 + "\n"
            "PRE-ANALYSIS ANOMALY FLAGS (rule-based, before AI)\n"
            + "=" * 60 + "\n"
            + "\n".join(f"  ⚠  {f}" for f in anomalies)
        )
        sections.insert(0, flag_block)
        print(f"    ⚠  {len(anomalies)} anomaly flag(s) pre-detected")
    else:
        print("    ✓ No obvious anomalies from heuristic scan")

    return "\n\n".join(sections), anomalies

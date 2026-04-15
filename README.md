# CloudWatch AI Incident Analyzer

End-to-end automated root-cause analysis for AWS incidents using **CloudWatch Logs + EC2 Metrics + SSM live diagnostics + Claude AI**.

Runs as a **Jenkins job**, **GitHub Actions workflow**, or plain **CLI script**.

---

## How It Works

```
You provide:  description + log groups + incident time  [ + optional EC2 instance ID ]
                                  │
             ┌────────────────────▼─────────────────────┐
             │   Step 1: AI generates optimised          │
             │           CloudWatch Logs Insights query  │
             └────────────────────┬─────────────────────┘
                                  │
             ┌────────────────────▼─────────────────────┐
             │   Step 2: Query CloudWatch Logs           │
             │           (up to 500 entries)             │
             └────────────────────┬─────────────────────┘
                                  │
             ┌────────────────────▼─────────────────────┐
             │   Step 3: EC2 only (if instance ID given) │
             │   A. CloudWatch Metrics                   │
             │      CPU, network, disk I/O, status checks│
             │      + memory/process if CW Agent installed│
             │   B. SSM Run Command (no SSH needed)      │
             │      top procs, memory, OOM history,      │
             │      TCP connections, disk, kernel errors  │
             │   C. Heuristic anomaly pre-detection       │
             └────────────────────┬─────────────────────┘
                                  │
             ┌────────────────────▼─────────────────────┐
             │   Step 4: Claude analyses ALL data        │
             │           Logs + Metrics + SSM snapshot   │
             │           → root cause, timeline,         │
             │             evidence, actions, prevention │
             └────────────────────┬─────────────────────┘
                                  │
                         JSON + Markdown reports
                         Exit code: 0 / 1 (high) / 2 (critical)
```

---

## Files

```
cloudwatch_ai_analyzer.py          # Main orchestrator — run this
ec2_diagnostics.py                 # EC2 metrics + SSM module (auto-loaded)
requirements.txt                   # Python deps: anthropic, boto3
Jenkinsfile                        # Jenkins declarative pipeline
.github/workflows/cloudwatch-analyze.yml   # GitHub Actions workflow
```

---

## Prerequisites

### Python packages
```bash
pip install -r requirements.txt
```

### AWS IAM permissions
The AWS identity running this tool needs:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudWatchLogsRead",
      "Effect": "Allow",
      "Action": [
        "logs:StartQuery",
        "logs:GetQueryResults",
        "logs:StopQuery",
        "logs:DescribeLogGroups"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CloudWatchMetricsRead",
      "Effect": "Allow",
      "Action": [
        "cloudwatch:GetMetricStatistics",
        "cloudwatch:ListMetrics"
      ],
      "Resource": "*"
    },
    {
      "Sid": "SSMRunCommand",
      "Effect": "Allow",
      "Action": [
        "ssm:SendCommand",
        "ssm:GetCommandInvocation"
      ],
      "Resource": "*"
    }
  ]
}
```

> **Note** — SSM permissions are only needed when using `--ec2-instance-id`.  
> The EC2 instance itself needs the `AmazonSSMManagedInstanceCore` managed policy on its IAM role and SSM Agent running (pre-installed on Amazon Linux 2/2023 and Ubuntu 20.04+).

### CloudWatch Agent (optional but recommended for EC2)
Install the [CloudWatch Agent](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/install-CloudWatch-Agent-on-EC2-Instance.html) to unlock memory, swap, disk %, zombie count, and TCP connection metrics.

---

## Quick Start — CLI

```bash
export ANTHROPIC_API_KEY="sk-ant-..."
export AWS_ACCESS_KEY_ID="AKIA..."
export AWS_SECRET_ACCESS_KEY="..."

# General (ECS / Lambda / RDS / ALB)
python cloudwatch_ai_analyzer.py \
    --description    "Users getting 504 on /api/checkout" \
    --incident-time  "2024-01-15 09:30:00" \
    --log-groups     "/ecs/api-service,/aws/rds/my-db/slowquery" \
    --region         us-east-1 \
    --window         30

# EC2 — full diagnostics (metrics + SSM)
python cloudwatch_ai_analyzer.py \
    --description      "High CPU, app returning 503" \
    --incident-time    "2024-01-15 09:30:00" \
    --log-groups       "/var/log/app,/var/log/nginx" \
    --region           us-east-1 \
    --ec2-instance-id  i-0abc1234def56789

# EC2 — metrics only, skip SSM
python cloudwatch_ai_analyzer.py \
    --ec2-instance-id  i-0abc1234def56789 \
    --skip-ssm \
    ...

# Generate query only (no AWS calls)
python cloudwatch_ai_analyzer.py --dry-run ...
```

### All CLI flags

| Flag | Env var | Default | Description |
|------|---------|---------|-------------|
| `--description` | `CW_DESCRIPTION` | required | Plain-English incident description |
| `--incident-time` | `CW_INCIDENT_TIME` | required | `YYYY-MM-DD HH:MM:SS` UTC |
| `--log-groups` | `CW_LOG_GROUPS` | required | Comma-separated log group names |
| `--region` | `CW_REGION` | `us-east-1` | AWS region |
| `--window` | `CW_WINDOW_MINUTES` | `30` | ±minutes to search |
| `--services` | `CW_SERVICES` | `` | Service hints (e.g. `ECS,RDS`) |
| `--ec2-instance-id` | `CW_EC2_INSTANCE_ID` | `` | Enables metrics + SSM |
| `--skip-ssm` | `CW_SKIP_SSM` | false | Metrics only, skip SSM |
| `--output-dir` | `CW_OUTPUT_DIR` | `.` | Report output directory |
| `--output-format` | — | `both` | `json` / `markdown` / `both` / `none` |
| `--fail-on` | — | `critical` | Exit code threshold |
| `--skip-ai-query` | — | false | Use built-in generic query |
| `--custom-query` | — | — | Your own CW Insights query |
| `--dry-run` | — | false | Print query only, no AWS calls |

---

## Jenkins Setup

### 1. Add credentials

**Manage Jenkins → Credentials → System → Global → Add Credential**

| Credential ID | Type | Value |
|--------------|------|-------|
| `anthropic-api-key` | Secret text | Anthropic API key |
| `aws-access-key-id` | Secret text | AWS key ID |
| `aws-secret-access-key` | Secret text | AWS secret key |

### 2. Create pipeline

1. **New Item** → **Pipeline**
2. **Pipeline** → Definition: **Pipeline script from SCM**
3. SCM: **Git** → your repo URL
4. Script Path: `Jenkinsfile`
5. Save

### 3. Trigger manually

**Build with Parameters** → fill in the form → **Build**.

### 4. Trigger via Jenkins API

```bash
curl -X POST \
  "https://jenkins.example.com/job/cw-analyzer/buildWithParameters" \
  --user "$JENKINS_USER:$JENKINS_TOKEN" \
  --data-urlencode "DESCRIPTION=Users getting 504 on /api/checkout" \
  --data-urlencode "INCIDENT_TIME=2024-01-15 09:30:00" \
  --data-urlencode "LOG_GROUPS=/ecs/api-service,/aws/rds/slowquery" \
  --data-urlencode "REGION=us-east-1" \
  --data-urlencode "WINDOW_MINUTES=30" \
  --data-urlencode "EC2_INSTANCE_ID=" \
  --data-urlencode "FAIL_ON_SEVERITY=critical"
```

---

## GitHub Actions Setup

### 1. Add secrets

**Settings → Secrets and variables → Actions → New repository secret**

| Name | Value |
|------|-------|
| `ANTHROPIC_API_KEY` | Anthropic API key |
| `AWS_ACCESS_KEY_ID` | AWS key ID |
| `AWS_SECRET_ACCESS_KEY` | AWS secret key |

### 2. Trigger manually

**Actions** → **CloudWatch AI Incident Analyzer** → **Run workflow** → fill the form.

### 3. Trigger via GitHub API

```bash
curl -X POST \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  -H "Accept: application/vnd.github+json" \
  "https://api.github.com/repos/OWNER/REPO/actions/workflows/cloudwatch-analyze.yml/dispatches" \
  -d '{
    "ref": "main",
    "inputs": {
      "description":     "ALB 5xx spike on /api/orders",
      "incident_time":   "2024-01-15 09:30:00",
      "log_groups":      "/ecs/orders-svc,/aws/rds/orders/slowquery",
      "region":          "us-east-1",
      "window_minutes":  "30",
      "ec2_instance_id": "",
      "fail_on_severity": "high"
    }
  }'
```

### 4. Trigger automatically from a CloudWatch Alarm

```
CloudWatch Alarm → SNS Topic → Lambda → GitHub repository_dispatch
```

**Lambda function (Python):**

```python
import json, os, urllib3

def handler(event, context):
    alarm = json.loads(event["Records"][0]["Sns"]["Message"])
    http  = urllib3.PoolManager()

    payload = {
        "event_type": "cloudwatch-incident",
        "client_payload": {
            "description":    f"CloudWatch Alarm: {alarm['AlarmName']} — {alarm['NewStateReason'][:200]}",
            "incident_time":  alarm["StateChangeTime"][:19].replace("T", " "),
            "log_groups":     os.environ["DEFAULT_LOG_GROUPS"],
            "region":         os.environ["AWS_REGION"],
            "window_minutes": "30",
            "ec2_instance_id": os.environ.get("EC2_INSTANCE_ID", ""),
            "fail_on_severity": "high",
        }
    }

    http.request(
        "POST",
        f"https://api.github.com/repos/{os.environ['GH_REPO']}/dispatches",
        headers={
            "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
            "Content-Type":  "application/json",
            "Accept":        "application/vnd.github+json",
        },
        body=json.dumps(payload).encode(),
    )
```

---

## Sample Output

### Terminal
```
╔══ CloudWatch AI Incident Analyzer ══════════════════╗
  Description  : High CPU, 503 errors from app server
  Incident     : 2024-01-15 09:30:00 UTC
  Window       : ±30 min  (09:00 → 10:00 UTC)
  Log Groups   : /var/log/app, /var/log/nginx
  Region       : us-east-1
  EC2 Instance : i-0abc1234def56789  (SSM: enabled)

[ 1/4 ] Building CloudWatch Logs Insights query
  ✓ AI-generated query ready

[ 2/4 ] Querying CloudWatch Logs
  ✓ 287 log entries returned

[ 3/4 ] EC2 Diagnostics — i-0abc1234def56789
  ✓ 12 standard metrics, 9 CloudWatch Agent metrics retrieved
  ✓ 17 live diagnostic sections collected
  ⚠  3 anomaly flag(s) pre-detected

[ 4/4 ] Running AI root-cause analysis
  ✓ Analysis complete

══════════════════════════════════════════════════════════════════════
  CLOUDWATCH AI — ROOT CAUSE ANALYSIS REPORT
══════════════════════════════════════════════════════════════════════
  Description : High CPU, 503 errors from app server
  Time        : 2024-01-15 09:30:00 UTC
  EC2         : i-0abc1234def56789
  Severity    : CRITICAL   Confidence: HIGH
  Category    : Memory Exhaustion
══════════════════════════════════════════════════════════════════════

▶ PRE-DETECTED ANOMALIES
    ⚠  Memory critical: peak 97% used
    ⚠  Swap pressure: 68% — likely memory exhaustion
    ⚠  OOM killer events found in dmesg/syslog

▶ ROOT CAUSE
    JVM heap exhaustion on the app server triggered the OOM killer,
    which terminated the worker processes causing 503s.

▶ INCIDENT TIMELINE
    09:22  Memory usage crosses 85% as traffic ramps up
    09:27  Swap usage begins — JVM GC pressure increases
    09:29  OOM killer fires: kills app-worker PID 4821 (2.1 GB RSS)
    09:30  Nginx upstream receives no response → 503 to users
    09:31  systemd restarts app-worker; 503s subside within 90 s

▶ KEY EVIDENCE
    • dmesg: "Out of memory: Kill process 4821 (app-worker) score 892"
    • mem_used_percent peak: 97.3% at 09:29:05
    • swap_used_percent peak: 68.1% at 09:28:50
    • Nginx error.log: "[error] connect() failed (111: Connection refused)"

▶ IMMEDIATE ACTIONS
    1. Restart app-worker if not auto-restarted: sudo systemctl restart app-worker
    2. Set JVM heap limit: add -Xmx2g -Xms2g to JVM_OPTS and restart
    3. Check for memory leaks: jmap -histo:live <pid> | head -30
    4. Scale instance vertically (current: m5.large → m5.xlarge) or add instances

▶ PREVENTION STEPS
    → Add CloudWatch alarm: mem_used_percent > 80% for 5 min → page on-call
    → Set -XX:+HeapDumpOnOutOfMemoryError to capture heap dumps for analysis
    → Implement JVM memory trending dashboard
    → Consider container-based deployment to enforce memory limits

▶ IMPACTED COMPONENTS
    [JVM App Worker]  [Nginx]  [ALB Target Group]
══════════════════════════════════════════════════════════════════════

  📄 JSON report     → reports/incident_analysis_20240115_093512.json
  📝 Markdown report → reports/incident_analysis_20240115_093512.md
```

---

## Exit Codes

| Code | Meaning | Jenkins result | GHA result |
|------|---------|---------------|------------|
| `0` | OK (low / medium severity) | SUCCESS | ✅ |
| `1` | High severity | UNSTABLE | ⚠️ |
| `2` | Critical severity | FAILURE | ❌ |
| `1` | Script / AWS / API error | FAILURE | ❌ |

---

## What EC2 Diagnostics Collects

### CloudWatch Metrics (no agent needed)
CPU utilisation, network in/out, disk read/write bytes & ops, EC2 status checks, CPU credit balance

### CloudWatch Agent metrics (if agent installed)
`mem_used_percent`, `swap_used_percent`, `disk_used_percent`, `disk_inodes_used`,
`processes_running/sleeping/zombies/blocked`, `cpu_usage_iowait/steal/user/system`,
`netstat_tcp_established/time_wait/close_wait`

### SSM Run Command — live snapshot (no SSH)
| Section | Reveals |
|---------|---------|
| System load and uptime | Load averages, uptime |
| Memory breakdown | free -h, /proc/meminfo |
| Top 20 by CPU | Runaway processes |
| Top 20 by memory | Memory hogs |
| Zombie + blocked processes | Parent crashes, IO deadlocks |
| Disk usage + iostat | Full disks, IO saturation |
| Open file descriptors | FD exhaustion |
| Network connections | TCP flood, port exhaustion |
| Listening services | ss -tlnp |
| OOM killer history | dmesg + syslog |
| Kernel errors | Segfaults, hung tasks, lockups |
| Failed systemd services | Crashed daemons |
| Recent system errors | journalctl -p err |
| CPU steal + IO wait | mpstat / vmstat |
| Resource limits | ulimit, kernel params |
| Recently modified configs | Deployment-caused regressions |
| Active cron jobs | Scheduled job interference |

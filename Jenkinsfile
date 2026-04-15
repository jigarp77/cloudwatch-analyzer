// ─────────────────────────────────────────────────────────────────────────────
// CloudWatch AI Incident Analyzer — Jenkins Declarative Pipeline
//
// Required credentials (Manage Jenkins → Credentials → Global):
//   ID                      Type          Notes
//   ──────────────────────  ────────────  ──────────────────────────────────
//   anthropic-api-key       Secret text   Anthropic API key
//   aws-access-key-id       Secret text   AWS key ID with CW Logs + Metrics + SSM read
//   aws-secret-access-key   Secret text   Matching AWS secret
//
// Trigger this pipeline:
//   • Manually via "Build with Parameters" in the Jenkins UI
//   • Via Jenkins REST API (see README.md for curl example)
//   • From a CloudWatch Alarm → SNS → Lambda → Jenkins webhook
//
// Artifacts published after every run:
//   reports/incident_analysis_<timestamp>.json
//   reports/incident_analysis_<timestamp>.md
// ─────────────────────────────────────────────────────────────────────────────

pipeline {

    agent {
        // Use a Docker image that has Python 3.11.
        // Remove the docker{} block and use `label 'linux'` if your agents
        // already have Python 3.10+ installed.
        docker {
            image 'python:3.11-slim'
            args  '--user root'
        }
    }

    // ── Build parameters ─────────────────────────────────────────────────────
    parameters {
        string(
            name: 'DESCRIPTION',
            defaultValue: '',
            description: 'Plain-English incident description  '
                       + '(e.g. "Users getting 504 on /api/checkout since 09:30")'
        )
        string(
            name: 'INCIDENT_TIME',
            defaultValue: '',
            description: 'Approximate UTC time YYYY-MM-DD HH:MM:SS. '
                       + 'Leave blank to use the current time.'
        )
        string(
            name: 'LOG_GROUPS',
            defaultValue: '',
            description: 'Comma-separated CloudWatch log group names  '
                       + '(e.g. /ecs/api-service,/aws/rds/my-db/slowquery)'
        )
        choice(
            name: 'REGION',
            choices: [
                'us-east-1','us-east-2','us-west-1','us-west-2',
                'eu-west-1','eu-west-2','eu-central-1',
                'ap-southeast-1','ap-southeast-2','ap-northeast-1','ap-south-1'
            ],
            description: 'AWS region where the log groups reside'
        )
        choice(
            name: 'WINDOW_MINUTES',
            choices: ['30','15','60','120','240'],
            description: 'Minutes to search before and after the incident time'
        )
        string(
            name: 'SERVICES',
            defaultValue: '',
            description: 'Optional: comma-separated service hints for AI context  '
                       + '(e.g. ECS,RDS,ALB)'
        )
        string(
            name: 'EC2_INSTANCE_ID',
            defaultValue: '',
            description: 'Optional: EC2 instance ID  (e.g. i-0abc1234def56789)  '
                       + 'Enables CloudWatch Metrics + SSM live diagnostics.'
        )
        booleanParam(
            name: 'SKIP_SSM',
            defaultValue: false,
            description: 'If EC2 instance ID is set: collect metrics only, '
                       + 'skip SSM Run Command'
        )
        choice(
            name: 'FAIL_ON_SEVERITY',
            choices: ['critical','high','medium','never'],
            description: 'Mark build FAILURE (exit 2) or UNSTABLE (exit 1) '
                       + 'when severity reaches this level'
        )
        booleanParam(
            name: 'SKIP_AI_QUERY',
            defaultValue: false,
            description: 'Use the built-in generic query instead of '
                       + 'having AI generate one'
        )
    }

    // ── Injected secrets and shared env ──────────────────────────────────────
    environment {
        ANTHROPIC_API_KEY     = credentials('anthropic-api-key')
        AWS_ACCESS_KEY_ID     = credentials('aws-access-key-id')
        AWS_SECRET_ACCESS_KEY = credentials('aws-secret-access-key')
        CW_OUTPUT_DIR         = 'reports'
        PYTHONDONTWRITEBYTECODE = '1'
        PYTHONUNBUFFERED      = '1'
    }

    options {
        timestamps()
        timeout(time: 20, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '100'))
        disableConcurrentBuilds()
        ansiColor('xterm')
    }

    // ── Stages ────────────────────────────────────────────────────────────────
    stages {

        stage('Validate inputs') {
            steps {
                script {
                    // Fail fast if required params are missing
                    if (!params.DESCRIPTION?.trim()) {
                        error "DESCRIPTION parameter is required"
                    }
                    if (!params.LOG_GROUPS?.trim()) {
                        error "LOG_GROUPS parameter is required"
                    }

                    // Default incident time to "now" if blank
                    if (params.INCIDENT_TIME?.trim()) {
                        env.EFFECTIVE_TIME = params.INCIDENT_TIME.trim()
                    } else {
                        env.EFFECTIVE_TIME = sh(
                            script: "date -u '+%Y-%m-%d %H:%M:%S'",
                            returnStdout: true
                        ).trim()
                        echo "No INCIDENT_TIME supplied — using current UTC: ${env.EFFECTIVE_TIME}"
                    }

                    // Print a summary banner
                    echo """
┌──────────────────────────────────────────────────────────────┐
│  CloudWatch AI Incident Analyzer
├──────────────────────────────────────────────────────────────┤
│  Description  : ${params.DESCRIPTION}
│  Time (UTC)   : ${env.EFFECTIVE_TIME}
│  Window       : ±${params.WINDOW_MINUTES} minutes
│  Log Groups   : ${params.LOG_GROUPS}
│  Region       : ${params.REGION}
│  Services     : ${params.SERVICES ?: 'not specified'}
│  EC2 Instance : ${params.EC2_INSTANCE_ID ?: 'none (EC2 diagnostics disabled)'}
│  Skip SSM     : ${params.SKIP_SSM}
│  Fail on      : ${params.FAIL_ON_SEVERITY}
└──────────────────────────────────────────────────────────────┘
"""
                }
            }
        }

        stage('Install dependencies') {
            steps {
                sh '''
                    pip install --quiet --no-cache-dir \
                        "anthropic>=0.28.0" \
                        "boto3>=1.34.0" \
                        "botocore>=1.34.0"
                    echo "Dependencies installed"
                '''
            }
        }

        stage('Run analysis') {
            steps {
                script {
                    def flags = []
                    if (params.SKIP_AI_QUERY)                  flags << '--skip-ai-query'
                    if (params.SKIP_SSM)                       flags << '--skip-ssm'
                    if (params.EC2_INSTANCE_ID?.trim())        flags << "--ec2-instance-id '${params.EC2_INSTANCE_ID.trim()}'"

                    def cmd = """
                        python cloudwatch_ai_analyzer.py \\
                            --description   '${params.DESCRIPTION.replace("'", "'\\''")}' \\
                            --incident-time '${env.EFFECTIVE_TIME}' \\
                            --log-groups    '${params.LOG_GROUPS}' \\
                            --region        '${params.REGION}' \\
                            --window        '${params.WINDOW_MINUTES}' \\
                            --services      '${params.SERVICES ?: ""}' \\
                            --output-dir    '${env.CW_OUTPUT_DIR}' \\
                            --output-format both \\
                            --fail-on       '${params.FAIL_ON_SEVERITY}' \\
                            ${flags.join(' \\\n                            ')}
                    """

                    def exitCode = sh(script: cmd, returnStatus: true)

                    if (exitCode == 2) {
                        currentBuild.result = 'FAILURE'
                        error "CRITICAL severity detected — see analysis report"
                    } else if (exitCode == 1) {
                        currentBuild.result = 'UNSTABLE'
                        unstable "HIGH severity detected — see analysis report"
                    } else if (exitCode != 0) {
                        error "Analyzer failed with exit code ${exitCode}"
                    }
                }
            }
        }

        stage('Publish reports') {
            steps {
                // Archive JSON + Markdown as build artefacts
                archiveArtifacts(
                    artifacts: 'reports/*.json,reports/*.md',
                    fingerprint: true,
                    allowEmptyArchive: false
                )

                // Write the Markdown report into the build summary
                script {
                    def mdFiles = findFiles(glob: 'reports/*.md')
                    if (mdFiles.length > 0) {
                        def content = readFile(mdFiles[0].path)
                        // Write to a summary file Jenkins can display
                        writeFile file: 'build-summary.md', text: content
                        // If you have the "Markdown" Jenkins plugin:
                        // markdownSummary text: content
                    }
                }
            }
        }
    }

    // ── Post ──────────────────────────────────────────────────────────────────
    post {
        always {
            sh 'find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true'
        }
        success {
            echo "✅ Analysis complete — check the archived reports"
        }
        unstable {
            echo "⚠️  HIGH severity detected — review the Markdown report"
            // Uncomment to add Slack notification:
            // slackSend channel: '#incidents',
            //   message: "⚠️ HIGH severity incident: ${params.DESCRIPTION} — ${BUILD_URL}"
        }
        failure {
            echo "🚨 CRITICAL severity or analysis error"
            // Uncomment to add Slack notification:
            // slackSend channel: '#incidents', color: 'danger',
            //   message: "🚨 CRITICAL: ${params.DESCRIPTION} — ${BUILD_URL}"
        }
        cleanup {
            cleanWs()
        }
    }
}

// AutoSecOps Declarative Jenkins Pipeline
// Requires: SSH Agent Plugin ('sshagent') and Credentials:
//   - autosecops-ansible-ssh (SSH Username with private key for user 'ansible')
//   - autosecops-webhook-url (Secret Text for Discord/Slack webhook, optional offline)

pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '20'))
    }

    parameters {
        booleanParam(
            name: 'AUTO_APPROVE',
            defaultValue: false,
            description: 'Skip manual approval gate for unattended scheduled runs'
        )
        booleanParam(
            name: 'OFFLINE_MODE',
            defaultValue: false,
            description: 'Set apt_allow_offline_skip=true when running without internet/APT mirror access'
        )
        string(
            name: 'TARGET_HOST',
            defaultValue: 'target-web-01',
            description: 'Ansible inventory host to scan and remediate'
        )
        string(
            name: 'TARGET_IP',
            defaultValue: '192.168.56.11',
            description: 'IP address of the target host for SSH-based scanning'
        )
    }

    environment {
        REPORT_DIR          = "reports/${env.BUILD_NUMBER}"
        ANSIBLE_CONFIG      = "${env.WORKSPACE}/ansible.cfg"
        ANSIBLE_FORCE_COLOR = 'true'
        PYTHONUNBUFFERED    = '1'
    }

    stages {
        stage('1. Init & Workspace Prep') {
            steps {
                script {
                    env.PYTHON_BIN = sh(
                        script: 'if [ -x .venv/bin/python3 ]; then echo .venv/bin/python3; else command -v python3; fi',
                        returnStdout: true
                    ).trim()
                }
                sh """
                    set -euo pipefail
                    mkdir -p "${REPORT_DIR}/before" "${REPORT_DIR}/after"
                    chmod +x scripts/run_scans.sh lab_setup/make_vulnerable.sh
                    "${PYTHON_BIN}" --version
                    ansible-playbook --version
                    trivy --version
                """
                sshagent(credentials: ['autosecops-ansible-ssh']) {
                    sh 'ansible all -m ping'
                }
            }
        }

        stage('2. Pre-Scan (Audit)') {
            steps {
                sshagent(credentials: ['autosecops-ansible-ssh']) {
                    sh "./scripts/run_scans.sh before '${params.TARGET_IP}' ansible '${REPORT_DIR}'"
                }
            }
        }

        stage('3. Triage & Plan') {
            steps {
                sh """
                    "${PYTHON_BIN}" scripts/parse_and_triage.py \
                        --lynis "${REPORT_DIR}/before/lynis-report.dat" \
                        --trivy "${REPORT_DIR}/before/trivy-report.json" \
                        --host-facts "${REPORT_DIR}/before/host-facts.json" \
                        --host "${params.TARGET_HOST}" \
                        --summary-out "${REPORT_DIR}/before/summary.json" \
                        --plan-out "${REPORT_DIR}/remediation_plan.json"
                """
                script {
                    env.REMEDIATION_TAGS = sh(
                        script: "\"${env.PYTHON_BIN}\" -c \"import json; p=json.load(open('${env.REPORT_DIR}/remediation_plan.json')); print(p.get('selected_tags_csv',''))\"",
                        returnStdout: true
                    ).trim()
                    env.REQUIRES_REMEDIATION = sh(
                        script: "\"${env.PYTHON_BIN}\" -c \"import json; p=json.load(open('${env.REPORT_DIR}/remediation_plan.json')); print('true' if p.get('requires_remediation') else 'false')\"",
                        returnStdout: true
                    ).trim()
                    echo "Triage selected tags: ${env.REMEDIATION_TAGS ?: 'NONE'} (requires_remediation=${env.REQUIRES_REMEDIATION})"
                }
            }
        }

        stage('4. Dry-Run Validation') {
            when {
                expression { return env.REQUIRES_REMEDIATION == 'true' }
            }
            steps {
                sshagent(credentials: ['autosecops-ansible-ssh']) {
                    sh """
                        ansible-playbook playbooks/site.yml \
                            --limit "${params.TARGET_HOST}" \
                            --tags "${env.REMEDIATION_TAGS}" \
                            --check --diff \
                            -e "apt_allow_offline_skip=${params.OFFLINE_MODE}"
                    """
                }
            }
        }

        stage('5. Manual Approval Gate') {
            when {
                expression { return env.REQUIRES_REMEDIATION == 'true' && !params.AUTO_APPROVE }
            }
            steps {
                timeout(time: 10, unit: 'MINUTES') {
                    input(
                        message: "Dry-run validation succeeded. Proceed with live remediation on ${params.TARGET_HOST}? Tags: ${env.REMEDIATION_TAGS}",
                        ok: 'Approve Remediation'
                    )
                }
            }
        }

        stage('6. Live Remediation') {
            when {
                expression { return env.REQUIRES_REMEDIATION == 'true' }
            }
            steps {
                sshagent(credentials: ['autosecops-ansible-ssh']) {
                    sh """
                        ansible-playbook playbooks/site.yml \
                            --limit "${params.TARGET_HOST}" \
                            --tags "${env.REMEDIATION_TAGS}" \
                            --diff \
                            -e "apt_allow_offline_skip=${params.OFFLINE_MODE}"
                    """
                }
            }
        }

        stage('7. Post-Scan (Re-Audit)') {
            steps {
                sshagent(credentials: ['autosecops-ansible-ssh']) {
                    sh "./scripts/run_scans.sh after '${params.TARGET_IP}' ansible '${REPORT_DIR}'"
                }
            }
        }

        stage('8. Diff, Verify & Alert') {
            steps {
                sh """
                    "${PYTHON_BIN}" scripts/parse_and_triage.py \
                        --lynis "${REPORT_DIR}/after/lynis-report.dat" \
                        --trivy "${REPORT_DIR}/after/trivy-report.json" \
                        --host-facts "${REPORT_DIR}/after/host-facts.json" \
                        --host "${params.TARGET_HOST}" \
                        --summary-out "${REPORT_DIR}/after/summary.json"

                    "${PYTHON_BIN}" scripts/diff_reports.py \
                        --before "${REPORT_DIR}/before/summary.json" \
                        --after "${REPORT_DIR}/after/summary.json" \
                        --plan "${REPORT_DIR}/remediation_plan.json" \
                        --out "${REPORT_DIR}/diff_summary.json"
                """
                script {
                    def idxBefore = sh(
                        script: "\"${env.PYTHON_BIN}\" -c \"import json; d=json.load(open('${env.REPORT_DIR}/diff_summary.json')); print(d['hardening_index_before'])\"",
                        returnStdout: true
                    ).trim().toInteger()
                    def idxAfter = sh(
                        script: "\"${env.PYTHON_BIN}\" -c \"import json; d=json.load(open('${env.REPORT_DIR}/diff_summary.json')); print(d['hardening_index_after'])\"",
                        returnStdout: true
                    ).trim().toInteger()
                    def noCveRegression = sh(
                        script: "\"${env.PYTHON_BIN}\" -c \"import json; d=json.load(open('${env.REPORT_DIR}/diff_summary.json')); print('true' if d.get('no_cve_regression') else 'false')\"",
                        returnStdout: true
                    ).trim()

                    if (env.REQUIRES_REMEDIATION == 'true' && !(idxAfter > idxBefore && noCveRegression == 'true')) {
                        currentBuild.result = 'UNSTABLE'
                        echo "[WARN] Verification threshold not met: hardening_index_before=${idxBefore}, hardening_index_after=${idxAfter}, no_cve_regression=${noCveRegression}"
                    } else if (noCveRegression != 'true') {
                        currentBuild.result = 'UNSTABLE'
                        echo "[WARN] HIGH/CRITICAL CVE count increased after scan."
                    } else {
                        echo "[PASS] Closed-loop verification succeeded (Hardening Index: ${idxBefore} -> ${idxAfter})."
                    }

                    try {
                        withCredentials([string(credentialsId: 'autosecops-webhook-url', variable: 'WEBHOOK_URL')]) {
                            sh """
                                "${PYTHON_BIN}" scripts/notify_webhook.py \
                                    --diff "${REPORT_DIR}/diff_summary.json" \
                                    --build-number "${env.BUILD_NUMBER}" \
                                    --build-url "${env.BUILD_URL}"
                            """
                        }
                    } catch (Exception err) {
                        echo "[INFO] Credential 'autosecops-webhook-url' not set (${err.message}); saving offline webhook_payload.json."
                        sh """
                            "${PYTHON_BIN}" scripts/notify_webhook.py \
                                --diff "${REPORT_DIR}/diff_summary.json" \
                                --build-number "${env.BUILD_NUMBER}" \
                                --build-url "${env.BUILD_URL}"
                        """
                    }
                }
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: "reports/${env.BUILD_NUMBER}/**", allowEmptyArchive: true
        }
    }
}

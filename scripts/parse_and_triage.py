#!/usr/bin/env python3
"""Parse Lynis and Trivy scan outputs, triage findings, and generate an Ansible remediation plan."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Safe, deterministic execution order for Ansible remediation roles
ORDERED_ROLE_TAGS = [
    "apt_patching",
    "ssh_hardening",
    "ufw_firewall",
    "fail2ban",
]

SEVERITY_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")

# Deterministic Lynis test IDs mapped to Ansible role tags
APT_TEST_IDS = {"PKGS-7388", "PKGS-7390", "PKGS-7392"}
SSH_TEST_IDS = {"SSH-7408"}
UFW_TEST_IDS = {"FIRE-4512", "FIRE-4513", "FIRE-4590"}
FAIL2BAN_TEST_IDS = {"AUTH-9286", "HRDN-7222"}


def parse_lynis_report(path: Path) -> dict[str, Any]:
    """Parse key=value and array[]=value entries from lynis-report.dat."""
    if not path.is_file():
        raise FileNotFoundError(f"Lynis report not found: {path}")

    scalars: dict[str, str] = {}
    arrays: dict[str, list[str]] = {}

    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key.endswith("[]"):
                arr_key = key[:-2]
                arrays.setdefault(arr_key, []).append(value)
            else:
                scalars[key] = value

    def parse_findings(records: list[str]) -> list[dict[str, str]]:
        parsed: list[dict[str, str]] = []
        for rec in records:
            parts = rec.split("|")
            test_id = parts[0].strip() if len(parts) > 0 else "UNKNOWN"
            description = parts[1].strip() if len(parts) > 1 else ""
            detail = parts[2].strip() if len(parts) > 2 else ""
            solution = parts[3].strip() if len(parts) > 3 else ""
            parsed.append(
                {
                    "test_id": test_id,
                    "description": description,
                    "detail": detail,
                    "solution": solution,
                }
            )
        return parsed

    try:
        hardening_index = int(scalars.get("hardening_index", "0"))
    except ValueError:
        hardening_index = 0

    os_name = scalars.get("os_fullname") or scalars.get("os_name") or "Ubuntu"
    os_version = scalars.get("os_version", "")
    full_os = f"{os_name} {os_version}".strip()

    return {
        "hardening_index": hardening_index,
        "lynis_version": scalars.get("lynis_version", "unknown"),
        "os_version": full_os,
        "hostname": scalars.get("hostname", "unknown"),
        "firewall_installed": scalars.get("firewall_installed", "0") == "1",
        "firewall_active": scalars.get("firewall_active", "0") == "1",
        "vulnerable_packages_found": scalars.get("vulnerable_packages_found", "0") == "1",
        "ids_ips_tooling": arrays.get("ids_ips_tooling", []),
        "warnings": parse_findings(arrays.get("warning", [])),
        "suggestions": parse_findings(arrays.get("suggestion", [])),
    }


def extract_cvss_score(vuln: dict[str, Any]) -> float:
    """Return the highest CVSS v3/v2 score from a Trivy vulnerability object."""
    cvss_map = vuln.get("CVSS")
    if not isinstance(cvss_map, dict):
        return 0.0

    best = 0.0
    for source_data in cvss_map.values():
        if not isinstance(source_data, dict):
            continue
        for score_key in ("V3Score", "V2Score"):
            val = source_data.get(score_key)
            if isinstance(val, (int, float)):
                best = max(best, float(val))
    return round(best, 1)


def parse_trivy_report(path: Path) -> dict[str, Any]:
    """Parse Trivy JSON output, deduplicate CVEs, and filter HIGH/CRITICAL/CVSS>=7."""
    if not path.is_file():
        raise FileNotFoundError(f"Trivy report not found: {path}")

    with path.open("r", encoding="utf-8") as fh:
        raw = json.load(fh)

    counts = {sev: 0 for sev in SEVERITY_LEVELS}
    seen: set[tuple[str, str]] = set()
    actionable: list[dict[str, Any]] = []

    results = raw.get("Results") or []
    for result in results:
        vulns = result.get("Vulnerabilities") or []
        target_name = result.get("Target", "")
        for vuln in vulns:
            vuln_id = str(vuln.get("VulnerabilityID", "UNKNOWN"))
            pkg_name = str(vuln.get("PkgName", "unknown"))
            dedup_key = (vuln_id, pkg_name)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            severity = str(vuln.get("Severity", "UNKNOWN")).upper()
            if severity not in counts:
                severity = "UNKNOWN"
            counts[severity] += 1

            cvss_score = extract_cvss_score(vuln)
            fixed_version = str(vuln.get("FixedVersion") or "").strip()
            status = str(vuln.get("Status") or "").strip().lower()
            patchable = bool(fixed_version) or status == "fixed"

            if severity in {"HIGH", "CRITICAL"} or cvss_score >= 7.0:
                actionable.append(
                    {
                        "cve_id": vuln_id,
                        "package": pkg_name,
                        "installed_version": str(vuln.get("InstalledVersion", "")),
                        "fixed_version": fixed_version,
                        "severity": severity,
                        "cvss_score": cvss_score,
                        "patchable": patchable,
                        "title": str(vuln.get("Title") or "").strip(),
                        "target": target_name,
                    }
                )

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    actionable.sort(key=lambda item: (severity_rank.get(item["severity"], 9), -item["cvss_score"], item["cve_id"]))

    return {
        "counts": counts,
        "total_cves": sum(counts.values()),
        "high_critical_total": counts["CRITICAL"] + counts["HIGH"],
        "actionable_cves": actionable,
    }


def load_host_facts(path: Path | None) -> dict[str, Any]:
    """Load optional supplemental host-facts.json if present."""
    if path is None or not path.is_file():
        return {}
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def map_findings_to_tags(
    lynis: dict[str, Any],
    trivy: dict[str, Any],
    host_facts: dict[str, Any],
) -> tuple[list[str], dict[str, list[str]]]:
    """Map parsed scan signals deterministically to ordered Ansible role tags."""
    reasons: dict[str, list[str]] = {tag: [] for tag in ORDERED_ROLE_TAGS}

    all_findings = lynis["warnings"] + lynis["suggestions"]
    finding_ids = {f["test_id"] for f in all_findings}

    # 1. apt_patching triggers
    patchable_cves = [c for c in trivy["actionable_cves"] if c["patchable"]]
    if patchable_cves:
        reasons["apt_patching"].append(f"{len(patchable_cves)} patchable HIGH/CRITICAL (or CVSS>=7.0) CVEs detected")
    if lynis["vulnerable_packages_found"] or (finding_ids & APT_TEST_IDS):
        matched = sorted(finding_ids & APT_TEST_IDS)
        reasons["apt_patching"].append(
            f"Lynis outdated/vulnerable package signals ({', '.join(matched) or 'vulnerable_packages_found=1'})"
        )

    # 2. ssh_hardening triggers
    if finding_ids & SSH_TEST_IDS:
        reasons["ssh_hardening"].append("Lynis SSH-7408 weak sshd_config options detected")
    if host_facts:
        weak_ssh = []
        if host_facts.get("permit_root_login") not in (None, "unknown", "no"):
            weak_ssh.append(f"PermitRootLogin={host_facts.get('permit_root_login')}")
        if host_facts.get("password_authentication") not in (None, "unknown", "no"):
            weak_ssh.append(f"PasswordAuthentication={host_facts.get('password_authentication')}")
        if host_facts.get("x11_forwarding") not in (None, "unknown", "no"):
            weak_ssh.append(f"X11Forwarding={host_facts.get('x11_forwarding')}")
        if weak_ssh:
            reasons["ssh_hardening"].append(f"Active sshd settings weak ({', '.join(weak_ssh)})")

    # 3. ufw_firewall triggers
    if finding_ids & UFW_TEST_IDS:
        matched = sorted(finding_ids & UFW_TEST_IDS)
        reasons["ufw_firewall"].append(f"Lynis firewall findings ({', '.join(matched)})")
    if not lynis["firewall_active"] or not lynis["firewall_installed"]:
        reasons["ufw_firewall"].append("Lynis reports firewall inactive or not installed")
    if host_facts.get("ufw_active") is False:
        reasons["ufw_firewall"].append("Host check confirms UFW is inactive")

    # 4. fail2ban triggers
    if finding_ids & FAIL2BAN_TEST_IDS:
        matched = sorted(finding_ids & FAIL2BAN_TEST_IDS)
        reasons["fail2ban"].append(f"Lynis brute-force/hardening findings ({', '.join(matched)})")
    if not any("fail2ban" in tool.lower() for tool in lynis["ids_ips_tooling"]):
        reasons["fail2ban"].append("fail2ban not reported in Lynis ids_ips_tooling")
    for f in all_findings:
        combined = f"{f['description']} {f['detail']} {f['solution']}".lower()
        if "fail2ban" in combined:
            reasons["fail2ban"].append(f"Lynis {f['test_id']} recommends intrusion prevention / fail2ban")
            break
    if host_facts.get("fail2ban_active") is False:
        reasons["fail2ban"].append("Host check confirms fail2ban service is inactive")

    # Deduplicate reasons while preserving order
    selected_tags: list[str] = []
    clean_reasons: dict[str, list[str]] = {}
    for tag in ORDERED_ROLE_TAGS:
        deduped = list(dict.fromkeys(reasons[tag]))
        if deduped:
            selected_tags.append(tag)
            clean_reasons[tag] = deduped

    return selected_tags, clean_reasons


def print_triage_table(summary: dict[str, Any], plan: dict[str, Any] | None) -> None:
    """Print a concise, readable summary table for Jenkins console output."""
    counts = summary["cve_counts"]
    print("\n" + "=" * 78)
    print(f" AutoSecOps Triage Summary — {summary['target_host']}")
    print("=" * 78)
    print(f"  Hardening Index  : {summary['hardening_index']} / 100")
    print(f"  OS / Lynis       : {summary['os_version']} (Lynis {summary['lynis_version']})")
    print(f"  Firewall Active  : {summary['firewall_active']}")
    print(
        f"  CVEs Detected    : CRITICAL={counts['CRITICAL']}  HIGH={counts['HIGH']}  "
        f"MEDIUM={counts['MEDIUM']}  LOW={counts['LOW']}"
    )
    print(f"  Lynis Warnings   : {len(summary['lynis_warnings'])}")
    print(f"  Lynis Suggestions: {len(summary['lynis_suggestions'])}")

    if plan is not None:
        tags_str = ", ".join(plan["selected_tags"]) if plan["selected_tags"] else "NONE"
        print("-" * 78)
        print(f"  Remediation Tags : {tags_str}")
        for tag, tag_reasons in plan["tag_reasons"].items():
            for reason in tag_reasons:
                print(f"    - [{tag}] {reason}")

    top_cves = summary["high_critical_cves"][:10]
    if top_cves:
        print("-" * 78)
        print(f"  {'CVE ID':<18} {'SEV':<10} {'CVSS':<6} {'PACKAGE':<20} {'FIXED VERSION'}")
        print(f"  {'-'*18} {'-'*10} {'-'*6} {'-'*20} {'-'*18}")
        for cve in top_cves:
            fix = cve["fixed_version"] or "no-fix-yet"
            print(
                f"  {cve['cve_id']:<18} {cve['severity']:<10} {cve['cvss_score']:<6} "
                f"{cve['package'][:20]:<20} {fix[:18]}"
            )
        if len(summary["high_critical_cves"]) > 10:
            print(f"  ... and {len(summary['high_critical_cves']) - 10} more HIGH/CRITICAL CVEs")
    print("=" * 78 + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Parse Lynis + Trivy reports and triage remediation tags.")
    parser.add_argument("--lynis", required=True, type=Path, help="Path to lynis-report.dat")
    parser.add_argument("--trivy", required=True, type=Path, help="Path to trivy-report.json")
    parser.add_argument("--summary-out", required=True, type=Path, help="Output path for summary.json")
    parser.add_argument("--plan-out", type=Path, default=None, help="Output path for remediation_plan.json")
    parser.add_argument("--host-facts", type=Path, default=None, help="Optional path to host-facts.json")
    parser.add_argument("--host", default="target-web-01", help="Target hostname for reporting")
    args = parser.parse_args()

    lynis = parse_lynis_report(args.lynis)
    trivy = parse_trivy_report(args.trivy)
    host_facts = load_host_facts(args.host_facts)
    selected_tags, tag_reasons = map_findings_to_tags(lynis, trivy, host_facts)

    timestamp = datetime.now(timezone.utc).isoformat()

    summary = {
        "target_host": args.host,
        "timestamp": timestamp,
        "hardening_index": lynis["hardening_index"],
        "lynis_version": lynis["lynis_version"],
        "os_version": lynis["os_version"],
        "firewall_installed": lynis["firewall_installed"],
        "firewall_active": lynis["firewall_active"],
        "ids_ips_tooling": lynis["ids_ips_tooling"],
        "host_facts": host_facts,
        "cve_counts": trivy["counts"],
        "total_cves": trivy["total_cves"],
        "high_critical_total": trivy["high_critical_total"],
        "high_critical_cves": trivy["actionable_cves"],
        "lynis_warnings": lynis["warnings"],
        "lynis_suggestions": lynis["suggestions"],
        "warning_ids": sorted({w["test_id"] for w in lynis["warnings"]}),
        "suggestion_ids": sorted({s["test_id"] for s in lynis["suggestions"]}),
    }

    args.summary_out.parent.mkdir(parents=True, exist_ok=True)
    with args.summary_out.open("w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    plan: dict[str, Any] | None = None
    if args.plan_out is not None:
        plan = {
            "target_host": args.host,
            "timestamp": timestamp,
            "hardening_index": lynis["hardening_index"],
            "cve_counts": trivy["counts"],
            "high_critical_cves": trivy["actionable_cves"],
            "lynis_warnings": lynis["warnings"],
            "selected_tags": selected_tags,
            "selected_tags_csv": ",".join(selected_tags),
            "tag_reasons": tag_reasons,
            "requires_remediation": bool(selected_tags),
        }
        args.plan_out.parent.mkdir(parents=True, exist_ok=True)
        with args.plan_out.open("w", encoding="utf-8") as fh:
            json.dump(plan, fh, indent=2)

    print_triage_table(summary, plan)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Compare Before and After summary.json files to verify closed-loop remediation."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Required JSON file not found: {path}")
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def main() -> int:
    parser = argparse.ArgumentParser(description="Diff Before vs. After AutoSecOps scan summaries.")
    parser.add_argument("--before", required=True, type=Path, help="Path to before/summary.json")
    parser.add_argument("--after", required=True, type=Path, help="Path to after/summary.json")
    parser.add_argument("--out", required=True, type=Path, help="Output path for diff_summary.json")
    parser.add_argument("--plan", type=Path, default=None, help="Optional path to remediation_plan.json")
    args = parser.parse_args()

    before = load_json(args.before)
    after = load_json(args.after)
    plan = load_json(args.plan) if args.plan and args.plan.is_file() else {}

    idx_before = int(before.get("hardening_index", 0))
    idx_after = int(after.get("hardening_index", 0))
    idx_delta = idx_after - idx_before

    cves_before = before.get("cve_counts", {})
    cves_after = after.get("cve_counts", {})

    severities = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
    cves_resolved = {
        sev: int(cves_before.get(sev, 0)) - int(cves_after.get(sev, 0))
        for sev in severities
    }

    hc_before = int(cves_before.get("CRITICAL", 0)) + int(cves_before.get("HIGH", 0))
    hc_after = int(cves_after.get("CRITICAL", 0)) + int(cves_after.get("HIGH", 0))
    hc_resolved = hc_before - hc_after

    warnings_before = set(before.get("warning_ids", []))
    warnings_after = set(after.get("warning_ids", []))
    warnings_resolved = sorted(warnings_before - warnings_after)

    suggestions_before = set(before.get("suggestion_ids", []))
    suggestions_after = set(after.get("suggestion_ids", []))
    suggestions_resolved = sorted(suggestions_before - suggestions_after)

    # Realistic verification threshold:
    # Success when Hardening Index strictly improved AND no increase in HIGH/CRITICAL CVEs.
    score_improved = idx_after > idx_before
    no_cve_regression = hc_after <= hc_before and int(cves_after.get("CRITICAL", 0)) <= int(cves_before.get("CRITICAL", 0))

    if score_improved and no_cve_regression:
        compliance_status = "PASS"
    elif idx_after == idx_before and no_cve_regression:
        compliance_status = "WARN"
    else:
        compliance_status = "FAIL"

    verification_passed = compliance_status == "PASS"

    diff_summary = {
        "target_host": after.get("target_host") or before.get("target_host", "target-web-01"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hardening_index_before": idx_before,
        "hardening_index_after": idx_after,
        "hardening_delta": idx_delta,
        "cves_before": cves_before,
        "cves_after": cves_after,
        "cves_resolved": cves_resolved,
        "high_critical_before": hc_before,
        "high_critical_after": hc_after,
        "high_critical_resolved": hc_resolved,
        "warnings_before_count": len(warnings_before),
        "warnings_after_count": len(warnings_after),
        "warnings_resolved": warnings_resolved,
        "suggestions_resolved_count": len(suggestions_resolved),
        "applied_tags": plan.get("selected_tags", []),
        "firewall_active_before": before.get("firewall_active", False),
        "firewall_active_after": after.get("firewall_active", False),
        "score_improved": score_improved,
        "no_cve_regression": no_cve_regression,
        "compliance_status": compliance_status,
        "verification_passed": verification_passed,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as fh:
        json.dump(diff_summary, fh, indent=2)

    sign = "+" if idx_delta >= 0 else ""
    print("\n" + "=" * 78)
    print(f" AutoSecOps Before vs. After Verification — {diff_summary['target_host']}")
    print("=" * 78)
    print(f"  Hardening Index  : {idx_before} -> {idx_after} ({sign}{idx_delta})")
    print(f"  High/Crit CVEs   : {hc_before} -> {hc_after} (Resolved: {hc_resolved})")
    print(f"  Firewall Active  : {diff_summary['firewall_active_before']} -> {diff_summary['firewall_active_after']}")
    print(f"  Warnings Cleared : {len(warnings_resolved)} ({', '.join(warnings_resolved) or 'none'})")
    print(f"  Applied Roles    : {', '.join(diff_summary['applied_tags']) or 'none'}")
    print(f"  Compliance Status: {compliance_status}")
    print("=" * 78 + "\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())

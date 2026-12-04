#!/usr/bin/env python3
"""Send AutoSecOps Before/After verification cards to Discord or Slack with offline fallback."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

try:
    import requests
except ImportError:  # pragma: no cover - fallback if requests isn't installed
    requests = None  # type: ignore[assignment]


STATUS_STYLES = {
    "PASS": {"discord_color": 0x2ECC71, "slack_color": "#2ECC71", "label": "PASS — Remediation Verified"},
    "WARN": {"discord_color": 0xF39C12, "slack_color": "#F39C12", "label": "WARN — Score Unchanged"},
    "FAIL": {"discord_color": 0xE74C3C, "slack_color": "#E74C3C", "label": "FAIL — Verification Regression"},
}


def detect_provider(webhook_url: str) -> str:
    """Auto-detect Discord vs. Slack webhook provider from URL."""
    lowered = webhook_url.lower()
    if "discord.com/api/webhooks" in lowered or "discordapp.com/api/webhooks" in lowered:
        return "discord"
    if "hooks.slack.com" in lowered:
        return "slack"
    # Default to Slack-compatible JSON payload for generic webhook receivers
    return "slack"


def build_discord_payload(diff: dict[str, Any], build_number: str, build_url: str) -> dict[str, Any]:
    status = diff.get("compliance_status", "WARN")
    style = STATUS_STYLES.get(status, STATUS_STYLES["WARN"])
    delta = int(diff.get("hardening_delta", 0))
    sign = "+" if delta >= 0 else ""

    roles = ", ".join(diff.get("applied_tags") or []) or "none"
    warnings_resolved = ", ".join(diff.get("warnings_resolved") or []) or "0"

    fields = [
        {
            "name": "Target Host & Build",
            "value": f"`{diff.get('target_host', 'target-web-01')}` · Build `#{build_number}`",
            "inline": True,
        },
        {
            "name": "Compliance Status",
            "value": f"**{style['label']}**",
            "inline": True,
        },
        {
            "name": "Hardening Index (Lynis)",
            "value": f"`{diff.get('hardening_index_before', 0)}` -> `{diff.get('hardening_index_after', 0)}` (**{sign}{delta}**)",
            "inline": False,
        },
        {
            "name": "High/Critical CVEs (Trivy)",
            "value": (
                f"Before: `{diff.get('high_critical_before', 0)}` -> "
                f"After: `{diff.get('high_critical_after', 0)}` "
                f"(Resolved: `{diff.get('high_critical_resolved', 0)}`)"
            ),
            "inline": False,
        },
        {
            "name": "Applied Ansible Roles",
            "value": f"`{roles}`",
            "inline": True,
        },
        {
            "name": "Lynis Warnings Cleared",
            "value": f"`{warnings_resolved}`",
            "inline": True,
        },
    ]

    embed: dict[str, Any] = {
        "title": f"AutoSecOps Pipeline Report — Build #{build_number}",
        "color": style["discord_color"],
        "fields": fields,
        "timestamp": diff.get("timestamp"),
        "footer": {"text": "AutoSecOps Closed-Loop DevSecOps Pipeline"},
    }
    if build_url:
        embed["url"] = build_url

    return {
        "username": "AutoSecOps Bot",
        "embeds": [embed],
    }


def build_slack_payload(diff: dict[str, Any], build_number: str, build_url: str) -> dict[str, Any]:
    status = diff.get("compliance_status", "WARN")
    style = STATUS_STYLES.get(status, STATUS_STYLES["WARN"])
    delta = int(diff.get("hardening_delta", 0))
    sign = "+" if delta >= 0 else ""

    roles = ", ".join(diff.get("applied_tags") or []) or "none"
    warnings_resolved = ", ".join(diff.get("warnings_resolved") or []) or "0"
    title_link = f"<{build_url}|Build #{build_number}>" if build_url else f"Build #{build_number}"

    return {
        "attachments": [
            {
                "color": style["slack_color"],
                "blocks": [
                    {
                        "type": "header",
                        "text": {
                            "type": "plain_text",
                            "text": f"AutoSecOps Report — {style['label']}",
                        },
                    },
                    {
                        "type": "section",
                        "fields": [
                            {"type": "mrkdwn", "text": f"*Target Host:*\n`{diff.get('target_host', 'target-web-01')}`"},
                            {"type": "mrkdwn", "text": f"*Jenkins:*\n{title_link}"},
                            {
                                "type": "mrkdwn",
                                "text": (
                                    f"*Hardening Index:*\n"
                                    f"`{diff.get('hardening_index_before', 0)}` -> "
                                    f"`{diff.get('hardening_index_after', 0)}` (*{sign}{delta}*)"
                                ),
                            },
                            {
                                "type": "mrkdwn",
                                "text": (
                                    f"*High/Critical CVEs:*\n"
                                    f"Before: `{diff.get('high_critical_before', 0)}` -> "
                                    f"After: `{diff.get('high_critical_after', 0)}` "
                                    f"(Resolved: `{diff.get('high_critical_resolved', 0)}`)"
                                ),
                            },
                            {"type": "mrkdwn", "text": f"*Applied Roles:*\n`{roles}`"},
                            {"type": "mrkdwn", "text": f"*Warnings Cleared:*\n`{warnings_resolved}`"},
                        ],
                    },
                ],
            }
        ]
    }


def save_fallback(payload: dict[str, Any], out_path: Path, reason: str) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    print(f"[OFFLINE FALLBACK] {reason}. Saved webhook payload to {out_path}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Send AutoSecOps diff summary to Discord or Slack.")
    parser.add_argument("--diff", required=True, type=Path, help="Path to diff_summary.json")
    parser.add_argument("--webhook-url", default="", help="Discord or Slack webhook URL (or set WEBHOOK_URL env var)")
    parser.add_argument("--fallback-out", type=Path, default=None, help="Path for offline webhook_payload.json")
    parser.add_argument("--build-number", default=os.environ.get("BUILD_NUMBER", "manual"), help="Jenkins build number")
    parser.add_argument("--build-url", default=os.environ.get("BUILD_URL", ""), help="Jenkins build URL")
    args = parser.parse_args()

    if not args.diff.is_file():
        print(f"[ERROR] diff_summary.json not found: {args.diff}", file=sys.stderr)
        return 1

    with args.diff.open("r", encoding="utf-8") as fh:
        diff = json.load(fh)

    webhook_url = (args.webhook_url or os.environ.get("WEBHOOK_URL", "")).strip()
    fallback_path = args.fallback_out or (args.diff.parent / "webhook_payload.json")

    provider = detect_provider(webhook_url) if webhook_url else "discord"
    payload = (
        build_discord_payload(diff, args.build_number, args.build_url)
        if provider == "discord"
        else build_slack_payload(diff, args.build_number, args.build_url)
    )

    if not webhook_url:
        save_fallback(payload, fallback_path, "WEBHOOK_URL not configured")
        return 0

    if requests is None:
        save_fallback(payload, fallback_path, "'requests' package not installed")
        return 0

    try:
        resp = requests.post(webhook_url, json=payload, timeout=10)
        if 200 <= resp.status_code < 300:
            print(f"[OK] Sent {provider.capitalize()} webhook notification (HTTP {resp.status_code}).")
        else:
            save_fallback(
                payload,
                fallback_path,
                f"Webhook returned HTTP {resp.status_code}: {resp.text[:200]}",
            )
    except requests.RequestException as exc:
        save_fallback(payload, fallback_path, f"Webhook request failed ({exc})")

    return 0


if __name__ == "__main__":
    sys.exit(main())

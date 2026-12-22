#!/usr/bin/env python3
"""
Send the SSH alert report to a Discord channel through a webhook.

Only alerts that have not been sent before are sent, so this can later run every few
minutes without repeating the same notification. Sent alerts are remembered in
sent_alerts.json.

The webhook URL is a secret (anyone who has it can post to your channel).
It is read from the DISCORD_WEBHOOK_URL environment variable, or from discord_webhook.txt
in this folder. Never commit either to GitHub.

Usage:
    python3 notify.py --test                 # send a test message
    python3 notify.py ssh_log.txt            # send new alerts only
    python3 notify.py ssh_log.txt --resend   # send all current alerts again
"""

import argparse
import json
import os
import urllib.error
import urllib.request
from datetime import timedelta
from pathlib import Path

from parse_ssh_log import detect, load_trusted, read_events
from report import build_report

HERE = Path(__file__).resolve().parent
WEBHOOK_FILE = HERE / "discord_webhook.txt"
SENT_FILE = HERE / "sent_alerts.json"
DISCORD_LIMIT = 2000  # Discord rejects messages longer than this


def webhook_url():
    url = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
    if not url and WEBHOOK_FILE.exists():
        url = WEBHOOK_FILE.read_text(encoding="utf-8").strip()
    if not url:
        raise SystemExit(
            "No webhook URL. Copy it from Discord, then run:\n"
            "  pbpaste > discord_webhook.txt && chmod 600 discord_webhook.txt"
        )
    if not url.startswith(("https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/")):
        raise SystemExit(
            "discord_webhook.txt does not contain a Discord webhook URL.\n"
            "Copy the URL again in Discord (Copy Webhook URL), copy nothing else, then type by hand:\n"
            "  pbpaste > discord_webhook.txt"
        )
    return url


def send_to_discord(url, text):
    if len(text) > DISCORD_LIMIT:
        text = text[: DISCORD_LIMIT - 20] + "\n...(truncated)"
    request = urllib.request.Request(
        url,
        data=json.dumps({"content": text}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            # Discord refuses requests that use Python's default User-Agent
            "User-Agent": "ssh-log-monitor (personal home lab, 1.0)",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.status


def alert_key(alert):
    """A stable name for an alert, used to remember what was already sent."""
    when = alert.get("success_time") or alert.get("start")
    return f"{alert['type']}|{alert['source']}|{when}"


def load_sent():
    if SENT_FILE.exists():
        return set(json.loads(SENT_FILE.read_text(encoding="utf-8")))
    return set()


def save_sent(keys):
    SENT_FILE.write_text(json.dumps(sorted(keys), indent=2), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Send SSH alerts to Discord.")
    parser.add_argument("logfile", nargs="?", help="Log file exported with journalctl -o short-iso")
    parser.add_argument("--test", action="store_true", help="Send a test message and exit")
    parser.add_argument("--resend", action="store_true", help="Send all current alerts, even if sent before")
    parser.add_argument("--lang", choices=["ja", "en"], default="ja")
    parser.add_argument("--model", default="qwen3.5:4b")
    parser.add_argument("--ai", action="store_true", help="Add one comment line from a local LLM")
    args = parser.parse_args()

    url = webhook_url()

    if args.test:
        status = send_to_discord(url, "ssh-log-monitor: test message. Notifications are working.")
        print(f"Test message sent (HTTP {status}).")
        return

    if not args.logfile:
        parser.error("give a log file, or use --test")

    alerts = detect(read_events(args.logfile), timedelta(minutes=10), threshold=5, success_after=3,
                    trusted=load_trusted())

    sent = set() if args.resend else load_sent()
    new_alerts = [a for a in alerts if alert_key(a) not in sent]

    if not new_alerts:
        print("No new alerts. Nothing sent.")
        return

    # Report only the new alerts, so old ones are never repeated
    report, warnings = build_report(new_alerts, args.model, args.lang, args.ai)
    for w in warnings:
        print(f"WARNING: {w}")

    try:
        status = send_to_discord(url, report)
    except urllib.error.HTTPError as error:
        raise SystemExit(f"Discord refused the message (HTTP {error.code}). Check the webhook URL.")
    print(f"Sent {len(new_alerts)} new alert(s) to Discord (HTTP {status}).")
    save_sent(load_sent() | {alert_key(a) for a in alerts})


if __name__ == "__main__":
    main()

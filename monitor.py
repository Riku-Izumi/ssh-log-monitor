#!/usr/bin/env python3
"""
One monitoring round: fetch the SSH log from the Pi, then send any new alerts to Discord.
Can also register itself with macOS (launchd) to run every 10 minutes.

Usage:
    python3 monitor.py                # run one round now
    python3 monitor.py --install      # run every 10 minutes while this Mac is awake
    python3 monitor.py --status       # show whether it is scheduled, and the latest results
    python3 monitor.py --uninstall    # stop the schedule

A monitor that has quietly stopped looks the same as "nothing happened". So if the Pi cannot
be reached twice in a row, one message is sent, and one more when it is reachable again.
"""

import argparse
import json
import os
import plistlib
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from notify import send_to_discord, webhook_url

HERE = Path(__file__).resolve().parent
LOG_FILE = HERE / "ssh_log.txt"
STATE_FILE = HERE / "monitor_state.json"
RUN_LOG = HERE / "monitor.log"

HOST = "sshlab.local"
INTERVAL_SECONDS = 600
FAILURES_BEFORE_NOTICE = 2

LABEL = "local.ssh-log-monitor"
PLIST = Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"


def say(text):
    print(f"{datetime.now():%Y-%m-%d %H:%M:%S}  {text}", flush=True)


def fetch_log():
    """Copy the log from the Pi. Returns an error message, or None if it worked."""
    command = [
        "ssh",
        "-o", "BatchMode=yes",       # never stop to ask a question
        "-o", "ConnectTimeout=15",
        HOST,
        "journalctl -u ssh --no-pager -o short-iso",
    ]
    try:
        result = subprocess.run(command, capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        return "timed out"
    if result.returncode != 0:
        lines = result.stderr.decode("utf-8", "replace").strip().splitlines()
        return lines[-1] if lines else f"ssh exit code {result.returncode}"
    if not result.stdout.strip():
        return "the log was empty"
    # Replace the old log only after a complete download
    temporary = LOG_FILE.with_suffix(".tmp")
    temporary.write_bytes(result.stdout)
    os.replace(temporary, LOG_FILE)
    return None


def load_state():
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return {"failures": 0, "notice_sent": False}


def save_state(state):
    STATE_FILE.write_text(json.dumps(state), encoding="utf-8")


def run_once():
    state = load_state()
    error = fetch_log()

    if error:
        state["failures"] += 1
        say(f"Could not fetch the log ({state['failures']} in a row): {error}")
        save_state(state)
        if state["failures"] >= FAILURES_BEFORE_NOTICE and not state["notice_sent"]:
            send_to_discord(webhook_url(), "[監視停止] Piに接続できないため、見張りが止まっています。"
                                           "Piの電源とWi-Fiを確認してください。")
            state["notice_sent"] = True
            save_state(state)
        return 1

    if state["notice_sent"]:
        send_to_discord(webhook_url(), "[監視再開] Piに接続できました。見張りを再開しました。")
    save_state({"failures": 0, "notice_sent": False})

    result = subprocess.run([sys.executable, str(HERE / "notify.py"), str(LOG_FILE)],
                            capture_output=True, text=True)
    lines = (result.stdout + result.stderr).strip().splitlines()
    say(lines[-1] if lines else "notify.py printed nothing")
    return result.returncode


def launchctl(*arguments):
    return subprocess.run(["launchctl", *arguments], capture_output=True, text=True)


def install():
    webhook_url()  # stop here if the webhook is not set up yet
    PLIST.parent.mkdir(parents=True, exist_ok=True)
    with open(PLIST, "wb") as f:
        plistlib.dump({
            "Label": LABEL,
            "ProgramArguments": [sys.executable, str(HERE / "monitor.py")],
            "WorkingDirectory": str(HERE),
            "StartInterval": INTERVAL_SECONDS,
            "RunAtLoad": True,
            "StandardOutPath": str(RUN_LOG),
            "StandardErrorPath": str(RUN_LOG),
        }, f)
    domain = f"gui/{os.getuid()}"
    launchctl("bootout", f"{domain}/{LABEL}")  # remove an older version, if any
    result = launchctl("bootstrap", domain, str(PLIST))
    if result.returncode != 0:
        raise SystemExit(f"Could not install the schedule: {result.stderr.strip()}")
    print("Installed. Runs every 10 minutes while this Mac is awake.")


def uninstall():
    launchctl("bootout", f"gui/{os.getuid()}/{LABEL}")
    PLIST.unlink(missing_ok=True)
    print("Stopped. The schedule was removed.")


def status():
    scheduled = launchctl("print", f"gui/{os.getuid()}/{LABEL}").returncode == 0
    print("Scheduled: " + ("yes, every 10 minutes" if scheduled else "no"))
    if RUN_LOG.exists():
        print("Latest results:")
        for line in RUN_LOG.read_text(encoding="utf-8", errors="replace").splitlines()[-5:]:
            print("  " + line)


def main():
    parser = argparse.ArgumentParser(description="Fetch the SSH log and send new alerts.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--install", action="store_true", help="Run every 10 minutes")
    group.add_argument("--uninstall", action="store_true", help="Stop running automatically")
    group.add_argument("--status", action="store_true", help="Show the schedule and latest results")
    args = parser.parse_args()

    if args.install:
        install()
    elif args.uninstall:
        uninstall()
    elif args.status:
        status()
    else:
        sys.exit(run_once())


if __name__ == "__main__":
    main()

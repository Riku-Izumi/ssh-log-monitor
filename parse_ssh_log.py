#!/usr/bin/env python3
"""
Read SSH logs exported from a Raspberry Pi (journalctl -o short-iso),
detect suspicious login patterns, and summarise them.

Detections (all decided by code, not by AI):
  BRUTE_FORCE             many failed login attempts from one address within a short time window
  SUCCESS_AFTER_FAILURES  a successful password login from an address that had just failed several times
  UNKNOWN_LOGIN           a successful login with an unregistered key, a password, or an address
                          outside the home network (needs trust.py to be run once)

Works with password login on or off. With key-only login, sshd never writes "Failed password";
a rejected attempt only shows up as a connection closed before authentication finished.

Usage:
    python3 parse_ssh_log.py ssh_log.txt
    python3 parse_ssh_log.py ssh_log.txt --window 10 --threshold 5 --success-after 3
    python3 parse_ssh_log.py ssh_log.txt --json      # machine-readable alerts (for the AI step)
"""

import argparse
import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

TRUSTED_FILE = Path(__file__).resolve().parent / "trusted.json"

# Address ranges used inside homes; they cannot be reached directly from the internet
HOME_NETWORKS = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "127.0.0.0/8",
                 "fe80::/10", "fc00::/7", "::1/128"]

# --- Patterns for the lines we care about -------------------------------
# Every journal line starts with an ISO timestamp, e.g.
# 2026-12-18T11:11:42+09:00 sshlab sshd-session[779]: Accepted password for ...
TIMESTAMP = r"^(?P<time>\S+)\s+\S+\s+\S+?\[(?P<pid>\d+)\]:\s+"

PATTERNS = {
    # A successful login
    "accepted": re.compile(
        TIMESTAMP
        + r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+"
        r"(?: ssh2)?(?:: \S+ (?P<key>SHA256:\S+))?"
    ),
    # A wrong password (only when password login is on; for a real user or a user that does not exist)
    "failed": re.compile(
        TIMESTAMP
        + r"Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
    ),
    # Someone tried a username that does not exist on this Pi
    "invalid_user": re.compile(
        TIMESTAMP + r"Invalid user (?P<user>\S*) from (?P<ip>\S+) port \d+"
    ),
    # The connection ended before the login succeeded. This is the only trace of a rejected
    # attempt when password login is off. The username is chosen by the attacker, so the
    # address is read from the end of the line, where they cannot fake it.
    "closed": re.compile(
        TIMESTAMP
        + r"(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting) "
        r"(?:invalid|authenticating) user (?P<user>.*) (?P<ip>\S+) port \d+"
        r"(?:: [^:]*)?(?: \[preauth\])?$"
    ),
}


def clean_ip(ip):
    """Remove the network interface part of an IPv6 address (fe80::1%wlan0 -> fe80::1)."""
    return ip.split("%")[0]


def parse_line(line):
    """Return a dict describing the event, or None if the line is not interesting."""
    for kind, pattern in PATTERNS.items():
        match = pattern.search(line.rstrip())
        if match:
            return {
                "kind": kind,
                "pid": match.group("pid"),
                "method": match.groupdict().get("method"),
                "key": match.groupdict().get("key"),
                "time": datetime.fromisoformat(match.group("time")),
                "user": match.group("user"),
                "ip": clean_ip(match.group("ip")),
            }
    return None


def read_events(path):
    events = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            event = parse_line(line)
            if event:
                events.append(event)
    events.sort(key=lambda e: e["time"])
    return count_closed_connections(events)


def count_closed_connections(events):
    """Turn "closed" lines into failures, without counting one connection twice.

    With password login on, one connection already has a "Failed password" line for each try,
    so its closing line adds nothing. Each connection has its own process id (pid).
    """
    last_failure = {}
    result = []
    for e in events:
        if e["kind"] == "closed":
            previous = last_failure.get(e["pid"])
            if previous and e["time"] - previous <= timedelta(minutes=10):
                continue
            e = {**e, "kind": "failed", "method": "none"}
        if e["kind"] == "failed":
            last_failure[e["pid"]] = e["time"]
        result.append(e)
    return result


# --- Detection ----------------------------------------------------------

def busiest_window(times, window):
    """Largest number of timestamps that fit inside any window of the given length.
    Returns (count, window_start, window_end)."""
    best, best_start, best_end = 0, None, None
    start = 0
    for end, t in enumerate(times):
        while t - times[start] > window:
            start += 1
        count = end - start + 1
        if count > best:
            best, best_start, best_end = count, times[start], t
    return best, best_start, best_end


def split_episodes(failures, window):
    """Split time-ordered failures into groups separated by a quiet gap longer than the window."""
    episodes = []
    for f in failures:
        if episodes and f["time"] - episodes[-1][-1]["time"] <= window:
            episodes[-1].append(f)
        else:
            episodes.append([f])
    return episodes


def load_trusted(path=TRUSTED_FILE):
    """Return the registered keys and networks, or None if trust.py has not been run."""
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def unknown_login_reasons(event, trusted):
    """Why a successful login is not trusted. An empty list means it is fine."""
    reasons = []
    if event["method"] != "publickey":
        reasons.append("password")
    elif event["key"] not in trusted["keys"]:
        reasons.append("unregistered_key")
    networks = [ipaddress.ip_network(n) for n in HOME_NETWORKS + trusted["networks"]]
    try:
        address = ipaddress.ip_address(event["ip"])
        at_home = any(address in n for n in networks)
    except ValueError:
        at_home = False
    if not at_home:
        reasons.append("outside_address")
    return reasons


def detect(events, window, threshold, success_after, trusted=None):
    failures_by_ip = defaultdict(list)
    for e in events:
        if e["kind"] == "failed":
            failures_by_ip[e["ip"]].append(e)

    alerts = []

    # 1. Brute force: too many failures from one address inside one time window.
    # Failures are first split into episodes (a quiet gap longer than the window starts a
    # new one), so a later attack from the same address gets its own alert.
    for ip, failures in failures_by_ip.items():
        for episode in split_episodes(failures, window):
            count, _, _ = busiest_window([f["time"] for f in episode], window)
            if count >= threshold:
                alerts.append({
                    "type": "BRUTE_FORCE",
                    "severity": "medium",
                    "source": ip,
                    "failed_attempts": len(episode),
                    "usernames": sorted({f["user"] for f in episode}),
                    "start": episode[0]["time"].isoformat(),
                    "end": episode[-1]["time"].isoformat(),
                })

    # 2. Success after failures: the most dangerous pattern (a password may have been guessed).
    # Key logins are skipped: a key cannot be guessed by trying many times.
    for e in events:
        if e["kind"] != "accepted" or e["method"] == "publickey":
            continue
        recent = [
            f for f in failures_by_ip.get(e["ip"], [])
            if e["time"] - window <= f["time"] < e["time"]
        ]
        if len(recent) >= success_after:
            alerts.append({
                "type": "SUCCESS_AFTER_FAILURES",
                "severity": "high",
                "source": e["ip"],
                "logged_in_as": e["user"],
                "failed_attempts_before": len(recent),
                "usernames_tried_before": sorted({f["user"] for f in recent}),
                "first_failure": recent[0]["time"].isoformat(),
                "success_time": e["time"].isoformat(),
            })

    # 3. Unknown login: catches a stolen password or an added key, which may succeed first time
    if trusted:
        since = datetime.fromisoformat(trusted["since"])
        for e in events:
            if e["kind"] != "accepted" or e["time"] < since:
                continue
            reasons = unknown_login_reasons(e, trusted)
            if reasons:
                alerts.append({
                    "type": "UNKNOWN_LOGIN",
                    "severity": "high",
                    "source": e["ip"],
                    "logged_in_as": e["user"],
                    "reasons": reasons,
                    "success_time": e["time"].isoformat(),
                })

    severity_order = {"high": 0, "medium": 1}
    alerts.sort(key=lambda a: severity_order[a["severity"]])
    return alerts


def summary_by(events, key):
    """Count failures and successes grouped by 'ip' or 'user'."""
    other = "user" if key == "ip" else "ip"
    summary = defaultdict(lambda: {"failed": 0, "accepted": 0, "others": set()})
    for e in events:
        if e["kind"] == "invalid_user":
            continue  # already counted by its 'failed' lines
        s = summary[e[key]]
        s[e["kind"]] += 1
        s["others"].add(e[other])
    return summary


# --- Output -------------------------------------------------------------

def print_report(events, alerts, args):
    print(f"Read {len(events)} SSH events from {args.logfile}")
    print(f"Rules: BRUTE_FORCE = {args.threshold}+ failures in {args.window} min; "
          f"SUCCESS_AFTER_FAILURES = login after {args.success_after}+ failures in {args.window} min\n")

    print("=== Alerts ===")
    if not alerts:
        print("No alerts.")
    for a in alerts:
        if a["type"] == "SUCCESS_AFTER_FAILURES":
            print(f"[HIGH]   SUCCESS_AFTER_FAILURES from {a['source']}")
            print(f"         logged in as '{a['logged_in_as']}' at {a['success_time']}")
            print(f"         after {a['failed_attempts_before']} failures since {a['first_failure']}"
                  f" (tried: {', '.join(a['usernames_tried_before'])})")
        elif a["type"] == "UNKNOWN_LOGIN":
            print(f"[HIGH]   UNKNOWN_LOGIN from {a['source']}")
            print(f"         logged in as '{a['logged_in_as']}' at {a['success_time']}"
                  f" ({', '.join(a['reasons'])})")
        else:
            print(f"[MEDIUM] BRUTE_FORCE from {a['source']}")
            print(f"         {a['failed_attempts']} failures between {a['start']} and {a['end']}"
                  f" (tried: {', '.join(a['usernames'])})")

    for key, label, other_label in (("ip", "source address", "usernames"), ("user", "username", "sources")):
        print(f"\n=== Summary by {label} ===")
        summary = summary_by(events, key)
        for name, s in sorted(summary.items(), key=lambda item: item[1]["failed"], reverse=True):
            print(f"{name:<28} failed={s['failed']:<3} accepted={s['accepted']:<3} "
                  f"{other_label}: {', '.join(sorted(s['others']))}")


def main():
    parser = argparse.ArgumentParser(description="Detect suspicious SSH login patterns.")
    parser.add_argument("logfile", help="Log file exported with journalctl -o short-iso")
    parser.add_argument("--window", type=int, default=10,
                        help="Time window in minutes (default: 10)")
    parser.add_argument("--threshold", type=int, default=5,
                        help="Failures in one window that count as brute force (default: 5)")
    parser.add_argument("--success-after", type=int, default=3,
                        help="Failures before a successful login that raise an alert (default: 3)")
    parser.add_argument("--json", action="store_true",
                        help="Print only the alerts as JSON")
    args = parser.parse_args()

    events = read_events(args.logfile)
    trusted = load_trusted()
    alerts = detect(events, timedelta(minutes=args.window), args.threshold, args.success_after, trusted)

    if args.json:
        print(json.dumps(alerts, indent=2, ensure_ascii=False))
    else:
        print_report(events, alerts, args)
        if not trusted:
            print("\nUNKNOWN_LOGIN is off. Run trust.py once to turn it on.")


if __name__ == "__main__":
    main()

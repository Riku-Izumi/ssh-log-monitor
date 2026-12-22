#!/usr/bin/env python3
"""
Register the SSH keys that are allowed to log in. Any later login that uses another key, a
password, or an address outside the home network raises an UNKNOWN_LOGIN alert.

Keys are read from public key files on this computer, never from the server's log: if an
intruder's key were already in the log, learning from it would mark the intruder as trusted.

Usage:
    python3 trust.py                              # register this computer's own key
    python3 trust.py --key other_device.pub       # register another device's public key
    python3 trust.py --network 2001:db8:1::/64    # also treat this network as home
    python3 trust.py --list
"""

import argparse
import base64
import hashlib
import ipaddress
import json
from datetime import datetime
from pathlib import Path

from parse_ssh_log import TRUSTED_FILE

DEFAULT_KEY = Path.home() / ".ssh" / "id_ed25519.pub"


def fingerprint(path):
    """The same SHA256 fingerprint that sshd writes to its log."""
    parts = path.read_text(encoding="utf-8").split()
    if len(parts) < 2 or not parts[0].startswith(("ssh-", "ecdsa-", "sk-")):
        raise SystemExit(f"{path} is not a public key file (its name should end in .pub)")
    digest = hashlib.sha256(base64.b64decode(parts[1])).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def main():
    parser = argparse.ArgumentParser(description="Register trusted SSH keys and networks.")
    parser.add_argument("--key", type=Path, help=f"Public key file (default: {DEFAULT_KEY})")
    parser.add_argument("--network", help="Extra network to treat as home")
    parser.add_argument("--list", action="store_true", help="Show what is registered")
    args = parser.parse_args()

    if TRUSTED_FILE.exists():
        trusted = json.loads(TRUSTED_FILE.read_text(encoding="utf-8"))
    else:
        # Logins from before this moment are not judged
        trusted = {"since": datetime.now().astimezone().isoformat(timespec="seconds"),
                   "keys": {}, "networks": []}

    if not args.list:
        if args.network:
            network = str(ipaddress.ip_network(args.network))
            if network not in trusted["networks"]:
                trusted["networks"].append(network)
        if args.key or not args.network:
            path = args.key or DEFAULT_KEY
            if not path.exists():
                raise SystemExit(f"No public key at {path}")
            trusted["keys"][fingerprint(path)] = path.name
        TRUSTED_FILE.write_text(json.dumps(trusted, indent=2), encoding="utf-8")

    print(f"Checking logins since {trusted['since']}")
    for key, name in trusted["keys"].items():
        print(f"  trusted key: {key} ({name})")
    for network in trusted["networks"]:
        print(f"  home network: {network}")


if __name__ == "__main__":
    main()

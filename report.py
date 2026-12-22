#!/usr/bin/env python3
"""
Build a short SSH alert report. Code writes the facts and the next step for each alert.

Why the AI is off by default: in testing, a small local model invented a number, mixed up
how events related to each other, and, when asked only for one suggestion, repeated a fact
instead. Each alert type therefore has a fixed next step (a small playbook).
--ai adds one extra comment line from a local LLM (Ollama), clearly labelled.

Usage:
    python3 report.py ssh_log.txt
    python3 report.py ssh_log.txt --lang en
    python3 report.py ssh_log.txt --ai --model qwen3.5:4b
"""

import argparse
import json
import re
import urllib.error
import urllib.request
from datetime import datetime, timedelta

from parse_ssh_log import detect, load_trusted, read_events

OLLAMA_URL = "http://localhost:11434/api/chat"

INSTRUCTIONS = {
    "ja": (
        "あなたはセキュリティ監視の担当者です。次のJSONは、プログラムがSSHのログから検知したアラートです。"
        "人が次に確認すべきことを、日本語で1文だけ提案してください。\n"
        "ルール:\n"
        "- 数字、時刻、アドレス、回数は書かない（事実はすでに別の行に書いてある）\n"
        "- JSONにないユーザー名や出来事を書かない\n"
        "- 1文だけ。前置きや見出しは書かない"
    ),
    "en": (
        "You are a security monitoring analyst. The JSON below contains alerts that a program "
        "detected in SSH logs. Suggest, in one English sentence, what a person should check next.\n"
        "Rules:\n"
        "- Do not write numbers, times, addresses or counts (the facts are already listed elsewhere)\n"
        "- Do not mention usernames or events that are not in the JSON\n"
        "- One sentence only, no heading or introduction"
    ),
}

LABELS = {
    "ja": {"title": "SSH監視レポート", "high": "[重要]", "medium": "[注意]",
           "suggest": "AIのコメント（参考）", "none": "アラートはありません。"},
    "en": {"title": "SSH monitoring report", "high": "[HIGH]", "medium": "[MEDIUM]",
           "suggest": "AI comment (unverified)", "none": "No alerts."},
}


# The next step for each alert type is decided in advance, not by the AI
PLAYBOOK = {
    "SUCCESS_AFTER_FAILURES": {
        "ja": "対応: 自分のログインか確認する。心当たりがなければ、Piをネットワークから切り離してからパスワードを変更する",
        "en": "Next step: confirm this login was yours. If not, disconnect the Pi from the network, then change the password",
    },
    "UNKNOWN_LOGIN": {
        "ja": "対応: 自分のログインか確認する。心当たりがなければ、Piをネットワークから切り離し、authorized_keys に知らない鍵がないか調べる",
        "en": "Next step: confirm this login was yours. If not, disconnect the Pi from the network, then look for unknown keys in authorized_keys",
    },
    "BRUTE_FORCE": {
        "ja": "対応: 自分の操作か確認する。心当たりがなければ、同じアドレスからのログイン成功がないか調べ、そのアドレスをブロックする",
        "en": "Next step: confirm whether this was you. If not, check for successful logins from the same address and block it",
    },
}


REASONS = {
    "password": {"ja": "パスワードを使用", "en": "used a password"},
    "unregistered_key": {"ja": "登録していない鍵", "en": "unregistered key"},
    "outside_address": {"ja": "家の外のアドレス", "en": "address outside the home network"},
}


def short_time(iso):
    return datetime.fromisoformat(iso).strftime("%m/%d %H:%M:%S")


def fact_lines(alerts, lang):
    """Every fact and next step in the report is written here, by code."""
    L = LABELS[lang]
    lines = []
    for a in alerts:
        if a["type"] == "SUCCESS_AFTER_FAILURES":
            tried = ", ".join(a["usernames_tried_before"])
            if lang == "ja":
                lines.append(f"{L['high']} {a['source']} から {a['failed_attempts_before']}回の失敗"
                             f"（試した名前: {tried}）のあと、{short_time(a['success_time'])} に "
                             f"{a['logged_in_as']} としてログイン成功")
            else:
                lines.append(f"{L['high']} {a['source']}: {a['failed_attempts_before']} failed attempts "
                             f"(tried: {tried}), then logged in as {a['logged_in_as']} "
                             f"at {short_time(a['success_time'])}")
        elif a["type"] == "UNKNOWN_LOGIN":
            why = ("、" if lang == "ja" else ", ").join(REASONS[x][lang] for x in a["reasons"])
            if lang == "ja":
                lines.append(f"{L['high']} 知らないログイン: {short_time(a['success_time'])} に "
                             f"{a['source']} から {a['logged_in_as']} としてログイン成功（{why}）")
            else:
                lines.append(f"{L['high']} Unknown login: {a['source']} logged in as {a['logged_in_as']} "
                             f"at {short_time(a['success_time'])} ({why})")
        else:
            tried = ", ".join(a["usernames"])
            if lang == "ja":
                lines.append(f"{L['medium']} {a['source']} から {short_time(a['start'])}〜"
                             f"{short_time(a['end'])} の間に {a['failed_attempts']}回の失敗（試した名前: {tried}）")
            else:
                lines.append(f"{L['medium']} {a['source']}: {a['failed_attempts']} failed attempts between "
                             f"{short_time(a['start'])} and {short_time(a['end'])} (tried: {tried})")
        lines.append(f"  → {PLAYBOOK[a['type']][lang]}")
    return lines


def ask_ollama(model, instructions, alerts):
    """Send the alerts to the local Ollama server and return the model's text."""
    body = {
        "model": model,
        "messages": [
            {"role": "system", "content": instructions},
            {"role": "user", "content": json.dumps(alerts, ensure_ascii=False, indent=2)},
        ],
        "stream": False,
        "think": False,                    # thinking mode was slow and no more accurate in our tests
        "options": {"temperature": 0},     # as repeatable as possible
    }
    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=300) as response:
        reply = json.loads(response.read().decode("utf-8"))
    return " ".join(reply["message"]["content"].split())


NUMBER_WORDS = ("zero one two three four five six seven eight nine ten eleven twelve "
                "thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty "
                "thirty forty fifty sixty seventy eighty ninety hundred thousand "
                "seconds minutes hours").split()


def check_suggestion(text):
    """The AI was told not to write any facts. Flag anything that looks like one."""
    problems = []
    digits = [n for n in re.findall(r"\d+", text) if int(n) > 1]
    if digits:
        problems.append(f"numbers: {digits}")
    words = [w for w in re.findall(r"[A-Za-z]+", text) if w.lower() in NUMBER_WORDS[2:]]
    if words:
        problems.append(f"number words: {words}")
    if re.search(r"[0-9a-fA-F]*:[0-9a-fA-F:]+|\d+\.\d+\.\d+\.\d+", text):
        problems.append("an address")
    return problems


def build_report(alerts, model="qwen3.5:4b", lang="ja", use_ai=False):
    """Return (report_text, warnings) for the given alerts."""
    L = LABELS[lang]
    if not alerts:
        return f"{L['title']}\n{L['none']}", []

    lines = [L["title"]] + fact_lines(alerts, lang)
    warnings = []
    if use_ai:
        try:
            comment = ask_ollama(model, INSTRUCTIONS[lang], alerts)
            problems = check_suggestion(comment)
            if problems:
                warnings.append(f"AI comment removed because it contained {', '.join(problems)}: {comment}")
            else:
                lines.append(f"{L['suggest']}: {comment}")
        except (urllib.error.URLError, TimeoutError, KeyError) as error:
            warnings.append(f"Ollama not available ({error}). Report built by code only.")
    return "\n".join(lines), warnings


def main():
    parser = argparse.ArgumentParser(description="Build an SSH alert report.")
    parser.add_argument("logfile", help="Log file exported with journalctl -o short-iso")
    parser.add_argument("--model", default="qwen3.5:4b", help="Ollama model (default: qwen3.5:4b)")
    parser.add_argument("--lang", choices=["ja", "en"], default="ja", help="Report language")
    parser.add_argument("--ai", action="store_true", help="Add one comment line from a local LLM")
    parser.add_argument("--window", type=int, default=10)
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--success-after", type=int, default=3)
    args = parser.parse_args()

    alerts = detect(read_events(args.logfile), timedelta(minutes=args.window),
                    args.threshold, args.success_after, load_trusted())
    report, warnings = build_report(alerts, args.model, args.lang, args.ai)
    print(report)
    for w in warnings:
        print(f"\nWARNING: {w}")


if __name__ == "__main__":
    main()

# SSH Log Monitor: Raspberry Pi to phone alerts

[日本語版はこちら](README.ja.md)

A small home-lab monitor. It collects SSH logs from a Raspberry Pi every 10 minutes, detects suspicious logins, and sends an alert to my phone through Discord.

In an end-to-end test I ran six fake login attempts and then left everything alone. The alert reached my phone about eight minutes later.

```mermaid
flowchart TD
    A[Raspberry Pi<br>records SSH logins] -->|SSH, key only| B[monitor.py<br>every 10 minutes]
    B --> C[parse_ssh_log.py<br>detects attacks]
    C --> D[report.py<br>facts and next step]
    D --> E[notify.py<br>new alerts only]
    E --> F[Discord<br>phone notification]
```

## What it detects

| Alert | Rule | Severity |
|---|---|---|
| `BRUTE_FORCE` | 5 or more failed attempts from one address within 10 minutes | Medium |
| `SUCCESS_AFTER_FAILURES` | A password login from an address that failed 3 or more times in the previous 10 minutes | High |
| `UNKNOWN_LOGIN` | A successful login with an unregistered key, with a password, or from outside the home network | High |

`UNKNOWN_LOGIN` matters because an intruder with a stolen password, or a key they have planted, can succeed on the first try. Counting failures would never catch that. In a test I planted a second key on the Pi and logged in with it once, and the alert reached my phone eight minutes later.

It also sends a message if the Pi cannot be reached twice in a row, and another when it comes back.

Example output from the included `sample_log.txt`:

```
SSH monitoring report
[HIGH] 192.0.2.50: 3 failed attempts (tried: admin), then logged in as alice at 01/10 09:05:40
  → Next step: confirm this login was yours. If not, disconnect the Pi from the network, then change the password
[MEDIUM] 2001:db8::99: 5 failed attempts between 01/11 14:20:01 and 01/11 14:20:05 (tried: admin, oracle, pi, root, test)
  → Next step: confirm whether this was you. If not, check for successful logins from the same address and block it
```

## What I learned

### 1. Hardening the server silently broke the monitoring

My first detector counted `Failed password` lines. Then I switched the Pi to key-only login, and those lines stopped appearing. I ran a fake attack to check, and the detector reported nothing.

With key-only login, a rejected attempt leaves only a line like this:

```
Connection closed by invalid user admin 2001:db8::99 port 50001 [preauth]
```

The detector now reads both formats and counts each connection once. **After any security change, test that the monitoring still sees an attack.**

### 2. I gave the AI less to do each time I tested it

I started with a local model (`qwen3.5:4b` on Ollama), so the logs never left my network.

| Version | The AI's job | What went wrong |
|---|---|---|
| 1 | Write the whole report | Said a login came "approximately 50 seconds" after the failures began. It was 26. It also described two events 13 minutes apart as "within the same timeframe" |
| 2 | Suggest one next step | Restated a fact instead of suggesting anything |
| 3 (now) | Nothing by default | – |

A number check caught the invented "50" but could not catch the wrong relationship between events. Code now writes the facts, and each alert type has a fixed next step. `--ai` adds one comment, labelled as unverified.

### 3. A stopped monitor looks the same as a quiet day

The first scheduled run failed with `No route to host`, although the same command worked in my terminal. macOS was blocking local network access for the background process. Without a log I would have assumed that nothing was happening, so the monitor now reports when it cannot reach the Pi.

### Smaller findings

- Raspberry Pi OS keeps its journal in memory by default, so a reboot erases the evidence. I enabled persistent storage with a 100 MB limit.
- The Raspberry Pi 3 has no clock battery. After one boot, log times were about 41 hours behind until the clock synchronised.
- One computer can appear under both an IPv4 and an IPv6 address, which splits its failure count.

## Setup

You need a Raspberry Pi (or another Linux server that uses systemd), a Mac, and Python 3.9 or later. There are no Python packages to install.

**Try the detector first.** This needs no Pi and no Discord:

```bash
python3 report.py sample_log.txt --lang en
```

**On the Pi:**

1. Keep logs after a reboot. Put this in `/etc/systemd/journald.conf.d/90-persistent.conf`, then restart `systemd-journald`:
   ```
   [Journal]
   Storage=persistent
   SystemMaxUse=100M
   ```
2. Set up key login from the Mac and confirm that it works.
3. Turn password login off. Put this in `/etc/ssh/sshd_config.d/10-key-only.conf`, then run `sudo sshd -t && sudo systemctl reload ssh`. Keep one session open until a new login succeeds:
   ```
   PasswordAuthentication no
   KbdInteractiveAuthentication no
   PermitRootLogin no
   AllowUsers your-username
   ```

**On the Mac:**

1. Set `HOST` in `monitor.py` to your Pi, and set its username in `~/.ssh/config`.
2. Create a Discord webhook and save its URL without showing it on screen:
   ```bash
   read -s URL && printf '%s\n' "$URL" > discord_webhook.txt && unset URL
   chmod 600 discord_webhook.txt
   ```
3. Register this Mac's key as trusted. Logins from before this moment are not judged:
   ```bash
   python3 trust.py
   ```
4. Test, then schedule:
   ```bash
   python3 notify.py --test
   python3 monitor.py            # one round
   python3 monitor.py --install  # every 10 minutes
   python3 monitor.py --status
   ```

If scheduled runs fail with `No route to host`, allow Python under System Settings → Privacy & Security → Local Network.

Discord messages are in Japanese by default. `report.py` and `notify.py` accept `--lang en`.

## Limitations

- It runs only while the Mac is awake. Logs stay on the Pi and are checked later, but the alert is late.
- If my own registered key is stolen and used from inside the home network, the login looks normal. The key is protected by a passphrase, but the monitor would not notice.
- An alert arrives up to 10 minutes after the login. It reports an intrusion but does not stop one.
- Slow attacks (fewer than 5 attempts in 10 minutes) and attacks spread across many addresses are missed.
- Logs are stored on the machine being monitored. An intruder with root access could edit them before they are collected.
- I tested it only on my own devices with simulated attacks, not against real attackers.

## Security notes

- Trusted keys are read from my own public key files, never learned from the log. Learning from the log could mark an intruder's key as trusted.
- Real logs, the webhook URL and local state files are excluded by `.gitignore`.
- Addresses and usernames in this repository are examples.
- Only test login attempts against devices you own.

## How this was built

I built this with help from Claude, an AI assistant, which wrote most of the code. I set up the hardware and the server, ran the attacks and tests on real devices, and decided what to change based on the results.

## License

[MIT](LICENSE)

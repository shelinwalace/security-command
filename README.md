# Security Command

A self-hosted security console for a Proxmox homelab: one place to see the security state of every machine and **act on it safely**: patch, snapshot, block, quarantine, self-heal. It also sets traps (honeypots, canary tokens, a decoy server) and shows it all on a TV wall.

Built for my homelab, [STRAWHATS](https://github.com/shelinwalace/strawhats-homelab) (Proxmox VE, 7 guests, Traefik + Authelia, Prometheus/Loki/Grafana, PBS with off-site B2).

![TV wall](docs/screenshots/wall.png)

## Why it's built the way it is

**The web page has no power.** It runs as an unprivileged user on a monitoring VM and can only *queue requests*. A separate runner on the Proxmox host **pulls** those requests, checks the passkey or one-time code itself, and runs only jobs from a fixed allow-list. A fully compromised web VM can't do anything without a valid passkey or code checked on the host.

```text
Browser ─► Traefik + Authelia (SSO, 2FA) ─► web VM :8090  sec_server.py   (unprivileged, SQLite, strict CSP)
                                               ▲  shows data, queues requests
                                               │  polled every few seconds (shared token + source-IP check)
Proxmox host (root) ── strawhats-runner.py ────┘  verifies passkey / TOTP, runs one allow-listed job, reports back
```

## Features

| Area | What it does |
|---|---|
| **Unlock** | Passkeys (Face ID / Touch ID; WebAuthn verified on the host in pure Python: P-256 and RSA, one-use challenges, sign counter), one-time code fallback, approve-on-phone by QR. While locked the browser receives **no data** at all |
| **Threat levels** | CALM → ELEVATED → HIGH → LOCKDOWN from attacks, failed sign-ins, tripwires and decoy touches. At HIGH every change needs a fresh passkey |
| **Response** | Playbooks (snapshot → quarantine → block IP) with *Ask first* or automatic with a 60 s undo; quarantine through the Proxmox firewall; self-healing restarts with limits; one-click lockdown |
| **Patching** | Pending security updates per guest, snapshot before every update, nightly auto-patch with health checks and automatic rollback |
| **Deception** | Honeypot ports (SSH tarpit), tripwire file and account, canary tokens, and a decoy "old backup server" container with outbound traffic blocked |
| **Visibility** | Attacks blocked at Cloudflare on a map, exposure from the internet's point of view, logins, LAN devices, SSH keys, network flows, behaviour baselines, file-change detection, 3D lab map, attack replay |
| **Compliance** | Lynis on every machine, one-click fixes; SSH changes apply **with auto-revert** unless confirmed from a new session |
| **Attack simulation** | Weekly safe self-scan: open ports, old TLS versions, directory listings (looks only, never logs in) |
| **TV wall** | A read-only 4K dashboard with an animated arc reactor, opened by a revocable link that works from the home network only |

| | |
|---|---|
| ![Locked](docs/screenshots/locked.png) | ![Passkey first](docs/screenshots/passkey.png) |
| ![Overview](docs/screenshots/overview.png) | ![3D lab map](docs/screenshots/lab3d.png) |

## Security practices in the code

- **Server:** Python standard library only, no third-party packages. Every SQL query is parameterised.
- **Browser:** strict Content Security Policy (no inline script or style), `HttpOnly` + `SameSite=Strict` cookie, CSRF token bound to the session, same-origin checks.
- **Inputs:** validated against fixed rules (guest IDs, package names, IPs, snapshot names). Nothing from the browser ever reaches a shell.
- **Limits:** rate limits on jobs and unlock attempts; 5 wrong codes lock the code route for 30 minutes.
- **Audit:** an audit log of every request, refusal and result, plus push notifications for live actions.
- **Services:** the web service runs sandboxed as an unprivileged user; the runner's unit is hardened as far as its jobs allow. The installer verifies checksums, backs up, health-checks and **rolls itself back** on failure.

Details: [SECURITY.md](SECURITY.md).

## Install

On the Proxmox host, with the release and its `.sha256` copied over:

```bash
sha256sum -c security-command-X.Y.Z.tar.gz.sha256
tar -xzf security-command-X.Y.Z.tar.gz && cd security-command-X.Y.Z
./install.sh --check      # checks only
./install.sh              # backs up, installs, health-checks, rolls back on failure
```

Day to day: `strawhats-sc status | logs | update FILE | rollback | decoy create`. The full walkthrough (passkeys, packages, wall, canaries, decoy) is in [GUIDE.md](GUIDE.md).

## Try it without a lab

```bash
cd web && cp config.example.json config.json && python3 sec_server.py --demo     # sample data on http://127.0.0.1:8090
```

## Tests

`tests/` has the checks run before every release:
- **API and security** (`api_test.py`, `attack_test.py`): lock gating, CSRF, injection, spoofing, flooding, quarantine, lockdown, SSH auto-revert.
- **XSS** (`xss_test.py`): hostile device names and URLs.
- **Browser** (`ui_v12.py`, Playwright with Chrome's virtual authenticator): passkey registration and unlock, phone approval, every page, the wall at 4K.

## Note

Addresses, names and the domain in this repository are examples (`192.168.1.x`, `example.com`). Set your own in `config.json` on the web VM and in `/etc/strawhats-runner/config.json` on the host.

# Security Command 13

A security console for the STRAWHATS homelab: one page per area (Overview, While you were asleep, Machines, Defence, Exposure, Network, Logins, SSH keys, Updates, Backups, Change detection, Tripwires, Guided fixes, Jobs, Audit log, Reports, Settings).

New in 12: passkey unlock (Face ID / Touch ID, verified on the host) with code and phone-approval fallbacks, nothing shown while locked, threat levels with lockdown, playbooks with undo, quarantine, self-healing, behaviour baselines, network flows, 3D lab map, attack replay, decoy machine, canary tokens, port-2222 tarpit, compliance with SSH auto-revert, attack simulation, and the TV wall (`/wall`, read-only, home network only). See GUIDE.md.

New in 13: 12 sections with tabs, an installable phone app (Home Screen, OLED black, bottom tab bar), payload-free Web Push, a Hardware tab with fan modes and a watchdog-guarded custom speed (in-band IPMI), host restart/shut down with typed confirm + fresh Face ID + 60 s cancel, Welcome back / Going away checklists (services, healthchecks.io pause/resume, backup → verify → off-site copy, maintenance), AI VM tile with idle auto-stop and "Explain this alert" on the local model, health score trend, per-machine active alerts in plain English, Scriptable widget + Siri/Watch shortcuts through scoped, home-only tokens.

## Install (one command, on the Proxmox host)

```bash
# Proxmox host, as root, in the folder where you copied the release
sha256sum -c security-command-13.0.4.tar.gz.sha256
tar -xzf security-command-13.0.4.tar.gz && cd security-command-13.0.4
./install.sh --check     # checks only, changes nothing
./install.sh             # backs up, installs, health-checks, rolls itself back if the check fails
```

The installer upgrades an existing v11 or v12 install. It installs the runner on the host and pushes the web app into VM 100 through the QEMU guest agent, so you never log in to VM 100. Your config, code secret, tokens and history are kept.

## Day to day

| Command (Proxmox host) | Does |
|---|---|
| `strawhats-sc status` | versions, services, page health |
| `strawhats-sc logs` | last lines of the runner and the page |
| `strawhats-sc rollback` | puts back the version from before the last install |
| `strawhats-sc update FILE.tar.gz` | installs a newer release (needs FILE.tar.gz.sha256 beside it) |

## How it fits together

```text
Browser ─► security.lab (Traefik + Authelia 2FA) ─► VM 100 :8090  sec_server.py  (user seccmd, sandboxed, no power)
                                                     ▲  app + JSON API + SQLite history
                                                     │  polls every few seconds (token + source IP)
Proxmox host (root) ── strawhats-runner.py ─────────┘  checks codes and the 1-hour unlock, runs ONE allow-listed job
```

## Optional connections (all keys stay on the host in /etc/strawhats-runner, mode 600)

| File | What it enables | How to get it |
|---|---|---|
| `abuseipdb.key` | abuse score in the IP lookup | free account at abuseipdb.com → API key |
| `cf-block.token` | **Block forever** at Cloudflare | Cloudflare → API tokens → custom: Zone · Firewall Services · **Edit**, this zone only |
| `hibp.key` + `hibp_emails` in config.json | breach check per email | paid Have I Been Pwned API key |
| `apt install ipmitool` | power reading and cost | BMC must support DCMI power |

Store each with `read -rsp` so the value never lands in the shell history:

```bash
read -rsp "key: " K && printf '%s' "$K" > /etc/strawhats-runner/abuseipdb.key && chmod 600 /etc/strawhats-runner/abuseipdb.key; unset K; echo
```

## Files

| Path in the release | Goes to |
|---|---|
| `runner/strawhats-runner.py` | host `/usr/local/sbin/strawhats-runner.py` (700) |
| `systemd/strawhats-runner.service` | host `/etc/systemd/system/` |
| `web/sec_server.py`, `web/static/*` | VM 100 `/opt/security-command/` (root:seccmd, 640) |
| `systemd/security-command.service` | VM 100 `/etc/systemd/system/` (sandboxed) |
| `web/config.example.json` | new keys are merged into the existing VM 100 config, nothing is overwritten |
| `tests/` | API, attack and browser tests (see SECURITY.md) |

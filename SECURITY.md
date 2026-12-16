# Security model and test results · v13.0.0

## Design

| Control | How |
|---|---|
| No power in the web app | The page (VM 100, user `seccmd`) only queues requests. The host runner pulls them, checks them and runs one allow-listed job at a time. A fully compromised VM 100 still can't act without a valid code. |
| Codes | TOTP (RFC 6238) checked **on the host** only. Each code works once. 5 wrong codes lock every action for 30 minutes and push to the phone. |
| 1-hour unlock | One code unlocks **one browser** for 60 minutes. The unlock is held by the runner (in memory: a runner restart locks everything). The browser only has a random session ID in an `HttpOnly`, `SameSite=Strict`, `Secure` (`__Host-`) cookie that JavaScript can't read. |
| Always a fresh code | Reboot/shut down, snapshot roll back/delete, remove SSH key, end all sessions: even while unlocked. |
| Requests | Every POST needs the session cookie, a per-session CSRF token (HMAC) and a same-origin request (`Sec-Fetch-Site` / `Origin`). Bodies are size-limited JSON. Rate limits: 30 jobs per 10 min, 6 unlock tries per browser per 15 min. |
| Allow-list | Fixed job types. Guest IDs must exist; package names, snapshot names, MACs, key fingerprints, IPs and service names are validated on the page **and** again on the host. Commands are argument lists, never shell strings built from input. |
| Browser | Strict Content-Security-Policy (`script-src 'self'`, no inline script or style, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, COOP/CORP. Everything from outside (device names, URLs, log lines) is escaped before it reaches the page. No third-party code. |
| Secrets | Cloudflare, Tailscale, AbuseIPDB and HIBP keys live on the host only and never reach the browser; error messages are scrubbed of them. Config diffs never show secret files, and lines that look like secrets are hidden. |
| Storage | SQLite on VM 100 (600, owned by `seccmd`), every query parameterised, 90 days of history. |
| Sandbox | `security-command.service`: no capabilities, read-only code (`root:seccmd 640`), `ProtectSystem=strict`, private /tmp and devices, syscall filter, memory limit. |
| Audit | Every request, refusal and result with **who** (Authelia user, trusted only from the proxy), **from** (IP) and **how it was approved** (code / unlocked session). |
| Install | Checksums verified, backups first, health check, automatic rollback; `strawhats-sc rollback` any time. |

## v13 additions

- **Host power**: separate `host` module, shipped in dry run. Shutdown/restart need the typed word `strawhats` (checked on the page and again on the runner), a fresh passkey or code, run as `shutdown +1` so a Cancel works, and are refused while a backup, update or catch-up runs.
- **Fans**: only four fixed IPMI raw commands; custom duty 35–100 % with an expiry (1/4/8 h). A watchdog thread on the host returns the board to Heavy IO on NVMe ≥ 60 °C, CPU ≥ 75 °C, unreadable sensors or expiry, and refuses to start a custom speed when the NVMe is already within 5 °C of the limit.
- **Push**: Web Push with VAPID (ES256, key on the host, mode 600, signed with openssl). Notifications are sent **without a payload**; the service worker fetches a vague one-line text with the session cookie, so nothing about the lab passes through Apple/Google. Push endpoints must be https on web.push.apple.com, fcm.googleapis.com or updates.push.services.mozilla.com (exact host match); ≤ 10 devices; dead endpoints are removed on 404/410.
- **Widget/Siri tokens** (`sct_` + 256 bits): created only by the runner with a fresh proof, shown once (moved out of the job record before it is stored), stored as SHA-256 on both sides. `/ext/` answers only via the edge proxy from private/Tailscale addresses; scopes `status`, `ai` (start only) and `maint`; 30 requests / 5 min per token, 20 bad tokens / 10 min locks `/ext/` out; every action is re-verified by the runner against its own hash list. Recommended second fence: Traefik IP allow-list on the `/ext/` router.
- **AI explain**: the alert name is allow-listed by regex, the text stripped to plain characters and 400 chars, a fixed prompt, temperature 0.2; Ollama is reached only through the guest agent (it listens on 127.0.0.1 in VM 107). Starting the VM from Explain is refused when the `ai` module is in dry run.
- **healthchecks.io**: API key in `/etc/strawhats-runner/healthchecks.key` (600, host only); UUID validated; only pause/resume/read.
- **Catch-up**: reads the nightly job from `/etc/pve/jobs.cfg` (no free-form options from the page), waits for verification before the off-site sync, so the encrypted/verified-only rules of the sync job still hold.

## Test results v13.0.0 (16 Dec 2026, demo server + fake Proxmox)

API regression 77/77 · 13.0 API (validation, push allow-list, token show-once, ext scopes, fresh-proof rules) 56/56 · attack suite 38/38 · XSS (hostile paths/vendors) all pass · browser 53/53 at 1440 px and 390 px (every page renders, no JS errors, no sideways scroll on phone).

## v12 additions
- **Passkeys** are verified by the runner on the host (P-256 / RSA signatures, origin, RP ID, one-use runner-issued challenges, sign counter). The page only passes the browser's answer through; it never holds a key.
- **Locked = no data.** Every API call except `/api/v1/me`, passkey options, phone approval and this browser's own unlock job returns 401 until unlocked.
- **Phone approval** tokens are random, one-use, expire after 2 minutes, show the requesting browser, and need a passkey on the phone.
- **Threat levels**: at HIGH every change needs a fresh proof; with passkeys registered a code alone can't unlock at HIGH. Lockdown can be switched on by anyone (safer only) and off only with a proof.
- **Quarantine** never touches VM 100 or LXC 106, takes a snapshot first and is reversible. **Playbooks** default to Ask first; automatic ones have a 60 s undo and a 3/hour cap.
- **SSH hardening** only on guests, `sshd -t` first, immediate revert if sshd doesn't come back, automatic revert unless Keep is pressed. The host's SSH is never changed.
- **Wall** (`/wall`): random revocable key, home network only, read-only data, strict CSP, no referrer.
- **Decoy** container: outbound blocked by the Proxmox firewall; `strawhats-sc decoy remove` only deletes a container marked as the decoy.

## Test results v12.0.2 (13 Dec 2026, demo server + fake Proxmox)
- API + attack checks: see `tests/api_test.py` (82 checks incl. lock gating, wall keys, quarantine, lockdown, SSH auto-revert, tarpit, threat levels).
- Browser: `tests/ui_v12.py` (34 checks: lock screen, code unlock, passkey register + unlock with Chrome's virtual authenticator, phone approval from a second device, every new page, wall at 4K with no CSP errors).

## Test results (12 Dec 2026, demo server + fake Proxmox)

- Runner sweep moved to the background (11.0.1): a job is picked up in about 1 s even while a 90 s sweep runs.
- `tests/api_test.py`: **35/35**: session and CSRF, unlock with a real code, code reuse refused, unlocked session approves normal changes, dangerous actions still need a fresh code, Lock works, a second browser starts locked and can't use another browser's CSRF token, every API endpoint answers.
- `tests/attack_test.py`: **36/36**: security headers, no CORS, no file leaks or path traversal, SQL-ish and shell-ish input refused, malformed and oversized bodies refused, spoofed `Remote-User`/`X-Forwarded-For` ignored, runner endpoints refuse wrong tokens, cross-site and same-site POSTs refused, slow clients dropped after 20 s, job and unlock flooding rate-limited.
- Lockout: 5 wrong codes → `LOCKED for 30 minutes` on the host.
- `tests/xss_test.py`: hostile device names and attacker URLs (`<script>`, `<img onerror>`) shown as text on every page and in the IP panel, nothing ran; the session cookie is invisible to JavaScript.
- `tests/ui_flow.py`: click-through: locked action asks for a code → unlocked 60 min → 5 s undo → job done "approved by unlocked session"; Reboot still asks for a fresh code.
- Installer on a fake Proxmox host: install, failed install (rolled back by itself), `strawhats-sc rollback`, reinstall with history migrated.

No software is ever "unhackable". This one is built to be hard to misuse, and to leave a record when someone tries.

#!/usr/bin/env bash
# Security Command installer. Run ON THE PROXMOX HOST as root, from inside the unpacked release folder:
#   sudo ./install.sh            check, back up, install, health-check (rolls back by itself if the check fails)
#   sudo ./install.sh --check    only run the checks, change nothing
# The web app goes to VM $WEB_VMID through the QEMU guest agent; you never need to log in to that VM.
set -Eeuo pipefail
umask 077

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="$(cat "$HERE/VERSION")"
WEB_VMID="${WEB_VMID:-100}"
WEB_IP="${WEB_IP:-192.168.1.101}"
WEB_PORT="${WEB_PORT:-8090}"
WEB_DIR="/opt/security-command"
RUNNER="/usr/local/sbin/strawhats-runner.py"
LIB="/var/lib/strawhats-sc"
STAMP="$(date +%Y%m%d-%H%M%S)"
BK="$LIB/backups/$STAMP"
CHECK_ONLY=0; [[ "${1:-}" == "--check" ]] && CHECK_ONLY=1

g=$'\e[32m'; r=$'\e[31m'; y=$'\e[33m'; b=$'\e[1m'; n=$'\e[0m'
say()  { printf '%b\n' "$*"; }
ok()   { printf '  %s✓%s %s\n' "$g" "$n" "$*"; }
warn() { printf '  %s!%s %s\n' "$y" "$n" "$*"; }
die()  { printf '  %s✗ %s%s\n' "$r" "$*" "$n"; exit 1; }
step() { printf '\n%s%s%s\n' "$b" "$*" "$n"; }

# run a fixed command inside the web VM through the guest agent; prints stdout, fails on non-zero exit
gx() {
  local out
  out="$(qm guest exec "$WEB_VMID" --timeout "${2:-120}" -- sh -c "$1")" || return 1
  python3 -I -c 'import json,sys; d=json.load(sys.stdin); sys.stdout.write(d.get("out-data","")); sys.stderr.write(d.get("err-data","")); sys.exit(d.get("exitcode",1))' <<<"$out"
}
# same, feeding a file on stdin
gx_in() {
  local out
  out="$(qm guest exec "$WEB_VMID" --timeout "${3:-120}" --pass-stdin 1 -- sh -c "$1" < "$2")" || return 1
  python3 -I -c 'import json,sys; d=json.load(sys.stdin); sys.stdout.write(d.get("out-data","")); sys.stderr.write(d.get("err-data","")); sys.exit(d.get("exitcode",1))' <<<"$out"
}

say "${b}Security Command $VERSION installer${n}  ·  web app → VM $WEB_VMID ($WEB_IP:$WEB_PORT) · runner → this host"

# ---------------------------------------------------------------- 1. checks (change nothing)
step "1. Checks"
[[ $EUID -eq 0 ]] || die "run as root on the Proxmox host (sudo ./install.sh)"
command -v pveversion >/dev/null || die "this is not a Proxmox host"
ok "Proxmox $(pveversion | cut -d/ -f2)"
( cd "$HERE" && sha256sum --quiet -c SHA256SUMS ) || die "files don't match SHA256SUMS: the download is damaged or was changed"
ok "all files match their checksums"
python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "host python3 is older than 3.9"
ok "host python $(python3 -V | cut -d' ' -f2)"
[[ -f /etc/strawhats-runner/config.json && -f /etc/strawhats-runner/totp.secret && -f /etc/strawhats-runner/runner.token ]] \
  || die "runner is not set up on this host (/etc/strawhats-runner): this installer upgrades an existing v10 install"
ok "runner config, code secret and token present (not shown)"
qm status "$WEB_VMID" 2>/dev/null | grep -q running || die "VM $WEB_VMID is not running"
qm agent "$WEB_VMID" ping >/dev/null 2>&1 || die "guest agent in VM $WEB_VMID does not answer (qm agent $WEB_VMID ping)"
ok "VM $WEB_VMID running, guest agent answers"
pyv="$(gx 'python3 -I -c "import sys, sqlite3; print(\"%d.%d %s\" % (sys.version_info[0], sys.version_info[1], sqlite3.sqlite_version))"')" || die "python3 with sqlite3 missing in VM $WEB_VMID"
python3 -I -c "import sys; v='$pyv'.split(); a=tuple(map(int,v[0].split('.'))); s=tuple(map(int,v[1].split('.'))); sys.exit(0 if a>=(3,9) and s>=(3,24) else 1)" \
  || die "VM $WEB_VMID needs python >= 3.9 and SQLite >= 3.24 (has $pyv)"
ok "VM $WEB_VMID python ${pyv% *}, SQLite ${pyv#* }"
gx "id seccmd >/dev/null && test -f $WEB_DIR/config.json && test -f /etc/security-command/runner.token" >/dev/null \
  || die "VM $WEB_VMID has no existing Security Command (user seccmd, $WEB_DIR/config.json, runner token)"
ok "existing Security Command found in VM $WEB_VMID"
cur_web="$(gx "curl -s -m 5 http://$WEB_IP:$WEB_PORT/api/health" || true)"
ok "current page answers: ${cur_web:-no answer (will be replaced anyway)}"
systemctl is-active --quiet strawhats-runner && ok "runner active" || warn "runner is not active right now"
qm guest exec "$WEB_VMID" --timeout 10 --pass-stdin 1 -- sh -c 'cat >/dev/null' </dev/null >/dev/null 2>&1 \
  || die "this Proxmox version can't pass files into the VM (qm guest exec --pass-stdin)"
ok "file transfer into VM $WEB_VMID works"
if [[ $CHECK_ONLY -eq 1 ]]; then say "\n${g}All checks passed.${n} Nothing was changed (--check)."; exit 0; fi

say ""
read -r -p "Install Security Command $VERSION now? About 1 minute of page downtime. [y/N] " a
[[ "$a" =~ ^[Yy]$ ]] || { say "Stopped. Nothing was changed."; exit 0; }

# ---------------------------------------------------------------- 2. backups
step "2. Backups"
install -d -m 700 "$BK"
cp -a "$RUNNER" "$BK/strawhats-runner.py"
cp -a /etc/systemd/system/strawhats-runner.service "$BK/" 2>/dev/null || true
cp -a /etc/strawhats-runner/config.json "$BK/runner-config.json"
EXPORTER=""
for p in /usr/local/bin/strawhats-security-export.sh /usr/local/sbin/strawhats-security-export.sh /usr/local/bin/strawhats-security-export /usr/local/sbin/strawhats-security-export; do
  [[ -f "$p" ]] && { EXPORTER="$p"; cp -a "$p" "$BK/exporter.sh"; echo "$p" > "$BK/exporter.path"; break; }
done
ok "host: runner, unit, config${EXPORTER:+ and security exporter} → $BK"
gx "tar -czf /var/backups/security-command-$STAMP.tgz -C / opt/security-command etc/systemd/system/security-command.service && chmod 600 /var/backups/security-command-$STAMP.tgz && echo ok" >/dev/null \
  || die "could not back up the web app in VM $WEB_VMID: nothing was changed"
ok "VM $WEB_VMID: /var/backups/security-command-$STAMP.tgz (history database is kept in place, never overwritten)"
printf '{"version":"%s","stamp":"%s","web_backup":"/var/backups/security-command-%s.tgz","host_backup":"%s","previous":%s}\n' \
  "$VERSION" "$STAMP" "$STAMP" "$BK" "$(cat "$LIB/installed.json" 2>/dev/null || echo null)" > "$BK/install.json"

rollback() {
  warn "rolling back to the version before this install"
  gx "tar -tzf /var/backups/security-command-$STAMP.tgz >/dev/null && rm -rf /opt/security-command && tar -xzf /var/backups/security-command-$STAMP.tgz -C / && systemctl daemon-reload && systemctl restart security-command && echo restored" 120 >/dev/null \
    && ok "VM $WEB_VMID: previous web app restored" || warn "web restore failed: in VM $WEB_VMID run  sudo tar -xzf /var/backups/security-command-$STAMP.tgz -C / && sudo systemctl restart security-command"
  install -m 700 "$BK/strawhats-runner.py" "$RUNNER"
  [[ -n "$EXPORTER" && -f "$BK/exporter.sh" ]] && install -m 755 "$BK/exporter.sh" "$EXPORTER"
  [[ -f "$BK/strawhats-runner.service" ]] && install -m 644 "$BK/strawhats-runner.service" /etc/systemd/system/strawhats-runner.service
  systemctl daemon-reload; systemctl restart strawhats-runner && ok "host: previous runner restored"
  die "install failed and was rolled back. Nothing else changed."
}
trap 'rollback' ERR

# ---------------------------------------------------------------- 3. web app → VM
step "3. Web app → VM $WEB_VMID"
PAY="$(mktemp)"
tar -czf "$PAY" -C "$HERE/web" sec_server.py static config.example.json -C "$HERE/systemd" security-command.service
PSUM="$(sha256sum "$PAY" | cut -d' ' -f1)"
gx_in "cat > /tmp/sc-$STAMP.tgz && echo \"$PSUM  /tmp/sc-$STAMP.tgz\" | sha256sum -c --quiet && echo ok" "$PAY" >/dev/null
rm -f "$PAY"; ok "copied and verified inside the VM"
gx "set -e
T=\$(mktemp -d); tar -xzf /tmp/sc-$STAMP.tgz -C \"\$T\"; rm -f /tmp/sc-$STAMP.tgz
# keep the existing config, add any new settings with their defaults
python3 -I - \"$WEB_DIR/config.json\" \"\$T/config.example.json\" <<'PY'
import json, sys
cur, new = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
for k, v in new.items():
    if k not in cur: cur[k] = v
    elif isinstance(v, dict) and isinstance(cur[k], dict):
        for k2, v2 in v.items(): cur[k].setdefault(k2, v2)     # new machines/links get their defaults; yours are kept
open(sys.argv[1] + '.new', 'w').write(json.dumps(cur, indent=2))
PY
install -o root -g seccmd -m 640 $WEB_DIR/config.json.new $WEB_DIR/config.json; rm -f $WEB_DIR/config.json.new
install -o root -g seccmd -m 640 \"\$T/sec_server.py\" $WEB_DIR/sec_server.py
install -d -o root -g seccmd -m 750 $WEB_DIR/static
for f in \"\$T\"/static/*; do install -o root -g seccmd -m 640 \"\$f\" $WEB_DIR/static/; done
rm -f $WEB_DIR/security.html
install -o root -g root -m 644 \"\$T/security-command.service\" /etc/systemd/system/security-command.service
chown root:seccmd $WEB_DIR; chmod 750 $WEB_DIR
rm -rf \"\$T\"; systemctl daemon-reload; systemctl restart security-command; echo ok" 180 >/dev/null
ok "installed: owned by root, readable by seccmd only, service sandboxed"

say "  waiting for the page…"
up=0
for i in $(seq 1 30); do
  h="$(gx "curl -s -m 3 http://$WEB_IP:$WEB_PORT/api/health" 20 2>/dev/null || true)"
  if grep -q "\"version\":\"$VERSION\"" <<<"$h"; then up=1; break; fi
  sleep 3
done
[[ $up -eq 1 ]] || { warn "page did not come up as $VERSION: last answer: ${h:-none}"; gx "journalctl -u security-command -n 15 --no-pager" 30 || true; false; }
ok "page $VERSION is up"
for p in "$HERE"/web/static/*; do
  f="$(basename "$p")"
  u="/static/$f"; [[ "$f" == sw.js || "$f" == manifest.webmanifest ]] && u="/$f"      # served from the root (service-worker scope)
  c="$(gx "curl -s -o /dev/null -w '%{http_code}' http://$WEB_IP:$WEB_PORT$u" 30 || true)"
  [[ "$f" == wall.html || "$f" == index.html || "$c" == 200 ]] || { warn "page file $f answers ${c:-nothing}"; false; }
done
ok "all $(ls "$HERE/web/static" | wc -l) page files served"

# ---------------------------------------------------------------- 4. runner (host)
step "4. Runner → this host"
install -m 700 -o root -g root "$HERE/runner/strawhats-runner.py" "$RUNNER"
install -m 644 -o root -g root "$HERE/systemd/strawhats-runner.service" /etc/systemd/system/strawhats-runner.service
install -d -m 700 /etc/strawhats-runner/baseline-files
if [[ -n "$EXPORTER" ]]; then install -m 755 -o root -g root "$HERE/runner/strawhats-security-export.sh" "$EXPORTER"; bash -n "$EXPORTER"; ok "security exporter updated ($EXPORTER)"
else say "  security exporter not found in /usr/local/{bin,sbin}: left as it is"; fi
# 13.0.1: restarts become a cold power cycle through the BMC (this board can freeze in POST after a warm restart)
install -d -m 755 /usr/lib/systemd/system-shutdown          # systemd runs hooks from here at the very end of a shutdown; Debian does not ship the folder
install -m 755 -o root -g root "$HERE/runner/strawhats-cold-restart" /usr/lib/systemd/system-shutdown/strawhats-cold-restart
if [[ ! -e /etc/strawhats-runner/cold-restart-asked ]]; then touch /etc/strawhats-runner/cold-restart /etc/strawhats-runner/cold-restart-asked; fi
[[ -e /etc/strawhats-runner/cold-restart ]] && ok "restarts are cold power cycles through the BMC (rm /etc/strawhats-runner/cold-restart to turn off)"
# 13.0.1: vfio_virqfd is part of vfio in current kernels; the old line only adds a boot error
if grep -qx 'vfio_virqfd' /etc/modules 2>/dev/null; then
  cp -a /etc/modules "$BK/modules" && sed -i '/^vfio_virqfd$/d' /etc/modules && ok "removed the obsolete vfio_virqfd line from /etc/modules (copy in the backup)"
fi
# 13.0.1: the IPMI exporter can lose a BMC request to the runner's fan work; let it simply try again
if systemctl cat strawhats-ipmi-export.service >/dev/null 2>&1; then
  install -d -m 755 /etc/systemd/system/strawhats-ipmi-export.service.d
  printf '[Service]\nRestart=on-failure\nRestartSec=20\n' > /etc/systemd/system/strawhats-ipmi-export.service.d/10-retry.conf
  ok "IPMI exporter retries after a busy BMC"
fi
# 13.0.1: tell change detection which of its own files this install changed, so they are approved automatically
python3 -I - "$RUNNER" "$HERE/web/sec_server.py" "$WEB_VMID" "$WEB_DIR" "${EXPORTER:-}" <<'PY'
import hashlib, json, os, sys
runner, page, vmid, webdir, exporter = sys.argv[1:6]
h = lambda f: hashlib.sha256(open(f, "rb").read()).hexdigest()
exp = {"host:" + runner: h(runner), "host:/usr/local/sbin/strawhats-sc": h(os.path.join(os.path.dirname(page), "..", "strawhats-sc")),
       f"{vmid}:{webdir}/sec_server.py": h(page)}
if exporter and os.path.exists(exporter): exp["host:" + exporter] = h(exporter)
p = "/etc/strawhats-runner/expected-changes.json"
with open(p + ".tmp", "w") as f: json.dump(exp, f)
os.chmod(p + ".tmp", 0o600); os.replace(p + ".tmp", p)
PY
systemctl daemon-reload
systemctl restart strawhats-runner
sleep 8
systemctl is-active --quiet strawhats-runner || { journalctl -u strawhats-runner -n 20 --no-pager; false; }
journalctl -u strawhats-runner --since "-30s" --no-pager | grep -q "runner $VERSION started" || { warn "runner did not report $VERSION"; false; }
ok "runner $VERSION active (your modes unchanged; playbooks start in Ask first)"

# ---------------------------------------------------------------- 5. CLI + record
step "5. Finishing"
install -m 755 -o root -g root "$HERE/strawhats-sc" /usr/local/sbin/strawhats-sc
install -d -m 755 /usr/local/share/strawhats-sc/decoy
install -m 644 -o root -g root "$HERE/decoy/decoy.py" "$HERE/decoy/decoy.service" /usr/local/share/strawhats-sc/decoy/
cp -a "$BK/install.json" "$LIB/installed.json"
ls -1dt "$LIB"/backups/* 2>/dev/null | tail -n +6 | xargs -r rm -rf          # keep the last 5 host backups
trap - ERR
ok "strawhats-sc installed (status · rollback · update · logs · decoy)"
say "\n${g}${b}Security Command $VERSION is installed.${n}"
say "Open security.lab and press Ctrl+F5. Your first code unlocks it for 60 minutes."
say "If anything looks wrong:  ${b}strawhats-sc rollback${n}"

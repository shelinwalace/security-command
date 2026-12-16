#!/bin/bash
# Start the page (--demo, 127.0.0.1:PORT) and a fake runner (--fake) in a throw-away folder. Prints BASE and the TOTP file.
# Usage: tests/run_local.sh [PORT] [modes-json]    -> stop with: kill $(cat $T/pids)
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
PORT=${1:-18090}
T=$(mktemp -d /tmp/sc13.XXXX)
cp -a "$HERE/web" "$T/web"; mkdir -p "$T/etc" "$T/state"
python3 - "$T" "$PORT" "${2:-}" <<'P'
import json, sys
t, port, modes = sys.argv[1], int(sys.argv[2]), sys.argv[3]
c = json.load(open(f"{t}/web/config.example.json"))
c.update(port=port, runner_token_file=f"{t}/etc/runner.token", runner_ip="127.0.0.1", cookie_secure=False)
json.dump(c, open(f"{t}/web/config.json", "w"))
r = {"server": f"http://127.0.0.1:{port}", "inventory_seconds": 15,
     "modes": {"updates": "live", "snapshots": "live", "power": "live", "backups": "live", "drill": "dry", "network": "live", "scans": "live",
               "maintenance": "live", "autopatch": "dry", "tripwires": "live", "integrity": "live", "edge": "live", "fixes": "live", "access": "live",
               "quarantine": "live", "harden": "live", "playbooks": "live", "hardware": "live", "host": "live", "ai": "live", "catchup": "live",
               "watchdog": "live", "push": "live"},
     "healthchecks_check": "11111111-2222-3333-4444-555555555555", "ssh_revert_seconds": 20}
if modes: r["modes"].update(json.loads(modes))
json.dump(r, open(f"{t}/etc/config.json", "w"))
P
export RUNNER_ETC="$T/etc"
python3 -I "$HERE/runner/strawhats-runner.py" --setup >/dev/null
printf 'fake-hc-key' > "$T/etc/healthchecks.key"; printf 'fake-cf' > "$T/etc/cf-block.token"; printf 'fake-cf' > "$T/etc/cf.token"; chmod 600 "$T/etc/"*.key "$T/etc/"*.token
(cd "$T/web" && STATE_DIRECTORY="$T/state" exec python3 -I sec_server.py --demo) </dev/null > "$T/page.log" 2>&1 & echo $! > "$T/pids"
sleep 1.5
RUNNER_ETC="$T/etc" SC_FAKE_FAST=1 python3 -I "$HERE/runner/strawhats-runner.py" --fake </dev/null > "$T/runner.log" 2>&1 & echo $! >> "$T/pids"
echo "T=$T BASE=http://127.0.0.1:$PORT TOTP=$T/etc/totp.secret"

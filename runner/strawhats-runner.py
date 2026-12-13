#!/usr/bin/env python3
"""STRAWHATS runner: the only part of the control centre with power.

Runs as root on the Proxmox host. Polls the Security Command page (VM 100)
for queued jobs, checks each one against a fixed allow-list, verifies the
one-time code (TOTP secret lives only on this host), and executes it with
argument lists (never a shell string built from user input).

Modes per module live in /etc/strawhats-runner/config.json: off | dry | live.
--fake   use a simulated Proxmox (for testing, no real commands)
--setup  create the TOTP secret and the runner token (prints the secret ONCE)
"""
import base64, hashlib, hmac, json, os, re, secrets, shutil, struct, subprocess, sys, threading, time
import calendar, ipaddress, socket, ssl, urllib.error, urllib.parse, urllib.request, xml.etree.ElementTree as ET
VERSION = "12.0.2"

ETC = os.environ.get("RUNNER_ETC", "/etc/strawhats-runner")
CONF_FILE = os.path.join(ETC, "config.json")
TOTP_FILE = os.path.join(ETC, "totp.secret")
TOKEN_FILE = os.path.join(ETC, "runner.token")
STATE_FILE = os.path.join(ETC, "state.json")
FAKE = "--fake" in sys.argv

DEFAULT_CONF = {
    "server": "http://192.168.1.101:8090",
    "modes": {"updates": "dry", "snapshots": "dry", "power": "dry", "backups": "dry",
              "drill": "dry", "network": "live", "scans": "live", "maintenance": "live",
              "autopatch": "dry", "tripwires": "live", "integrity": "live",
              "edge": "live", "fixes": "live", "access": "live",        # v11
              "quarantine": "live", "harden": "live", "playbooks": "live"},  # v12
    "unlock_minutes": 60,
    "webauthn_origin": "https://security.lab.example.com",   # v12 passkeys: must match the address in your browser
    "webauthn_rp_id": "security.lab.example.com",
    "no_quarantine": ["100", "106"],    # never cut the console or the front door
    "ssh_revert_seconds": 120,
    "honeypot_ports": [2222, 5900, 3389, 6379, 9200, 27017],   # the attack simulation never touches these (or the decoy)
    "decoy_ip": "192.168.1.120",          # SSH hardening reverts by itself unless you press Keep in time
    "canaries": [],                     # [{"name": "Fake AWS key", "where": "host", "path": "/root/.aws/credentials"}]
    "decoy_id": "120",               # one code, then this many minutes without codes (dangerous actions still ask)
    # v11: services guided fixes may restart: name -> [where, unit]  (where = "host" or a guest id; "docker:NAME" = container)
    "services": {"authelia": ["106", "authelia"], "traefik": ["106", "traefik"], "vm100-firewall": ["100", "vm100-firewall"],
                 "cloudflared": ["host", "cloudflared"], "ntfy": ["100", "docker:ntfy"], "grafana": ["100", "docker:grafana"],
                 "loki": ["100", "docker:loki"], "prometheus": ["100", "docker:prometheus"]},
    "domain": "example.com",
    "public_urls": ["https://alert.example.com/"],
    "exposure_hours": 12,
    "hibp_emails": [],                  # optional, needs /etc/strawhats-runner/hibp.key (paid API)
    "power_price_pence": 25,
    "guided_updates": ["105"],          # PBS: guided procedure only
    "no_stop": ["100", "106"],          # the control centre itself and the front door
    "no_backup": ["105"],               # PBS can't back itself up
    "backup_storage": "pbs-ssd",
    "restore_storage": "local-zfs",
    "drill_ids": [990, 999],
    "lan": "192.168.1.0/24",
    "network_scan_minutes": 15,
    "inventory_seconds": 60,
    "packages_minutes": 10,
    "health": [
        {"name": "Wiki.js", "guest": "103", "url": "https://192.168.1.103/", "codes": [200]},
        {"name": "wiki-push", "guest": "104", "url": "https://192.168.1.104:8443/", "codes": [200, 302, 401, 403]},
        {"name": "Immich", "guest": "102", "url": "http://192.168.1.102:2283/api/server/ping", "codes": [200], "body": "pong"},
        {"name": "Traefik gate", "guest": "106", "url": "https://grafana.lab.example.com/", "resolve": "192.168.1.106", "codes": [302, 303, 401]},
        {"name": "Authelia", "guest": "106", "url": "https://auth.lab.example.com/api/health", "resolve": "192.168.1.106", "codes": [200]},
        {"name": "Grafana", "guest": "100", "url": "http://192.168.1.101:3000/api/health", "codes": [200]},
        {"name": "Loki", "guest": "100", "url": "http://192.168.1.101:3100/loki/api/v1/labels", "codes": [200]},
        {"name": "ntfy", "guest": "100", "url": "http://192.168.1.101:8085/v1/health", "codes": [200]},
        {"name": "PBS", "guest": "105", "url": "https://192.168.1.105:8007/", "codes": [200]},
        {"name": "Proxmox UI", "guest": "host", "url": "https://127.0.0.1:8006/", "codes": [200]}
    ],
    "autopatch": {"time": "05:30", "guests": ["104", "103", "106", "102", "100"], "settle_seconds": 90,
                  "wait_for_backup_minutes": 60},   # don't patch while a vzdump backup is running
    "keep_update_snapshots": 2,      # after a successful update, older sc-upd-* snapshots of that guest are deleted
    "honey_user": "svc-backup-admin",
    "integrity_host": ["/etc/pve/firewall/cluster.fw", "/etc/network/interfaces", "/etc/ssh/sshd_config", "/etc/sudoers",
                       "/etc/crontab", "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/hosts", "/etc/fstab",
                       "/etc/pve/priv/authorized_keys", "/usr/local/sbin/strawhats-runner.py", "/root/fw-deploy.sh"],
    "integrity_guest": ["/etc/ssh/sshd_config", "/etc/sudoers", "/etc/crontab", "/etc/passwd", "/etc/shadow", "/etc/group",
                        "/etc/guest-firewall.nft", "/usr/local/sbin/vm100-firewall.sh", "/etc/traefik/traefik.yml",
                        "/etc/traefik/dynamic/routes.yml", "/etc/authelia/configuration.yml", "/opt/security-command/sec_server.py"],
    "secrets_host": ["/etc/strawhats-runner/totp.secret", "/etc/strawhats-runner/runner.token", "/etc/cloudflared/*", "/root/.cloudflared/*",
                     "/etc/pve/priv/storage/*", "/root/.config/rclone/*"],
    "secrets_guest": {"106": ["/etc/authelia/secrets/*"], "100": ["/etc/security-command/runner.token"]},
    "cloudflare_zone": "b4241372aa18941fdc5b49e9a5a75c49",
    "cloud_minutes": 10,
    # documented in the wiki (Start Here / Network). Trusted on first sight by IP, then pinned to that MAC:
    # if a documented IP later answers from a different MAC, it shows as UNKNOWN ("MAC changed").
    "known_ips": {"192.168.1.1": "ISP router", "192.168.1.31": "Mac (Wi-Fi)", "192.168.1.38": "Desktop PC",
                  "192.168.1.60": "EdgeRouter X (WAN)", "192.168.1.77": "Apple TV",
                  "192.168.1.100": "Proxmox host", "192.168.1.101": "VM 100 monitoring", "192.168.1.102": "VM 102 Immich",
                  "192.168.1.103": "LXC 103 Wiki.js", "192.168.1.104": "LXC 104 docs-automation",
                  "192.168.1.105": "VM 105 PBS", "192.168.1.106": "LXC 106 edge"},
}
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.+:~-]{0,80}$")
SNAP_RE = re.compile(r"^sc-[a-z0-9-]{1,40}$")
MAC_RE = re.compile(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$")
ID_RE = re.compile(r"^[0-9]{3,4}$")


def load_json(p, default):
    try:
        return json.load(open(p))
    except Exception:
        return default


_FILE_CONF = load_json(CONF_FILE, {})
CONF = dict(DEFAULT_CONF, **_FILE_CONF)
CONF["modes"] = dict(DEFAULT_CONF["modes"], **_FILE_CONF.get("modes", {}))     # new modules get their defaults
CONF["modes"] = dict(DEFAULT_CONF["modes"], **load_json(CONF_FILE, {}).get("modes", {}))
RSTATE = load_json(STATE_FILE, {"last_totp_step": 0, "fails": [], "locked_until": 0, "known_devices": {}})


RSTATE_LOCK = threading.Lock()


def save_rstate():
    with RSTATE_LOCK:                       # jobs and the background sweep both write state
        for _ in range(3):
            try: text = json.dumps(RSTATE); break
            except RuntimeError: time.sleep(0.05)       # dict changed mid-dump: try again
        tmp = STATE_FILE + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(text)
        os.replace(tmp, STATE_FILE)


# ------------------------------------------------------------------ TOTP (RFC 6238), stdlib only
def totp_at(secret_b32, step):
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def check_code(code):
    """True if the code is valid, unused and we're not locked. Records failures."""
    now = time.time()
    if now < RSTATE.get("locked_until", 0):
        return False, "actions locked after repeated wrong codes"
    if not os.path.exists(TOTP_FILE):
        return False, "runner not set up (no code secret)"
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
        ok, why = False, "code must be 6 digits"
    else:
        secret = open(TOTP_FILE).read().strip()
        cur = int(now // 30)
        ok, why = False, "wrong code"
        for step in (cur - 1, cur, cur + 1):
            if hmac.compare_digest(totp_at(secret, step), code):
                if step <= RSTATE.get("last_totp_step", 0):
                    ok, why = False, "code already used"
                else:
                    RSTATE["last_totp_step"] = step
                    ok, why = True, "ok"
                break
    if not ok:
        RSTATE["fails"] = [t for t in RSTATE.get("fails", []) if now - t < 900] + [now]
        if len(RSTATE["fails"]) >= 5:
            RSTATE["locked_until"] = now + 1800
            RSTATE["fails"] = []
            why += " · LOCKED for 30 minutes"
    else:
        RSTATE["fails"] = []
    save_rstate()
    return ok, why


# ------------------------------------------------------------------ talking to the page
TOKEN = ""


def api(path, payload=None, timeout=20):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(CONF["server"] + path, data=data, method="POST" if data else "GET",
                                 headers={"X-Runner-Token": TOKEN, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


# ------------------------------------------------------------------ command execution
class Log:
    def __init__(self, job):
        self.job, self.lines, self.last = job, [], 0

    def __call__(self, line):
        for l in str(line).rstrip().splitlines() or [""]:
            self.lines.append(time.strftime("%H:%M:%S ") + l[:400])
        del self.lines[:-400]
        if time.time() - self.last > 2:
            self.flush("running")

    def flush(self, status, result=None):
        self.last = time.time()
        final = status in ("done", "failed", "rejected")
        for attempt in range(30 if final else 1):     # the page may be restarting (e.g. VM 100 updating itself)
            try:
                api("/api/runner/result", {"id": self.job["id"], "status": status, "log": self.lines[-400:], "result": result})
                return
            except Exception:
                if final: time.sleep(10)


def run(args, log=None, timeout=3600, check=True):
    """Run an argument list (no shell). Returns stdout."""
    if log: log("$ " + " ".join(args))
    if FAKE:
        out = fake(args)
        if log and out.strip(): log(out)
        return out
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    out = (p.stdout or "") + (p.stderr or "")
    if log and out.strip(): log(out[-6000:])
    if check and p.returncode != 0:
        raise RuntimeError(f"{args[0]} exited {p.returncode}")
    return p.stdout or ""


def guests():
    """{id: {"type": qemu|lxc, "name":, "running": bool}} straight from Proxmox."""
    g = {}
    for line in run(["pct", "list"]).splitlines()[1:]:
        f = line.split()
        if f: g[f[0]] = {"type": "lxc", "running": f[1] == "running", "name": f[-1]}
    for line in run(["qm", "list"]).splitlines()[1:]:
        f = line.split()
        if f: g[f[0]] = {"type": "qemu", "running": f[2] == "running", "name": f[1]}
    return g


def in_guest(gid, typ, script, log=None, timeout=1800):
    """Run a FIXED script inside a guest (script never contains browser input except validated names)."""
    if typ == "lxc":
        return run(["pct", "exec", gid, "--", "sh", "-c", script], log, timeout)
    out = run(["qm", "guest", "exec", gid, "--timeout", str(timeout), "--", "sh", "-c", script], None, timeout + 30)
    try:
        d = json.loads(out) if not FAKE else {"out-data": out, "exitcode": 0}
    except Exception:
        d = {"out-data": out, "exitcode": 1}
    text = (d.get("out-data") or "") + (d.get("err-data") or "")
    if log:
        log("$ (in guest %s) %s" % (gid, script[:200]))
        if text.strip(): log(text[-6000:])
    if d.get("exitcode", 0) != 0:
        raise RuntimeError(f"command in guest {gid} exited {d.get('exitcode')}")
    return d.get("out-data") or ""


def zvols(gid):
    """ZFS datasets of a VM's own disks (for VMs Proxmox can't snapshot: passthrough)."""
    ds = []
    for line in run(["qm", "config", gid]).splitlines():
        m = re.match(r"^(scsi|sata|virtio|ide)\d+: ([^,]+)", line)
        if m and ":" in m.group(2) and not m.group(2).startswith("none") and "media=cdrom" not in line:
            path = run(["pvesm", "path", m.group(2)]).strip()
            if path.startswith("/dev/zvol/"):
                ds.append(path[len("/dev/zvol/"):])
    return ds


def has_passthrough(gid):
    return any(re.match(r"^(scsi|sata|virtio|ide)\d+: /dev/", l) for l in run(["qm", "config", gid]).splitlines())


# ------------------------------------------------------------------ inventory (read-only)
APT_SIM = 'apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep "^Inst" | head -300'


def parse_inst(text):
    pk = []
    for l in text.splitlines():
        m = re.match(r"^Inst (\S+) (?:\[(\S+)\] )?\((\S+) (.*?)\)", l)
        if m and NAME_RE.match(m.group(1)):
            pk.append({"name": m.group(1), "old": m.group(2) or "", "new": m.group(3),
                       "security": "security" in m.group(4).lower()})
    return pk


def snapshots(gid, g):
    out = []
    try:
        if g["type"] == "lxc":
            txt = run(["pct", "listsnapshot", gid])
        elif has_passthrough(gid):
            names = {}
            for ds in zvols(gid):
                for l in run(["zfs", "list", "-H", "-t", "snapshot", "-o", "name,creation", "-p", ds]).splitlines():
                    n, c = l.split("\t")
                    names.setdefault(n.split("@")[1], int(c))
            return [{"name": n, "time": t, "via": "zfs"} for n, t in sorted(names.items(), key=lambda x: x[1])]
        else:
            txt = run(["qm", "listsnapshot", gid])
        for l in txt.splitlines():
            m = re.search(r"`-> (\S+)\s+(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)?", l)
            if m and m.group(1) != "current":
                t = time.mktime(time.strptime(m.group(2), "%Y-%m-%d %H:%M:%S")) if m.group(2) else 0
                out.append({"name": m.group(1), "time": t, "via": "pve"})
    except Exception:
        pass
    return out


def backups():
    b = {}
    try:
        for l in run(["pvesm", "list", CONF["backup_storage"]]).splitlines()[1:]:
            f = l.split()
            if len(f) >= 5 and f[2] == "backup":
                vmid = f[-1]
                m = re.search(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)", f[0])
                t = calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%SZ")) if m else 0
                b.setdefault(vmid, []).append({"volid": f[0], "time": t, "size": int(f[3]) if f[3].isdigit() else 0})
    except Exception:
        pass
    for v in b.values():
        v.sort(key=lambda x: x["time"])
    return b


NET = {"devices": [], "time": 0}
PKGS = {"data": {}, "time": 0}
LYNIS = {"index": None, "warnings": [], "time": 0}


def network_scan(log=None):
    xml = run(["nmap", "-sn", "-T4", "-oX", "-", CONF["lan"]], log, timeout=300)
    devs = []
    try:
        root = ET.fromstring(xml)
        for h in root.findall("host"):
            if h.find("status").get("state") != "up": continue
            ip = mac = vendor = ""
            for a in h.findall("address"):
                if a.get("addrtype") == "ipv4": ip = a.get("addr")
                if a.get("addrtype") == "mac": mac, vendor = a.get("addr", "").upper(), a.get("vendor", "")
            hn = h.find("hostnames/hostname")
            devs.append({"ip": ip, "mac": mac, "vendor": vendor, "host": hn.get("name") if hn is not None else ""})
    except Exception as e:
        if log: log(f"parse error {e}")
    known = RSTATE.setdefault("known_devices", {})
    pins = RSTATE.setdefault("ip_macs", {})
    learned = False
    for d in devs:
        doc = CONF.get("known_ips", {}).get(d["ip"])
        if doc and d["mac"] and d["mac"] not in known:
            if d["ip"] not in pins:                       # first sight of a documented device: trust and pin it
                pins[d["ip"]] = d["mac"]; known[d["mac"]] = doc; learned = True
        d["known"] = d["mac"] in known or not d["mac"]     # no MAC = this host itself
        d["label"] = known.get(d["mac"], "") or ("Proxmox host" if not d["mac"] else "")
        if doc and d["mac"] and pins.get(d["ip"]) not in (None, d["mac"]):
            d["known"] = False; d["label"] = f"{doc}? MAC changed (was {pins[d['ip']]})"
    if learned: save_rstate()
    NET.update(devices=sorted(devs, key=lambda d: [int(x) for x in d["ip"].split(".")]), time=time.time())


def lynis_scan(log=None):
    if not shutil.which("lynis") and not FAKE:
        LYNIS.update(index=None, warnings=["lynis not installed: apt install lynis"], time=time.time()); return
    run(["lynis", "audit", "system", "--quick", "--no-colour", "--cronjob"], log, timeout=900, check=False)
    rep = "/var/log/lynis-report.dat" if not FAKE else None
    idx, warns, sugg = None, [], []
    txt = open(rep).read() if rep and os.path.exists(rep) else ("hardening_index=64\nwarning[]=SSH-7408|example|\nsuggestion[]=PKGS-7370|Install debsums|\n" if FAKE else "")
    for l in txt.splitlines():
        if l.startswith("hardening_index="): idx = int(l.split("=")[1])
        if l.startswith("warning[]="): warns.append(l.split("=", 1)[1].split("|")[0:2])
        if l.startswith("suggestion[]="): sugg.append(l.split("=", 1)[1].split("|")[0:2])
    LYNIS.update(index=idx, warnings=warns[:30], suggestions=sugg[:40], time=time.time())


def collect_packages(gs):
    data = {}
    for gid, g in gs.items():
        if not g["running"]: continue
        try:
            data[gid] = parse_inst(in_guest(gid, g["type"], APT_SIM, timeout=120))
        except Exception:
            data[gid] = None
    try:
        data["host"] = parse_inst(run(["sh", "-c", APT_SIM]))
    except Exception:
        data["host"] = None
    PKGS.update(data=data, time=time.time())


# ------------------------------------------------------------------ health checks (does each app really work)
HEALTH = {"checks": [], "time": 0}


def check_one(c):
    args = ["curl", "-sk", "-o", "-", "-w", "\n%{http_code}", "--max-time", "8"]
    if c.get("resolve"):
        host = re.match(r"https?://([^/:]+)", c["url"]).group(1)
        port = "443" if c["url"].startswith("https") else "80"
        args += ["--resolve", f"{host}:{port}:{c['resolve']}"]
    args.append(c["url"])
    t0 = time.time()
    try:
        out = run(args, timeout=12, check=False) if not FAKE else ("pong\n200" if "ping" in c["url"] else ("\n302" if 302 in c.get("codes", []) else "\n200"))
        body, _, code = out.rpartition("\n")
        code = int(code) if code.strip().isdigit() else 0
        ok = code in c.get("codes", [200]) and (c.get("body", "") in body)
    except Exception:
        code, ok = 0, False
    return {"name": c["name"], "guest": c["guest"], "ok": ok, "code": code, "ms": int((time.time() - t0) * 1000), "time": time.time()}


def health_checks(guest=None):
    res = [check_one(c) for c in CONF["health"] if guest is None or c["guest"] == guest]
    if guest is None:
        HEALTH.update(checks=res, time=time.time())
    return res


# ------------------------------------------------------------------ integrity (config change detection), ssh keys, secrets age
INTEG = {"files": {}, "changes": [], "time": 0}
KEYS = {"keys": [], "time": 0}
SECRETS = {"files": [], "time": 0}


def hash_script(paths):
    # fixed list from the host config; quoted for the guest shell
    q = " ".join("'" + p.replace("'", "") + "'" for p in paths)
    return f"for f in {q}; do [ -f \"$f\" ] && sha256sum \"$f\"; done 2>/dev/null; true"


def collect_integrity(gs):
    cur = {}
    if FAKE:
        cur = {"host:/etc/ssh/sshd_config": "a1", "host:/etc/passwd": "b2", "106:/etc/traefik/dynamic/routes.yml": "c3" + ("x" if os.path.exists("/tmp/fake-drift") else "")}
    else:
        for l in run(["sh", "-c", hash_script(CONF["integrity_host"])], check=False).splitlines():
            h, _, f = l.partition("  ")
            if f: cur["host:" + f] = h
        for gid, g in gs.items():
            if not g["running"]: continue
            try:
                for l in in_guest(gid, g["type"], hash_script(CONF["integrity_guest"]), timeout=60).splitlines():
                    h, _, f = l.partition("  ")
                    if f: cur[f"{gid}:{f}"] = h
            except Exception:
                pass
    base = RSTATE.setdefault("baseline", {})
    if not base:
        RSTATE["baseline"] = dict(cur); save_rstate(); base = RSTATE["baseline"]
    # first v11 run: keep text copies of unchanged watched files so later changes can be shown as diffs
    if not RSTATE.get("copies_v11"):
        for k_, h_ in cur.items():
            if base.get(k_) == h_ and read_copy(k_, h_) is None:
                try: keep_copy(k_, h_, file_text(k_))
                except Exception: pass
        RSTATE["copies_v11"] = time.time()
    seen = RSTATE.setdefault("change_seen", {})
    changes = []
    for k in sorted(set(cur) | set(base)):
        if cur.get(k) != base.get(k):
            seen.setdefault(k, time.time())
            ch = {"key": k, "what": "changed" if k in cur and k in base else ("new" if k in cur else "gone"), "since": seen[k]}
            prev = next((c for c in INTEG["changes"] if c["key"] == k and c.get("h") == cur.get(k)), None)
            try: ch["diff"] = prev["diff"] if prev and "diff" in prev else make_diff(k, base.get(k), cur.get(k))
            except Exception as e: ch["diff"] = {"hidden": "diff failed: " + _clean_err(e)[:80]}
            ch["h"] = cur.get(k)
            changes.append(ch)
        else:
            seen.pop(k, None)
    save_rstate()
    INTEG.update(files=cur, changes=changes, time=time.time())


# v11: readable diffs for config changes. Text copies live on the host only (root, 600), secrets never leave it.
import difflib
COPIES = os.path.join(ETC, "baseline-files")
NO_DIFF = re.compile(r"(shadow|gshadow|/priv/|\.secret$|\.token$|\.key$|secrets/|/\.cloudflared/|rclone)")
REDACT = re.compile(r"(?i)((?:secret|password|passwd|token|api[_-]?key|private[_-]?key|encryption_key|jwt)[^:=\n]{0,30}[:=]\s*)(\S.*)")


def file_text(key):
    where, _, path = key.partition(":")
    if NO_DIFF.search(path): return None
    if FAKE:
        return "entryPoints:\n  web:\n    address: :80\n" + ("  websecure:\n    address: :443\n" if os.path.exists("/tmp/fake-drift") else "")
    script = f"f='{path}'; [ -f \"$f\" ] && [ $(wc -c < \"$f\") -le 65536 ] && grep -Iq . \"$f\" && cat \"$f\""
    if where == "host":
        return run(["sh", "-c", script], check=False)
    gs = guests()
    if where not in gs or not gs[where]["running"]: return None
    try: return in_guest(where, gs[where]["type"], script, timeout=30)
    except Exception: return None


def copy_path(key, h):
    return os.path.join(COPIES, hashlib.sha256((key + ":" + h).encode()).hexdigest())


def keep_copy(key, h, text):
    if text is None: return
    os.makedirs(COPIES, mode=0o700, exist_ok=True)
    with open(os.open(copy_path(key, h), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f: f.write(text)


def read_copy(key, h):
    try: return open(copy_path(key, h)).read() if h else ""
    except Exception: return None


def make_diff(key, old_h, new_h):
    where, _, path = key.partition(":")
    if NO_DIFF.search(path): return {"hidden": "secret file: contents are never shown, compare it on the machine"}
    new_t = file_text(key) if new_h else ""
    if new_t is None: return {"hidden": "binary, too large or unreadable"}
    old_t = read_copy(key, old_h)
    if old_t is None: return {"hidden": "no earlier copy yet (copies start with v11): this change can't be shown line by line"}
    keep_copy(key, new_h, new_t)
    lines = list(difflib.unified_diff(old_t.splitlines(), new_t.splitlines(), "before", "now", n=2, lineterm=""))[2:]
    lines = [REDACT.sub(lambda m: m.group(1) + "••• hidden", l) for l in lines][:400]
    return {"lines": lines, "added": sum(1 for l in lines if l.startswith("+")), "removed": sum(1 for l in lines if l.startswith("-"))}


def fingerprint(line):
    f = line.split()
    for i, part in enumerate(f):
        if part.startswith(("ssh-", "ecdsa-", "sk-")) and i + 1 < len(f):
            try:
                blob = base64.b64decode(f[i + 1])
                fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
                return part, fp, " ".join(f[i + 2:])[:60]
            except Exception:
                return None
    return None


# ------------------------------------------------------------------ batch 2: Cloudflare edge + Tailscale API (read-only)
CLOUD = {"cf": {"error": "not collected yet"}, "ts": {"error": "not collected yet"}, "time": 0}


def _secret(name):
    p = os.path.join(ETC, name)
    return open(p).read().strip() if os.path.exists(p) else ""


def _http_json(url, data=None, headers=None, form=None, timeout=20):
    """Secrets only ever travel in headers/body, never on a command line."""
    body = None
    h = dict(headers or {})
    if form is not None:
        body = urllib.parse.urlencode(form).encode(); h["Content-Type"] = "application/x-www-form-urlencoded"
    elif data is not None:
        body = json.dumps(data).encode(); h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=h)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def _clean_err(e):
    t = str(e)
    for name in ("cf.token", "ts-oauth.secret", "cf-block.token", "abuseipdb.key", "hibp.key"):
        v = _secret(name)
        if v and len(v) >= 8: t = t.replace(v, "***")
    return t[:200]


def collect_cloudflare():
    tok = _secret("cf.token")
    if not tok: return {"error": "no token (/etc/strawhats-runner/cf.token)"}
    if FAKE:
        demo = [("185.220.101.34", "DE", "/wp-login.php", 14, 3), ("203.0.113.9", "NL", "/.env", 6, 7), ("45.148.10.2", "US", "/admin", 4, 11),
                ("218.92.0.12", "CN", "/cgi-bin/luci", 3, 2), ("91.240.118.7", "RU", "/phpmyadmin/", 2, 19), ("177.54.3.80", "BR", "/xmlrpc.php", 1, 15)]
        if os.environ.get("SC_FAKE_PATH"): demo.append(("198.51.100.7", "US", os.environ["SC_FAKE_PATH"], 2, 5))   # attack tests
        base = time.time() - 23 * 3600
        evs = [{"t": base + ((hr + 22) % 23) * 3600 + i * 97 + (k * 13), "action": "block", "source": "waf", "ip": ip, "country": cc,
                "host": "alert.example.com", "path": pth} for k, (ip, cc, pth, n, hr) in enumerate(demo) for i in range(n)]
        evs = [e for e in evs if e["t"] < time.time()] or evs[:3]
        return {"time": time.time(), "requests": 1840, "threats": len(evs), "hours": [0] * 20 + [3, 18, 12, 2],
                "events": sorted(evs, key=lambda e: -e["t"])[:50], "countries": {}}
    now = time.time()
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 86400))
    q = """query($z:String!,$s:Time!){viewer{zones(filter:{zoneTag:$z}){
 fw: firewallEventsAdaptive(limit:50, filter:{datetime_geq:$s}, orderBy:[datetime_DESC]){datetime action source clientIP clientCountryName clientRequestHTTPHost clientRequestPath}
 http: httpRequests1hGroups(limit:48, filter:{datetime_geq:$s}, orderBy:[datetime_ASC]){dimensions{datetime} sum{requests threats}}}}}"""
    d = _http_json("https://api.cloudflare.com/client/v4/graphql",
                   data={"query": q, "variables": {"z": CONF["cloudflare_zone"], "s": since}},
                   headers={"Authorization": "Bearer " + tok})
    if d.get("errors"): return {"error": "; ".join(str(e.get("message")) for e in d["errors"])[:200]}
    zs = ((d.get("data") or {}).get("viewer") or {}).get("zones") or []
    z = zs[0] if zs else {}
    hours = [0] * 24
    req = thr = 0
    for g in z.get("http") or []:
        r, t = g["sum"]["requests"], g["sum"]["threats"]; req += r; thr += t
        try:
            ts = calendar.timegm(time.strptime(g["dimensions"]["datetime"][:19], "%Y-%m-%dT%H:%M:%S"))
            i = 23 - int((now - ts) // 3600)
            if 0 <= i < 24: hours[i] += r
        except Exception: pass
    evs, countries = [], {}
    for e in z.get("fw") or []:
        try: ts = calendar.timegm(time.strptime(e["datetime"][:19], "%Y-%m-%dT%H:%M:%S"))
        except Exception: ts = now
        evs.append({"t": ts, "action": e.get("action", ""), "source": e.get("source", ""), "ip": e.get("clientIP", ""),
                    "country": e.get("clientCountryName", ""), "host": e.get("clientRequestHTTPHost", ""),
                    "path": (e.get("clientRequestPath") or "")[:80]})
        c = e.get("clientCountryName") or "?"; countries[c] = countries.get(c, 0) + 1
    return {"time": now, "requests": req, "threats": thr, "hours": hours, "events": evs, "countries": countries}


def collect_tailscale():
    cid, sec = _secret("ts-oauth.id"), _secret("ts-oauth.secret")
    if not (cid and sec): return {"error": "no OAuth client (/etc/strawhats-runner/ts-oauth.id + .secret)"}
    if FAKE:
        return {"time": time.time(), "devices": [{"id": "1", "name": "strawhats", "ip": "100.64.0.1", "os": "linux", "online": True,
                 "last_seen": time.time(), "expires": None, "key_expiry_disabled": True, "update": False, "authorized": True,
                 "client_version": "1.90.0", "tags": [], "user": "me"}]}
    at = _http_json("https://api.tailscale.com/api/v2/oauth/token", form={"client_id": cid, "client_secret": sec}).get("access_token")
    if not at: return {"error": "token exchange failed"}
    d = _http_json("https://api.tailscale.com/api/v2/tailnet/-/devices?fields=all", headers={"Authorization": "Bearer " + at})
    def ts(v):
        if not v or v.startswith("0001"): return None
        try: return calendar.timegm(time.strptime(v[:19], "%Y-%m-%dT%H:%M:%S"))
        except Exception: return None
    out = []
    for x in d.get("devices", []):
        ls = ts(x.get("lastSeen"))
        out.append({"id": x.get("nodeId") or x.get("id"), "name": (x.get("name") or "").split(".")[0] or x.get("hostname", ""),
                    "ip": next((a for a in x.get("addresses", []) if "." in a), ""), "os": x.get("os", ""),
                    "online": bool(x.get("connectedToControl")) or (ls is not None and time.time() - ls < 300),
                    "last_seen": ls, "expires": ts(x.get("expires")), "key_expiry_disabled": bool(x.get("keyExpiryDisabled")),
                    "update": bool(x.get("updateAvailable")), "authorized": bool(x.get("authorized", True)),
                    "client_version": (x.get("clientVersion") or "").split("-")[0], "tags": x.get("tags") or [],
                    "user": x.get("user", "")})
    return {"time": time.time(), "devices": out}


def collect_cloud():
    CLOUD["time"] = time.time()
    for k, fn in (("cf", collect_cloudflare), ("ts", collect_tailscale)):
        try: CLOUD[k] = fn()
        except Exception as e: CLOUD[k] = {"error": _clean_err(e), "time": time.time()}


# ------------------------------------------------------------------ v12: WebAuthn (passkeys), stdlib only

import base64, hashlib, json, struct

# ---------------------------------------------------------------- CBOR (the subset WebAuthn uses)
def cbor_decode(b, i=0):
    ib = b[i]; mt, ai = ib >> 5, ib & 31; i += 1
    if ai < 24: val = ai
    elif ai == 24: val = b[i]; i += 1
    elif ai == 25: val = struct.unpack(">H", b[i:i + 2])[0]; i += 2
    elif ai == 26: val = struct.unpack(">I", b[i:i + 4])[0]; i += 4
    elif ai == 27: val = struct.unpack(">Q", b[i:i + 8])[0]; i += 8
    else: raise ValueError("cbor: indefinite lengths not supported")
    if mt == 0: return val, i
    if mt == 1: return -1 - val, i
    if mt == 2: return b[i:i + val], i + val
    if mt == 3: return b[i:i + val].decode(), i + val
    if mt == 4:
        out = []
        for _ in range(val):
            v, i = cbor_decode(b, i); out.append(v)
        return out, i
    if mt == 5:
        out = {}
        for _ in range(val):
            k, i = cbor_decode(b, i); v, i = cbor_decode(b, i); out[k] = v
        return out, i
    if mt == 7:
        return {20: False, 21: True, 22: None}.get(ai), i
    raise ValueError("cbor: unsupported type")


def b64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64u_enc(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


# ---------------------------------------------------------------- P-256 ECDSA verify
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def _add(p, q):
    if p is None: return q
    if q is None: return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0: return None
    if p == q: l = (3 * p[0] * p[0] + A) * pow(2 * p[1], -1, P) % P
    else: l = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (l * l - p[0] - q[0]) % P
    return x, (l * (p[0] - x) - p[1]) % P


def _mul(k, p):
    r = None
    while k:
        if k & 1: r = _add(r, p)
        p = _add(p, p); k >>= 1
    return r


def _on_curve(q):
    return (q[1] * q[1] - (q[0] ** 3 + A * q[0] + B)) % P == 0


def der_sig(sig):
    """ECDSA signature from WebAuthn is DER: SEQUENCE { INTEGER r, INTEGER s }."""
    if sig[0] != 0x30: raise ValueError("bad signature")
    i = 2 if sig[1] < 0x80 else 2 + (sig[1] & 0x7f)
    out = []
    for _ in range(2):
        if sig[i] != 0x02: raise ValueError("bad signature")
        ln = sig[i + 1]; out.append(int.from_bytes(sig[i + 2:i + 2 + ln], "big")); i += 2 + ln
    return out


def ecdsa_verify(x, y, msg, sig):
    q = (x, y)
    if not (0 < x < P and 0 < y < P and _on_curve(q)): return False
    r, s = der_sig(sig)
    if not (0 < r < N and 0 < s < N): return False
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    w = pow(s, -1, N)
    pt = _add(_mul(e * w % N, G), _mul(r * w % N, q))
    return pt is not None and pt[0] % N == r


# ---------------------------------------------------------------- RSA PKCS#1 v1.5 SHA-256 verify
DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")


def rsa_verify(n, e, msg, sig):
    k = (n.bit_length() + 7) // 8
    if len(sig) != k: return False
    m = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
    want = b"\x00\x01" + b"\xff" * (k - 3 - len(DIGESTINFO) - 32) + b"\x00" + DIGESTINFO + hashlib.sha256(msg).digest()
    return m == want


# ---------------------------------------------------------------- registration and assertion
def parse_auth_data(ad):
    out = {"rp_id_hash": ad[:32], "flags": ad[32], "sign_count": struct.unpack(">I", ad[33:37])[0]}
    if ad[32] & 0x40:                                  # attested credential data present
        cl = struct.unpack(">H", ad[53:55])[0]
        out["cred_id"] = ad[55:55 + cl]
        out["cose"], _ = cbor_decode(ad, 55 + cl)
    return out


def check_client(cd_b64, typ, challenge, origin):
    cd_raw = b64u(cd_b64)
    cd = json.loads(cd_raw)
    if cd.get("type") != typ: raise ValueError("wrong ceremony type")
    if cd.get("challenge") != challenge: raise ValueError("challenge does not match")
    if cd.get("origin") != origin: raise ValueError(f"wrong origin {cd.get('origin')!r}")
    return cd_raw


def register(att_b64, cd_b64, challenge, origin, rp_id):
    """Returns the stored credential: {id, alg, key}. Attestation is not checked ('none'), as for passkeys."""
    check_client(cd_b64, "webauthn.create", challenge, origin)
    att, _ = cbor_decode(b64u(att_b64))
    ad = parse_auth_data(att["authData"])
    if ad["rp_id_hash"] != hashlib.sha256(rp_id.encode()).digest(): raise ValueError("wrong site")
    if not ad["flags"] & 0x01: raise ValueError("user not present")
    if not ad["flags"] & 0x04: raise ValueError("user not verified (Face ID / Touch ID / PIN needed)")
    k = ad["cose"]
    if k.get(3) == -7 and k.get(1) == 2 and k.get(-1) == 1:
        key = {"x": int.from_bytes(k[-2], "big"), "y": int.from_bytes(k[-3], "big")}
        if not _on_curve((key["x"], key["y"])): raise ValueError("bad key")
        alg = "ES256"
    elif k.get(3) == -257 and k.get(1) == 3:
        key = {"n": int.from_bytes(k[-1], "big"), "e": int.from_bytes(k[-2], "big")}
        if key["n"].bit_length() < 2048: raise ValueError("RSA key too short")
        alg = "RS256"
    else:
        raise ValueError("unsupported key type (need ES256 or RS256)")
    return {"id": b64u_enc(ad["cred_id"]), "alg": alg, "key": {k_: str(v) for k_, v in key.items()}, "sign_count": ad["sign_count"]}


def verify_assertion(cred, ad_b64, cd_b64, sig_b64, challenge, origin, rp_id):
    """True or raises. cred is what register() returned."""
    cd_raw = check_client(cd_b64, "webauthn.get", challenge, origin)
    ad_raw = b64u(ad_b64)
    ad = parse_auth_data(ad_raw)
    if ad["rp_id_hash"] != hashlib.sha256(rp_id.encode()).digest(): raise ValueError("wrong site")
    if not ad["flags"] & 0x01: raise ValueError("user not present")
    if not ad["flags"] & 0x04: raise ValueError("user not verified")
    msg = ad_raw + hashlib.sha256(cd_raw).digest()
    sig = b64u(sig_b64)
    k = {a: int(b) for a, b in cred["key"].items()}
    ok = ecdsa_verify(k["x"], k["y"], msg, sig) if cred["alg"] == "ES256" else rsa_verify(k["n"], k["e"], msg, sig)
    if not ok: raise ValueError("signature does not match")
    if ad["sign_count"] and ad["sign_count"] <= cred.get("sign_count", 0):
        raise ValueError("sign counter went backwards: possible cloned key")
    return ad["sign_count"]


# ================================================================== v12: passkeys, lockdown, quarantine, self-healing,
# baselines, network flows, compliance (SSH with auto-revert), attack simulation, canaries, decoy, playbooks
V12 = {"flows": {}, "baselines": {}, "compliance": {}, "redteam": {}, "canaries": {}, "decoy": {}}
V12T = {k: 0 for k in V12}
WEEKLY = ("compliance", "redteam")          # their last run time survives restarts; after an install they wait a week (or press Run)
CHAL = {}                     # one-use passkey challenges issued by THIS host: nonce -> expiry
HEAL_FAILS = {}               # health check name -> consecutive failures


def new_challenges():
    now = time.time()
    for k in [k for k, v in CHAL.items() if v < now]: CHAL.pop(k, None)
    while len([v for v in CHAL.values() if v - now > 100]) < 6:
        CHAL[b64u_enc(secrets.token_bytes(32))] = now + 180
    return sorted(CHAL, key=CHAL.get)[-8:]


def take_challenge(ch):
    exp = CHAL.pop(str(ch), 0)
    if exp < time.time(): raise RuntimeError("challenge unknown or expired: try again")


def wa_origin():
    return CONF.get("webauthn_origin", "https://security.lab.example.com"), CONF.get("webauthn_rp_id", "security.lab.example.com")


def check_passkey(pk):
    if not isinstance(pk, dict): return False, "bad passkey answer"
    creds = {c["id"]: c for c in RSTATE.get("passkeys", [])}
    c = creds.get(str(pk.get("id", "")))
    if not c: return False, "this passkey is not registered here"
    try:
        take_challenge(pk.get("challenge"))
        origin, rp = wa_origin()
        cnt = verify_assertion(c, str(pk.get("ad", "")), str(pk.get("cd", "")), str(pk.get("sig", "")), pk.get("challenge"), origin, rp)
        c["sign_count"] = cnt; c["last_used"] = time.time(); save_rstate()
        return True, "ok"
    except Exception as e:
        return False, "passkey refused: " + str(e)[:120]


def job_passkey_register(p, log, live):
    take_challenge(p.get("challenge"))
    origin, rp = wa_origin()
    cred = register(str(p.get("att", "")), str(p.get("cd", "")), p.get("challenge"), origin, rp)
    cred.update(name=re.sub(r"[^A-Za-z0-9 ._'-]", "", str(p.get("name", "passkey")))[:40] or "passkey", added=time.time())
    keys = RSTATE.setdefault("passkeys", [])
    if any(k["id"] == cred["id"] for k in keys): raise RuntimeError("this passkey is already registered")
    if len(keys) >= 10: raise RuntimeError("10 passkeys is the limit: remove one first")
    log(f"passkey '{cred['name']}' registered ({cred['alg']})")
    if live: keys.append(cred); save_rstate()
    return {"name": cred["name"], "alg": cred["alg"]}


# ---------------------------------------------------------------- quarantine (Proxmox firewall on the VM's own NIC)
def fw_path(gid): return f"/etc/pve/firewall/{gid}.fw"


def guest_cfg(gid, typ):
    return run(["pct" if typ == "lxc" else "qm", "config", gid], check=False)


def job_quarantine(p, g, gid, log, live):
    on = bool(p.get("on"))
    if gid in CONF.get("no_quarantine", ["100", "106"]): raise RuntimeError(f"{gid} can't be quarantined: it runs the console or the front door")
    q = RSTATE.setdefault("quarantine", {})
    if on:
        if gid in q: raise RuntimeError("already quarantined")
        cfg = guest_cfg(gid, g["type"]) if not FAKE else "net0: virtio=AA:BB,bridge=vmbr0,firewall=1"
        if not re.search(r"^net\d+:.*firewall=1", cfg, re.M):
            raise RuntimeError("its network card has the Proxmox firewall switched off (Hardware → Network → Firewall ☑), so it can't be cut from here")
        cl = "" if FAKE else (open("/etc/pve/firewall/cluster.fw").read() if os.path.exists("/etc/pve/firewall/cluster.fw") else "")
        if not FAKE and not re.search(r"^enable:\s*1", cl, re.M): raise RuntimeError("the datacenter firewall is off, so a VM firewall would do nothing")
        name = "sc-quarantine-" + stamp().split("-")[1]
        log(f"snapshot {name} first" + ("" if live else " (DRY RUN)"))
        if live:
            try: snapshot_create(gid, g, name, log)
            except Exception as e: log(f"snapshot failed ({e}); quarantining anyway")
            prev = open(fw_path(gid)).read() if os.path.exists(fw_path(gid)) and not FAKE else None
            body = f"[OPTIONS]\nenable: 1\npolicy_in: DROP\npolicy_out: DROP\n# quarantined by Security Command {time.strftime('%Y-%m-%d %H:%M')}\n"
            if not FAKE:
                with open(fw_path(gid), "w") as f: f.write(body)
            q[gid] = {"t": time.time(), "prev": prev, "snapshot": name, "why": str(p.get("why", ""))[:120]}; save_rstate()
        log(f"guest {gid}: every connection in and out is now dropped by the Proxmox firewall (it keeps running)")
        return {"quarantined": gid}
    if gid not in q: raise RuntimeError("not quarantined")
    if live:
        prev = q[gid].get("prev")
        if not FAKE:
            if prev is None:
                try: os.remove(fw_path(gid))
                except FileNotFoundError: pass
            else:
                with open(fw_path(gid), "w") as f: f.write(prev)
        q.pop(gid); save_rstate()
    log(f"guest {gid} released: its previous firewall settings are back")
    return {"released": gid}


# ---------------------------------------------------------------- self-healing (restart only, 2 tries an hour)
HEAL_DEFAULT = {"Authelia": ["authelia", True], "Traefik gate": ["traefik", True], "ntfy": ["ntfy", False], "Grafana": ["grafana", False], "Loki": ["loki", False]}


def heal_cfg():
    out = {k: list(v) for k, v in HEAL_DEFAULT.items()}
    for k, on in (RSTATE.get("heal_on") or {}).items():
        if k in out: out[k][1] = bool(on)
    return out


def self_heal(checks):
    if CONF["modes"].get("fixes") != "live" or RSTATE.get("lockdown") or time.time() < float(RSTATE.get("maint_until", 0)): return
    cfg, logbook = heal_cfg(), RSTATE.setdefault("heal_log", [])
    for c in checks:
        HEAL_FAILS[c["name"]] = 0 if c["ok"] else HEAL_FAILS.get(c["name"], 0) + 1
        if c["name"] not in cfg or not cfg[c["name"]][1] or HEAL_FAILS[c["name"]] < 2: continue
        recent = [x for x in logbook if x["check"] == c["name"] and time.time() - x["t"] < 3600]
        if len(recent) >= 2:
            if not any(x.get("gave_up") for x in recent):
                logbook.append({"t": time.time(), "check": c["name"], "gave_up": True, "result": "still down after 2 restarts: needs you"}); save_rstate()
            continue
        t0, res = time.time(), {}
        try:
            res = svc_restart(cfg[c["name"]][0], None)
            time.sleep(8)
            ok = all(x["ok"] for x in health_checks() if x["name"] == c["name"])
            result = f"restarted {cfg[c['name']][0]} · {'back' if ok else 'STILL DOWN'} in {int(time.time() - t0)} s"
        except Exception as e:
            ok, result = False, "restart failed: " + _clean_err(e)[:100]
        logbook.append({"t": time.time(), "check": c["name"], "ok": ok, "result": result})
        del logbook[:-50]; HEAL_FAILS[c["name"]] = 0; save_rstate()


# ---------------------------------------------------------------- baselines: what is normal for each machine
LEARN_DAYS = 14
BASE_SCRIPT = "ss -Hltn 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -un | sed 's/^/P /'; ps -eo comm= 2>/dev/null | sort -u | sed 's/^/C /'"


def collect_baselines(gs):
    bl = RSTATE.setdefault("baselines", {})
    srcs = [("host", "host", None)] + [(gid, gid, g) for gid, g in gs.items() if g["running"]]
    for key, gid, g in srcs:
        try:
            if FAKE: txt = "P 22\nP 8006\nC sshd\nC pveproxy\n" + ("C python3\n" if key == "104" and os.path.exists("/tmp/fake-newproc") else "")
            elif key == "host": txt = run(["sh", "-c", BASE_SCRIPT], check=False)
            else: txt = in_guest(gid, g["type"], BASE_SCRIPT, timeout=60)
        except Exception:
            continue
        b = bl.setdefault(key, {"since": time.time(), "items": {}, "new": []})
        learning = time.time() - b["since"] < LEARN_DAYS * 86400
        for l in txt.splitlines():
            kind, _, item = l.partition(" ")
            item = item.strip()[:60]
            if kind not in ("P", "C") or not item or item.isspace(): continue
            k = kind + ":" + item
            if k in b["items"]: continue
            b["items"][k] = time.time()
            if not learning and not any(n["k"] == k for n in b["new"]):
                b["new"].append({"k": k, "t": time.time()})
        del b["new"][:-30]
    save_rstate()
    V12["baselines"] = {k: {"since": v["since"], "learned": time.time() - v["since"] >= LEARN_DAYS * 86400,
                            "ports": sum(1 for x in v["items"] if x.startswith("P:")), "procs": sum(1 for x in v["items"] if x.startswith("C:")),
                            "new": v["new"]} for k, v in bl.items()}
    V12T["baselines"] = time.time()


# ---------------------------------------------------------------- network flows (connection tracking on the host)
def collect_flows():
    if not FAKE and not shutil.which("conntrack"):
        V12["flows"] = {"time": time.time(), "error": "conntrack not installed on the host (apt install conntrack)"}; V12T["flows"] = time.time(); return
    txt = ("tcp 6 431999 ESTABLISHED src=192.168.1.106 dst=192.168.1.102 sport=51000 dport=2283\n"
           "tcp 6 431999 ESTABLISHED src=192.168.1.104 dst=151.101.0.223 sport=40000 dport=443\n"
           "tcp 6 431999 ESTABLISHED src=192.168.1.38 dst=192.168.1.106 sport=6000 dport=443\n") if FAKE else run(["conntrack", "-L", "-o", "extended"], check=False, timeout=30)
    lab = {v: k for k, v in CONF["known_ips"].items()}
    pairs, ext = {}, {}
    for l in txt.splitlines():
        m = re.search(r"src=([0-9.]+) dst=([0-9.]+) .*?dport=(\d+)", l)
        if not m: continue
        s, d, dp = m.groups()
        if not s.startswith("192.168.1.") and not d.startswith("192.168.1."): continue
        key = (s, d, dp)
        pairs[key] = pairs.get(key, 0) + 1
        if s.startswith("192.168.1.") and not d.startswith(("192.168.", "10.", "100.", "127.", "172.")):
            ext[(s, d)] = ext.get((s, d), 0) + 1
    V12["flows"] = {"time": time.time(), "pairs": [{"src": s, "dst": d, "dport": int(p), "n": n, "src_name": CONF["known_ips"].get(s, s), "dst_name": CONF["known_ips"].get(d, d)}
                                                   for (s, d, p), n in sorted(pairs.items(), key=lambda x: -x[1])[:200]],
                    "external": [{"src": s, "dst": d, "n": n, "src_name": CONF["known_ips"].get(s, s)} for (s, d), n in sorted(ext.items(), key=lambda x: -x[1])[:60]],
                    "note": "only connections that pass the host's connection tracking are seen"}
    for e in V12["flows"]["external"][:25]:
        if e["dst"] not in GEO_WANTED: GEO_WANTED.append(e["dst"])
    V12T["flows"] = time.time()


# ---------------------------------------------------------------- compliance: Lynis per machine + safe fixes
SYSCTL_FIX = {"kernel.kptr_restrict": "2", "kernel.dmesg_restrict": "1", "net.ipv4.conf.all.send_redirects": "0",
              "net.ipv4.conf.default.send_redirects": "0", "net.ipv4.conf.all.accept_redirects": "0", "net.ipv4.conf.all.log_martians": "1",
              "fs.protected_fifos": "2", "kernel.unprivileged_bpf_disabled": "1"}
SSH_FIX = {"PasswordAuthentication": "no", "MaxAuthTries": "3", "PermitRootLogin": "no", "X11Forwarding": "no", "AllowAgentForwarding": "no"}
LYNIS_SCRIPT = ("command -v lynis >/dev/null || { echo NOLYNIS; exit 0; }; lynis audit system --quick --no-colour --cronjob >/dev/null 2>&1; "
                "grep -E '^(hardening_index|warning\\[\\]|suggestion\\[\\])=' /var/log/lynis-report.dat 2>/dev/null; "
                "for k in " + " ".join(SYSCTL_FIX) + "; do printf 'SYSCTL %s %s\\n' $k \"$(sysctl -n $k 2>/dev/null)\"; done; "
                "sshd -T 2>/dev/null | grep -iE '^(passwordauthentication|maxauthtries|permitrootlogin|x11forwarding|allowagentforwarding) ' | sed 's/^/SSHD /'")


def parse_lynis(txt):
    out = {"index": None, "warnings": [], "suggestions": [], "sysctl": {}, "sshd": {}, "installed": "NOLYNIS" not in txt}
    for l in txt.splitlines():
        if l.startswith("hardening_index="): out["index"] = int(l.split("=", 1)[1] or 0)
        elif l.startswith("warning[]="): out["warnings"].append(l.split("=", 1)[1].split("|")[:2])
        elif l.startswith("suggestion[]="): out["suggestions"].append(l.split("=", 1)[1].split("|")[:2])
        elif l.startswith("SYSCTL "): f = l.split(); out["sysctl"][f[1]] = f[2] if len(f) > 2 else ""
        elif l.startswith("SSHD "): f = l.split(); out["sshd"][f[1].lower()] = f[2].lower() if len(f) > 2 else ""
    return out


def collect_compliance(gs):
    res = {}
    for gid, g in [("host", None)] + [(k, v) for k, v in gs.items() if v["running"]]:
        try:
            if FAKE:
                txt = ("hardening_index=81\nwarning[]=SSH-7408|password logins allowed\nsuggestion[]=KRNL-6000|kptr_restrict\nSYSCTL kernel.kptr_restrict 0\nSYSCTL kernel.dmesg_restrict 1\n"
                       "SSHD passwordauthentication yes\nSSHD maxauthtries 6\nSSHD permitrootlogin no\nSSHD x11forwarding no\nSSHD allowagentforwarding yes\n")
            elif gid == "host": txt = run(["sh", "-c", LYNIS_SCRIPT], check=False, timeout=900)
            else: txt = in_guest(gid, g["type"], LYNIS_SCRIPT, timeout=900)
            r = parse_lynis(txt)
            r["fixes"] = []
            if gid != "host" and (g or {}).get("type") != "lxc":
                r["fixes"] += [{"kind": "sysctl", "key": k, "want": v, "have": r["sysctl"].get(k)} for k, v in SYSCTL_FIX.items() if r["sysctl"].get(k) not in (None, "", v)]
            if gid != "host":
                r["fixes"] += [{"kind": "ssh", "key": k, "want": v, "have": r["sshd"].get(k.lower())} for k, v in SSH_FIX.items() if r["sshd"].get(k.lower()) not in (None, v.lower())]
            res[gid] = r
        except Exception as e:
            res[gid] = {"error": _clean_err(e)}
    V12["compliance"] = {"time": time.time(), "machines": res, "ssh_pending": RSTATE.get("ssh_pending", {})}
    V12T["compliance"] = time.time()


def job_harden(p, g, gid, log, live):
    kind, key = str(p.get("kind")), str(p.get("key"))
    if gid == "host": raise RuntimeError("the host is never changed from here")
    if kind == "sysctl":
        if key not in SYSCTL_FIX: raise RuntimeError("not an allowed setting")
        if g["type"] == "lxc": raise RuntimeError("containers take kernel settings from the host")
        script = (f"set -e; f=/etc/sysctl.d/90-strawhats.conf; touch $f; grep -v '^{key} *=' $f > $f.new || true; "
                  f"echo '{key} = {SYSCTL_FIX[key]}' >> $f.new; mv $f.new $f; sysctl -q -p $f; sysctl -n {key}")
        log(f"{key} = {SYSCTL_FIX[key]}" + ("" if live else " (DRY RUN)"))
        return {"now": in_guest(gid, g["type"], script, log, timeout=60).strip() if live else None}
    if kind == "ssh":
        if key not in SSH_FIX: raise RuntimeError("not an allowed SSH setting")
        if gid in RSTATE.get("ssh_pending", {}): raise RuntimeError("an SSH change is already waiting for Keep on this machine")
        d = "/etc/ssh/sshd_config.d/90-strawhats.conf"
        script = (f"set -e; test -d /etc/ssh/sshd_config.d || {{ echo 'no sshd_config.d include'; exit 3; }}; "
                  f"grep -qiE '^Include /etc/ssh/sshd_config.d' /etc/ssh/sshd_config || {{ echo 'sshd_config does not include sshd_config.d'; exit 3; }}; "
                  f"touch {d}; cp -p {d} {d}.sc-prev; grep -vi '^{key} ' {d} > {d}.new || true; echo '{key} {SSH_FIX[key]}' >> {d}.new; mv {d}.new {d}; "
                  f"if ! sshd -t; then mv {d}.sc-prev {d}; echo 'config test FAILED: nothing changed'; exit 4; fi; "
                  f"systemctl reload ssh 2>/dev/null || systemctl reload sshd; sleep 2; ss -Hltn | grep -q ':22 ' && echo SSHD-LISTENING")
        log(f"SSH on {gid}: {key} {SSH_FIX[key]} (auto-revert in {CONF.get('ssh_revert_seconds', 120)} s unless you press Keep)" + ("" if live else " (DRY RUN)"))
        if not live: return {}
        out = in_guest(gid, g["type"], script, log, timeout=60)
        if "SSHD-LISTENING" not in out:
            revert_ssh(gid, g, log); raise RuntimeError("SSH did not come back: reverted straight away")
        RSTATE.setdefault("ssh_pending", {})[gid] = {"key": key, "until": time.time() + CONF.get("ssh_revert_seconds", 120)}; save_rstate()
        return {"pending_until": RSTATE["ssh_pending"][gid]["until"]}
    raise RuntimeError("unknown fix")


def revert_ssh(gid, g, log=None):
    d = "/etc/ssh/sshd_config.d/90-strawhats.conf"
    in_guest(gid, g["type"], f"[ -f {d}.sc-prev ] && mv {d}.sc-prev {d}; systemctl reload ssh 2>/dev/null || systemctl reload sshd; echo reverted", log, timeout=60)
    RSTATE.get("ssh_pending", {}).pop(gid, None); save_rstate()


def ssh_watchdog():
    """Runs every few seconds: anything not confirmed with Keep in time goes back by itself."""
    pend = RSTATE.get("ssh_pending", {})
    if not pend: return
    gs = None
    for gid, x in list(pend.items()):
        if time.time() > x["until"]:
            gs = gs or guests()
            try:
                if gid in gs: revert_ssh(gid, gs[gid])
                print(f"ssh change on {gid} not kept in time: reverted", flush=True)
                INV_NOW.set()                 # tell the page straight away
            except Exception as e:
                print(f"ssh revert on {gid} FAILED: {_clean_err(e)}", flush=True)


# ---------------------------------------------------------------- attack simulation (safe: look, never log in, never change)
def collect_redteam(gs, log=None):
    findings, checks = [], 0
    ips = {k: v for k, v in CONF["known_ips"].items() if v.startswith(("VM ", "LXC ", "Proxmox host"))}
    if FAKE: open_ = {"192.168.1.102": [22, 2283], "192.168.1.105": [22, 8007]}
    else:
        open_ = {}
        if shutil.which("nmap"):
            skip = ",".join(str(int(x)) for x in CONF.get("honeypot_ports", []))
            targets = [ip for ip in sorted(ips) if ip != CONF.get("decoy_ip", "192.168.1.120")]
            xml = run(["nmap", "-sT", "-Pn", "-T4", "--top-ports", "300"] + (["--exclude-ports", skip] if skip else []) + ["-oX", "-"] + targets, log, timeout=900, check=False)
            try:
                for h in ET.fromstring(xml).findall("host"):
                    ip = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") == "ipv4"), None)
                    open_[ip] = [int(p.get("portid")) for p in h.findall("ports/port") if p.find("state").get("state") == "open"]
            except Exception: pass
    checks += len(ips) * 300
    tls = []
    for c in CONF["health"]:
        if not c["url"].startswith("https://"): continue
        u = urllib.parse.urlparse(c["url"]); host = c.get("resolve") or u.hostname; port = u.port or 443
        for ver in ("TLSv1", "TLSv1_1"):
            checks += 1
            try:
                if FAKE: ok = c["name"] == "PBS" and ver == "TLSv1_1"
                else:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
                    ctx.minimum_version = getattr(ssl.TLSVersion, ver); ctx.maximum_version = getattr(ssl.TLSVersion, ver)
                    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
                    with socket.create_connection((host, port), timeout=5) as s_:
                        with ctx.wrap_socket(s_, server_hostname=u.hostname): ok = True
            except Exception: ok = False
            if ok: findings.append({"sev": "warn", "what": f"{c['name']} still accepts {ver.replace('_', '.')} (old, weak)", "where": f"{host}:{port}"})
        checks += 1
        try:
            body = "" if FAKE else run(["curl", "-sk", "--max-time", "6"] + (["--resolve", f"{u.hostname}:{port}:{c['resolve']}"] if c.get("resolve") else []) + [c["url"].rstrip("/") + "/"], timeout=10, check=False)
            if "Index of /" in body: findings.append({"sev": "warn", "what": f"{c['name']} shows a directory listing", "where": c["url"]})
        except Exception: pass
    V12["redteam"] = {"time": time.time(), "open": open_, "findings": findings, "checks": checks,
                      "nmap": bool(FAKE or shutil.which("nmap")), "never": "never tries passwords, never sends exploits, never changes anything"}
    V12T["redteam"] = time.time()
    return V12["redteam"]


# ---------------------------------------------------------------- canaries and decoy
def collect_canaries(gs):
    out = []
    for c in CONF.get("canaries", []):
        where, path = str(c.get("where", "host")), str(c.get("path", ""))
        if not re.fullmatch(r"/[A-Za-z0-9._/ -]{1,200}", path): out.append(dict(c, state="bad path")); continue
        try:
            if FAKE: ok = True
            elif where == "host": ok = os.path.exists(path)
            elif where in gs and gs[where]["running"]: ok = "YES" in in_guest(where, gs[where]["type"], f"[ -e '{path}' ] && echo YES || echo NO", timeout=30)
            else: ok = None
            out.append({"name": str(c.get("name", ""))[:40], "where": where, "path": path, "state": "armed" if ok else ("missing" if ok is False else "machine off")})
        except Exception as e:
            out.append({"name": c.get("name"), "where": where, "path": path, "state": "unknown"})
    V12["canaries"] = {"time": time.time(), "tokens": out}; V12T["canaries"] = time.time()


def collect_decoy(gs):
    did = str(CONF.get("decoy_id", "120"))
    if did not in gs and not FAKE:
        V12["decoy"] = {"time": time.time(), "installed": False, "id": did}; V12T["decoy"] = time.time(); return
    try:
        txt = (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(os.path.getmtime("/tmp/fake-decoy"))) + " CONNECT 192.168.1.57 22\n" if os.path.exists("/tmp/fake-decoy") else "") if FAKE else \
            run(["pct", "exec", did, "--", "sh", "-c", "tail -n 300 /var/log/decoy.log 2>/dev/null; true"], check=False, timeout=30)
        hits = []
        for l in txt.splitlines()[-300:]:
            f = l.split()
            if len(f) >= 4: hits.append({"t": f[0], "kind": f[1], "ip": f[2], "port": f[3], "extra": " ".join(f[4:])[:80]})
        V12["decoy"] = {"time": time.time(), "installed": True, "id": did, "running": FAKE or gs[did]["running"], "hits": hits[-50:],
                        "name": FAKE and "backup-server-old" or gs[did]["name"]}
    except Exception as e:
        V12["decoy"] = {"time": time.time(), "installed": True, "id": did, "error": _clean_err(e)}
    V12T["decoy"] = time.time()


def collect_v12(gs):
    for k, every, fn in (("baselines", 3600, lambda: collect_baselines(gs)), ("flows", 300, collect_flows),
                         ("compliance", 7 * 86400, lambda: collect_compliance(gs)), ("redteam", 7 * 86400, lambda: collect_redteam(gs)),
                         ("canaries", 3600, lambda: collect_canaries(gs)), ("decoy", 60, lambda: collect_decoy(gs))):
        if k in WEEKLY:
            last = RSTATE.setdefault("weekly_last", {}).get(k)
            if last is None: RSTATE["weekly_last"][k] = time.time(); save_rstate(); continue
            V12T[k] = max(V12T[k], last)
        if time.time() - V12T[k] > every:
            try: fn()
            except Exception as e: V12[k] = {"time": time.time(), "error": _clean_err(e)}; V12T[k] = time.time()
            if k in WEEKLY: RSTATE["weekly_last"][k] = time.time(); save_rstate()
    try: self_heal(HEALTH["checks"])
    except Exception as e: print("self-heal:", _clean_err(e), flush=True)


PLAYBOOK_ACTIONS = {"tripwire": ("snapshot", "quarantine", "block_ip"), "decoy": ("block_ip",), "burst": ("block_ip",)}


# ------------------------------------------------------------------ v11: outside view, domain health, IP intel, blocks, reach, power
V11 = {"exposure": {}, "domain": {}, "hibp": {}, "reach": {}, "power": {}, "cf_blocks": {}, "geo": {}}
V11T = {k: 0 for k in V11}
GEO_WANTED = []
SESS = {}            # sha256(browser session) -> unlocked until (memory only: a runner restart locks everything)


def _http_text(url, headers=None, timeout=15):
    with urllib.request.urlopen(urllib.request.Request(url, headers=dict({"User-Agent": "strawhats-security-command"}, **(headers or {}))), timeout=timeout) as r:
        return r.read(200_000).decode("utf-8", "replace"), dict(r.headers)


def public_ip():
    if FAKE: return "203.0.113.9"
    txt, _ = _http_text("https://1.1.1.1/cdn-cgi/trace")
    m = re.search(r"^ip=(\S+)$", txt, re.M)
    return m.group(1) if m else None


def collect_exposure(log=None):
    """What the internet sees of the home IP (Shodan InternetDB: free, no key, passive)."""
    try:
        ip = public_ip()
        if log: log(f"public IP {ip}")
        if FAKE:
            d = {"ports": [], "vulns": [], "hostnames": [], "tags": []}
        else:
            try:
                d = _http_json("https://internetdb.shodan.io/" + urllib.parse.quote(ip), headers={"User-Agent": "strawhats-security-command"})
            except urllib.error.HTTPError as e:
                if e.code != 404: raise
                d = {"ports": [], "vulns": [], "hostnames": [], "tags": []}     # 404 = nothing known about this IP
        V11["exposure"] = {"time": time.time(), "ip": ip, "ports": d.get("ports", []), "vulns": d.get("vulns", [])[:50],
                           "hostnames": d.get("hostnames", [])[:20], "tags": d.get("tags", [])}
        if log: log(f"internet sees ports: {V11['exposure']['ports'] or 'none'}")
    except Exception as e:
        V11["exposure"] = {"time": time.time(), "error": _clean_err(e)}
    V11T["exposure"] = time.time()
    return V11["exposure"]


def doh(name, typ, dnssec=False):
    if FAKE:
        return {"TXT": {CONF["domain"]: ['"v=spf1 -all"'], "_dmarc." + CONF["domain"]: ['"v=DMARC1; p=none; rua=mailto:x@y"']},
                "A": {}, "CAA": {CONF["domain"]: ['0 issue "letsencrypt.org"']}}.get(typ, {}).get(name, []), True
    url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode({"name": name, "type": typ, **({"do": "1"} if dnssec else {})})
    d = _http_json(url, headers={"Accept": "application/dns-json"})
    return [a.get("data", "") for a in d.get("Answer", []) if a.get("type") in (16, 257, 1, 5)], bool(d.get("AD"))


def cert_days(host):
    if FAKE: return 78.4
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=8) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as s_:
            na = s_.getpeercert()["notAfter"]
    return (ssl.cert_time_to_seconds(na) - time.time()) / 86400


def collect_domain(log=None):
    dom = CONF["domain"]
    checks = []
    def add(ok, name, detail, fix=""):
        checks.append({"ok": ok, "name": name, "detail": detail, "fix": fix})
    try:
        txt, _ = doh(dom, "TXT")
        spf = [t.strip('"') for t in txt if t.strip('"').startswith("v=spf1")]
        add(("ok" if spf and spf[0].rstrip().endswith(("-all", "~all")) else "warn") if spf else "bad", "SPF",
            spf[0][:120] if spf else "no SPF record: anyone can send mail as @" + dom,
            "" if spf else f'Add a TXT record on {dom}: "v=spf1 -all" (no server sends mail as this domain)')
        dm, _ = doh("_dmarc." + dom, "TXT")
        dm = [t.strip('"') for t in dm if "v=DMARC1" in t]
        pol = (re.search(r"p=(\w+)", dm[0]) or [None, "none"])[1] if dm else None
        add({"reject": "ok", "quarantine": "ok"}.get(pol, "warn") if dm else "bad", "DMARC",
            f"policy {pol}" if dm else "no DMARC record",
            "" if pol in ("reject", "quarantine") else f'TXT record _dmarc.{dom}: "v=DMARC1; p=reject;" (spoofed mail is then refused)')
        _, ad = doh(dom, "A", dnssec=True)
        add("ok" if ad else "warn", "DNSSEC", "DNS answers are signed" if ad else "DNS answers are not signed",
            "" if ad else "Cloudflare → DNS → Settings → enable DNSSEC, then add the DS record at your registrar")
        caa, _ = doh(dom, "CAA")
        add("ok" if caa else "warn", "CAA", ", ".join(caa)[:120] if caa else "any certificate authority may issue for this domain",
            "" if caa else f'Add CAA record on {dom}: 0 issue "letsencrypt.org" (and Cloudflare\'s CAs if it issues your edge certificate)')
        for url in CONF["public_urls"]:
            host = urllib.parse.urlparse(url).hostname
            try:
                days = cert_days(host)
                add("ok" if days > 14 else ("warn" if days > 3 else "bad"), f"Certificate · {host}", f"valid {int(days)} more days")
                if FAKE:
                    hd = {"Strict-Transport-Security": "max-age=31536000", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                          "Content-Security-Policy": "default-src 'self'"}
                else:
                    try: _, hd = _http_text(url)
                    except urllib.error.HTTPError as e: hd = dict(e.headers)
                hl = {k.lower(): v for k, v in hd.items()}
                for h, why in (("strict-transport-security", "browsers must use HTTPS"), ("content-security-policy", "limits what a page may load"),
                               ("x-content-type-options", "stops type guessing"), ("referrer-policy", "keeps paths out of other sites' logs")):
                    add("ok" if h in hl else "warn", f"{h.title()} · {host}", why if h in hl else "missing",
                        "" if h in hl else "Cloudflare → Rules → Transform Rules → add the response header, or set it in the app")
            except Exception as e:
                add("bad", f"HTTPS · {host}", "could not connect: " + _clean_err(e)[:80])
        score = sum({"ok": 2, "warn": 1, "bad": 0}[c["ok"]] for c in checks) / max(1, 2 * len(checks))
        grade = "A" if score >= .95 else "A−" if score >= .85 else "B" if score >= .7 else "C" if score >= .5 else "D"
        V11["domain"] = {"time": time.time(), "domain": dom, "checks": checks, "grade": grade}
    except Exception as e:
        V11["domain"] = {"time": time.time(), "error": _clean_err(e)}
    V11T["domain"] = time.time()


def collect_hibp():
    key = _secret("hibp.key")
    if not key or not CONF["hibp_emails"]:
        V11["hibp"] = {"time": time.time(), "error": "not set (needs a paid Have I Been Pwned key)"}; V11T["hibp"] = time.time(); return
    out = []
    for em in CONF["hibp_emails"][:10]:
        masked = re.sub(r"^(.).*(@.*)$", r"\1…\2", em)
        try:
            if FAKE: br = [{"Name": "Example", "BreachDate": "2019-01-01"}]
            else:
                try:
                    br = _http_json("https://haveibeenpwned.com/api/v3/breachedaccount/" + urllib.parse.quote(em) + "?truncateResponse=false",
                                    headers={"hibp-api-key": key, "User-Agent": "strawhats-security-command"})
                except urllib.error.HTTPError as e:
                    if e.code == 404: br = []
                    else: raise
            out.append({"email": masked, "breaches": [{"name": b.get("Name"), "date": b.get("BreachDate")} for b in br][:20]})
            time.sleep(7)
        except Exception as e:
            out.append({"email": masked, "error": _clean_err(e)})
    V11["hibp"] = {"time": time.time(), "accounts": out}; V11T["hibp"] = time.time()


def ip_intel(ip, abuse=True):
    """Country, owner and location (ipinfo.io, no key) + abuse score (AbuseIPDB, if a key is set)."""
    if FAKE:
        demo = {"185.220.101.34": ("DE", "Frankfurt", "AS208294 Tor exit relay", 50.11, 8.68, 100), "203.0.113.9": ("NL", "Amsterdam", "AS14061 DigitalOcean", 52.37, 4.9, 87),
                "45.148.10.2": ("US", "Ashburn", "AS16509 Amazon", 39.04, -77.49, 64), "218.92.0.12": ("CN", "Nanjing", "AS4134 ChinaNet", 32.06, 118.8, 100),
                "203.0.113.9": ("GB", "London", "AS64500 Example ISP", 51.51, -0.13, 0), "152.58.120.4": ("IN", "Bengaluru", "AS55836 Reliance Jio", 12.97, 77.59, 0), "91.240.118.7": ("RU", "Moscow", "AS49505 Selectel", 55.75, 37.6, 92)}
        cc, city, org, lat, lon, ab = demo.get(ip, ("US", "Dallas", "AS20473 Vultr", 32.8, -96.8, 12))
        return {"cc": cc, "country": cc, "city": city, "org": org, "lat": lat, "lon": lon, "abuse": ab if abuse else None, "reports": ab * 3, "tor": "Tor" in org}
    d = _http_json("https://ipinfo.io/" + urllib.parse.quote(ip) + "/json", headers={"Accept": "application/json", "User-Agent": "strawhats-security-command"})
    lat = lon = None
    if d.get("loc"):
        try: lat, lon = map(float, d["loc"].split(","))
        except ValueError: pass
    out = {"cc": d.get("country"), "country": d.get("country"), "city": d.get("city"), "org": d.get("org"), "lat": lat, "lon": lon,
           "abuse": None, "reports": None, "tor": None}
    key = _secret("abuseipdb.key")
    if abuse and key:
        a = _http_json("https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90}),
                       headers={"Key": key, "Accept": "application/json"}).get("data", {})
        out.update(abuse=a.get("abuseConfidenceScore"), reports=a.get("totalReports"), tor=a.get("isTor"))
    return out


def collect_geo():
    got = {}
    for ip in GEO_WANTED[:25]:
        try:
            if ipaddress.ip_address(ip).is_global: got[ip] = ip_intel(ip, abuse=False)
        except Exception:
            pass
    GEO_WANTED.clear()
    V11["geo"] = got


def cf_api(method, path, data=None):
    tok = _secret("cf-block.token")
    if not tok: raise RuntimeError("no block token: add /etc/strawhats-runner/cf-block.token (Zone · Firewall Services · Edit, this zone only)")
    if FAKE: return {"success": True, "result": [{"id": "abc", "configuration": {"value": "185.220.101.34"}}] if method == "GET" else {"id": "abc"}}
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(f"https://api.cloudflare.com/client/v4/zones/{CONF['cloudflare_zone']}/firewall/access_rules/rules{path}",
                                 data=body, method=method, headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def collect_cf_blocks():
    try:
        d = cf_api("GET", "?" + urllib.parse.urlencode({"mode": "block", "per_page": 100}))
        V11["cf_blocks"] = {"time": time.time(), "ips": [x["configuration"]["value"] for x in d.get("result", [])]}
    except Exception as e:
        V11["cf_blocks"] = {"time": time.time(), "error": _clean_err(e), "ips": []}
    V11T["cf_blocks"] = time.time()


def ip_label(ip):
    return CONF["known_ips"].get(ip) or ip


def parse_nft(js):
    """Accept rules of input-hook chains from `nft -j list ruleset`: [{ports, proto, from}], policy."""
    items = (js or {}).get("nftables", [])
    hooks, sets, rules, policy = {}, {}, [], "accept"
    for it in items:
        if "chain" in it and it["chain"].get("hook") == "input":
            c = it["chain"]; hooks[(c["family"], c["table"], c["name"])] = c.get("policy", "accept"); policy = c.get("policy", "accept")
        if "set" in it:
            st = it["set"]; sets[st["name"]] = [e if not isinstance(e, dict) else (e.get("prefix", {}).get("addr", "") + "/" + str(e.get("prefix", {}).get("len", ""))) for e in st.get("elem", [])]
    def vals(right):
        if isinstance(right, (str, int)):
            if isinstance(right, str) and right.startswith("@"): return sets.get(right[1:], [right])
            return [right]
        if isinstance(right, dict):
            if "set" in right: return [x for v in right["set"] for x in vals(v)]
            if "prefix" in right: return [f"{right['prefix']['addr']}/{right['prefix']['len']}"]
            if "range" in right: return [f"{right['range'][0]}-{right['range'][1]}"]
        return [str(right)]
    for it in items:
        r = it.get("rule")
        if not r or (r["family"], r["table"], r["chain"]) not in hooks: continue
        src, ports, proto, accept, skip = [], [], "", False, False
        for e in r.get("expr", []):
            m = e.get("match")
            if m:
                left = m.get("left", {})
                pl = left.get("payload") or {}
                if pl.get("field") == "saddr": src += vals(m.get("right"))
                elif pl.get("field") == "dport": proto = pl.get("protocol", ""); ports += vals(m.get("right"))
                elif "meta" in left and left["meta"].get("key") in ("iifname", "iif"): skip = True
                elif "ct" in left: skip = True
            if "accept" in e: accept = True
        if accept and not skip and ports:
            rules.append({"ports": [str(p) for p in ports], "proto": proto, "from": [ip_label(x) for x in src] or ["anyone"]})
    return rules, policy


def parse_pve_fw(text):
    rules, sets, cur, policy = [], {}, None, "ACCEPT"
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if not line: continue
        m = re.match(r"^\[(\w+)(?:\s+(\S+))?\]", line)
        if m: cur = (m.group(1).upper(), m.group(2)); continue
        if cur and cur[0] == "OPTIONS":
            mm = re.match(r"policy_in:\s*(\w+)", line)
            if mm: policy = mm.group(1)
        elif cur and cur[0] == "IPSET":
            sets.setdefault(cur[1], []).append(line.split()[0])
        elif cur and cur[0] == "RULES":
            mm = re.match(r"^IN\s+ACCEPT\b(.*)", line)
            if mm:
                a = mm.group(1)
                srcs = (re.search(r"-source\s+(\S+)", a) or [None, ""])[1]
                dport = (re.search(r"-dport\s+(\S+)", a) or [None, ""])[1]
                proto = (re.search(r"-p\s+(\S+)", a) or [None, ""])[1]
                macro = (re.search(r"^\s*(\w+)\(ACCEPT\)", line) or [None, ""])[1]
                if not dport and not macro: continue
                src = [ip_label(x) for s_ in srcs.split(",") if s_ for x in (sets.get(s_.lstrip("+"), [s_]))] or ["anyone"]
                rules.append({"ports": dport.split(",") if dport else [macro], "proto": proto, "from": src})
    return rules, policy


NFT_SCRIPT = "command -v nft >/dev/null && nft -j list ruleset 2>/dev/null || echo '{}'"


def collect_reach(gs):
    out = {}
    try:
        txt = "" if FAKE else "\n".join(open(p).read() for p in ["/etc/pve/firewall/cluster.fw"] + [os.path.join("/etc/pve/nodes", n, "host.fw") for n in os.listdir("/etc/pve/nodes")] if os.path.exists(p))
        if FAKE: txt = "[OPTIONS]\nenable: 1\npolicy_in: DROP\n[IPSET admins]\n192.168.1.38\n100.64.0.0/10\n[RULES]\nIN ACCEPT -source +admins -p tcp -dport 22\nIN ACCEPT -source +admins -p tcp -dport 8006\n"
        r, pol = parse_pve_fw(txt); out["host"] = {"rules": r, "policy": pol}
    except Exception as e:
        out["host"] = {"error": _clean_err(e)}
    for gid, g in gs.items():
        if not g["running"]: continue
        try:
            raw = in_guest(gid, g["type"], NFT_SCRIPT, timeout=30) if not FAKE else json.dumps(FAKE_NFT.get(gid, {}))
            r, pol = parse_nft(json.loads(raw or "{}"))
            out[gid] = {"rules": r, "policy": pol} if r or pol != "accept" else {"error": "no nftables rules found"}
        except Exception as e:
            out[gid] = {"error": _clean_err(e)}
    V11["reach"] = {"time": time.time(), "machines": out}; V11T["reach"] = time.time()


FAKE_NFT = {
    "100": {"nftables": [{"chain": {"family": "inet", "table": "fw", "name": "input", "hook": "input", "policy": "drop"}},
                         {"rule": {"family": "inet", "table": "fw", "chain": "input", "expr": [{"match": {"left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "192.168.1.106"}}, {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [3000, 8090]}}}, {"accept": None}]}},
                         {"rule": {"family": "inet", "table": "fw", "chain": "input", "expr": [{"match": {"left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "192.168.1.0", "len": 24}}}}, {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 3100}}, {"accept": None}]}},
                         {"rule": {"family": "inet", "table": "fw", "chain": "input", "expr": [{"match": {"left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"set": ["192.168.1.38", "192.168.1.31"]}}}, {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}, {"accept": None}]}}]},
    "102": {"nftables": [{"chain": {"family": "inet", "table": "fw", "name": "input", "hook": "input", "policy": "drop"}},
                         {"rule": {"family": "inet", "table": "fw", "chain": "input", "expr": [{"match": {"left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "192.168.1.106"}}, {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 2283}}, {"accept": None}]}}]},
}


def collect_power():
    try:
        if FAKE: txt = "    Instantaneous power reading:                   142 Watts\n"
        elif not shutil.which("ipmitool"): V11["power"] = {"time": time.time(), "error": "ipmitool not installed (apt install ipmitool)"}; V11T["power"] = time.time(); return
        else: txt = run(["ipmitool", "dcmi", "power", "reading"], timeout=20, check=False)
        m = re.search(r"Instantaneous power reading:\s+(\d+)\s+Watts", txt)
        hist = (V11["power"].get("hist") or [])[-288:] if isinstance(V11["power"], dict) else []
        if m: hist.append([time.time(), int(m.group(1))])
        watts = int(m.group(1)) if m else None
        avg = sum(w for _, w in hist) / len(hist) if hist else None
        V11["power"] = {"time": time.time(), "watts": watts, "avg": avg, "hist": hist, "price_pence": CONF["power_price_pence"],
                        "month_gbp": round(avg * 24 * 30 / 1000 * CONF["power_price_pence"] / 100, 2) if avg else None,
                        **({} if m else {"error": "no reading (BMC without DCMI power?)"})}
    except Exception as e:
        V11["power"] = {"time": time.time(), "error": _clean_err(e)}
    V11T["power"] = time.time()


def collect_v11(gs):
    if FAKE and os.environ.get("SC_FAKE_SLOW"): time.sleep(int(os.environ["SC_FAKE_SLOW"]))     # tests: a very slow sweep
    jobs = [("exposure", CONF["exposure_hours"] * 3600, lambda: collect_exposure()), ("domain", 86400, collect_domain),
            ("hibp", 7 * 86400, collect_hibp), ("reach", 3600, lambda: collect_reach(gs)), ("power", 300, collect_power),
            ("cf_blocks", 600, collect_cf_blocks)]
    for k, every, fn in jobs:
        if time.time() - V11T[k] > every:
            try: fn()
            except Exception as e: V11[k] = {"time": time.time(), "error": _clean_err(e)}; V11T[k] = time.time()
    if GEO_WANTED:
        try: collect_geo()
        except Exception: pass


def collect_keys(gs):
    out = []
    script = 'for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do [ -f "$f" ] && sed "s|^|$f |" "$f"; done 2>/dev/null; true'
    srcs = [("host", lambda: run(["sh", "-c", script.replace("/root/.ssh/authorized_keys", "/etc/pve/priv/authorized_keys")], check=False))]
    for gid, g in gs.items():
        if g["running"]: srcs.append((gid, lambda gid=gid, g=g: in_guest(gid, g["type"], script, timeout=60)))
    for where, fn in srcs:
        try:
            txt = fn() if not FAKE else "/root/.ssh/authorized_keys ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl admin@mac\n"
        except Exception:
            continue
        for l in txt.splitlines():
            path, _, rest = l.partition(" ")
            fp = fingerprint(rest)
            if fp: out.append({"where": where, "file": path, "type": fp[0], "fp": fp[1], "comment": fp[2]})
    KEYS.update(keys=out, time=time.time())


def stat_script(globs):
    q = " ".join(g.replace("'", "").replace(" ", "") for g in globs)
    return f"for f in {q}; do [ -f \"$f\" ] && stat -c '%Y %n' \"$f\"; done 2>/dev/null; true"


def collect_secrets(gs):
    out = []
    srcs = [("host", CONF["secrets_host"])] + [(g, p) for g, p in CONF["secrets_guest"].items() if g in gs and gs[g]["running"]]
    for where, globs in srcs:
        try:
            txt = (run(["sh", "-c", stat_script(globs)], check=False) if where == "host"
                   else in_guest(where, gs[where]["type"], stat_script(globs), timeout=60)) if not FAKE else f"{int(time.time()) - 200 * 86400} /etc/authelia/secrets/jwt\n{int(time.time()) - 3600} /etc/strawhats-runner/totp.secret\n"
        except Exception:
            continue
        for l in txt.splitlines():
            t, _, f = l.partition(" ")
            if t.isdigit(): out.append({"where": where, "file": f, "mtime": int(t)})
    SECRETS.update(files=out, time=time.time())


TRIVY = {"images": [], "time": 0}
TRIVY_SCRIPT = r"""command -v trivy >/dev/null || { echo NOTRIVY; exit 0; }
for i in $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -v '<none>' | sort -u); do
  echo "IMG $i"
  trivy image --quiet --scanners vuln --severity HIGH,CRITICAL --format json "$i" 2>/dev/null | python3 -c 'import json,sys; t=sys.stdin.read(); d=json.loads(t) if t.strip() else {}; v=[x for r in (d.get("Results") or []) for x in (r.get("Vulnerabilities") or [])]; c=[x for x in v if x["Severity"]=="CRITICAL"]; fx=len([x for x in v if x.get("FixedVersion")]); print("SUM", len(c), len(v)-len(c), fx, " ".join(sorted({x["VulnerabilityID"] for x in c})[:5]))'
done"""


def collect_trivy(gs):
    imgs, any_trivy = [], False
    for gid in ("100", "102"):
        g = gs.get(gid)
        if not g or not g["running"]: continue
        try:
            txt = in_guest(gid, g["type"], TRIVY_SCRIPT, timeout=1800) if not FAKE else ("IMG grafana/grafana:11.3.0\nSUM 0 2 2\nIMG grafana/loki:3.2.0\nSUM 0 1 1\nIMG prom/prometheus:v2.55.0\nSUM 0 0 0\n" if gid == "100" else "IMG ghcr.io/immich-app/immich-server:v1.120.0\nSUM 1 4 5 CVE-2024-0001\n")
        except Exception:
            continue
        if "NOTRIVY" in txt: continue
        any_trivy, cur = True, None
        for l in txt.splitlines():
            if l.startswith("IMG "): cur = l[4:].strip()
            elif l.startswith("SUM ") and cur:
                f = l.split()
                if len(f) >= 4 and f[3].isdigit():
                    imgs.append({"guest": gid, "image": cur, "critical": int(f[1]), "high": int(f[2]), "fixable": int(f[3]), "top": f[4:]})
                else:                                          # output of an older script version
                    imgs.append({"guest": gid, "image": cur, "critical": int(f[1]), "high": int(f[2]), "fixable": None, "top": f[3:]})
    TRIVY.update(images=imgs, installed=any_trivy, time=time.time())


# ------------------------------------------------------------------ tripwires
TRIP = {"deployed": [], "time": 0}


def job_tripwires(p, log, live):
    gs = guests()
    user = CONF["honey_user"]
    decoy = ("# old credentials - DO NOT USE (migrated 2025)\n"
             f"proxmox  {user} / {secrets.token_urlsafe(10)}\n"
             f"wiki     {user} / {secrets.token_urlsafe(10)}\n"
             f"ssh      {user}@192.168.1.100  key: id_backup_admin\n")
    targets = [g for g, v in gs.items() if v["running"]]
    log(f"place a decoy file /root/old-passwords.txt on the host and {len(targets)} guests, naming the honey account '{user}'")
    log("any login attempt with that account (SSH, Authelia, Proxmox) trips the alarm")
    if not live:
        return {"dry": True, "targets": targets}
    tmp = os.path.join(ETC, "decoy.txt")
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f: f.write(decoy)
    done = []
    try:
        run(["install", "-m", "600", tmp, "/root/old-passwords.txt"], log); done.append("host")
        for gid in targets:
            try:
                if gs[gid]["type"] == "lxc":
                    run(["pct", "push", gid, tmp, "/root/old-passwords.txt", "--perms", "600"], log)
                else:
                    with open(tmp) as fh:
                        if not FAKE:
                            subprocess.run(["qm", "guest", "exec", gid, "--pass-stdin", "1", "--", "sh", "-c",
                                            "umask 077; cat > /root/old-passwords.txt"], stdin=fh, capture_output=True, timeout=60)
                    log(f"decoy placed in {gid}")
                done.append(gid)
            except Exception as e:
                log(f"{gid}: {e}")
    finally:
        os.remove(tmp)
    RSTATE["tripwires"] = {"deployed": done, "time": time.time(), "user": user}; save_rstate()
    return {"deployed": done}


# ------------------------------------------------------------------ auto-patch with auto-rollback
AUTOPATCH = {"last": None}


def autopatch_due():
    hh, mm = map(int, CONF["autopatch"]["time"].split(":"))
    now = time.localtime()
    today = time.strftime("%Y-%m-%d")
    return (now.tm_hour, now.tm_min) >= (hh, mm) and RSTATE.get("autopatch_day") != today


def backup_running():
    """True while a vzdump backup runs on this host (the nightly PBS backup, or a manual one)."""
    if FAKE: return False
    out = run(["pgrep", "-af", "vzdump"], None, 20, check=False)
    return any("vzdump" in l and "pgrep" not in l for l in out.splitlines())


def run_autopatch(force=False):
    mode = CONF["modes"].get("autopatch", "off")
    if mode == "off" or (not force and not autopatch_due()): return
    live = mode == "live"
    if not force and backup_running():
        hh, mm = map(int, CONF["autopatch"]["time"].split(":"))
        waited = (time.localtime().tm_hour * 60 + time.localtime().tm_min) - (hh * 60 + mm)
        if waited < CONF["autopatch"].get("wait_for_backup_minutes", 60):
            return                                            # try again on the next loop (every few seconds)
        RSTATE["autopatch_day"] = time.strftime("%Y-%m-%d")
        report = {"time": time.time(), "live": live, "guests": {},
                  "skipped": f"a backup was still running {waited} min after {CONF['autopatch']['time']}; nothing patched tonight",
                  "log": [time.strftime("%H:%M:%S ") + "skipped: backup still running"]}
        AUTOPATCH["last"] = report; RSTATE["autopatch_last"] = report; save_rstate()
        return
    RSTATE["autopatch_day"] = time.strftime("%Y-%m-%d"); save_rstate()
    lines, report = [], {"time": time.time(), "live": live, "guests": {}}
    def lg(x): lines.append(time.strftime("%H:%M:%S ") + str(x)[:300])
    gs = guests()
    for gid in CONF["autopatch"]["guests"]:
        g = gs.get(gid)
        if not g or not g["running"] or gid in CONF["guided_updates"]:
            report["guests"][gid] = {"skipped": "not running or guided"}; continue
        before = health_checks(gid)
        lg(f"== {gid}: health before: " + ", ".join(f"{c['name']} {'ok' if c['ok'] else 'FAIL'}" for c in before))
        try:
            r = job_update({"guest": gid, "scope": "security"}, g, lg, live)
        except Exception as e:
            report["guests"][gid] = {"error": str(e)[:200]}; lg(f"{gid} update failed: {e}"); continue
        if not live or not r.get("installed"):
            report["guests"][gid] = dict(r, health="unchanged"); continue
        time.sleep(CONF["autopatch"]["settle_seconds"] if not FAKE else 0)
        after = health_checks(gid)
        broke = [c["name"] for c, b in zip(after, before) if b["ok"] and not c["ok"]]
        if broke:
            lg(f"{gid}: health got WORSE after patching ({', '.join(broke)}) - rolling back to {r['snapshot']}")
            try:
                job_snapshot({"guest": gid, "action": "rollback", "name": r["snapshot"]}, guests()[gid], lg, True)
                again = health_checks(gid)
                r.update(rolled_back=True, broke=broke, healthy_after_rollback=all(c["ok"] for c in again))
            except Exception as e:
                r.update(rolled_back=False, broke=broke, rollback_error=str(e)[:200])
        else:
            r["health"] = "ok"
        report["guests"][gid] = r
    report["log"] = lines[-200:]
    AUTOPATCH["last"] = report
    RSTATE["autopatch_last"] = report; save_rstate()


def inventory(collect=True):
    gs = guests()
    if collect: collect_all(gs)
    return build_inventory(gs)


def collect_all(gs):
    if time.time() - PKGS["time"] > CONF["packages_minutes"] * 60:
        collect_packages(gs)
    if CONF["modes"]["network"] != "off" and time.time() - NET["time"] > CONF["network_scan_minutes"] * 60:
        try: network_scan()
        except Exception: pass
    if CONF["modes"]["scans"] != "off" and time.time() - LYNIS["time"] > 86400:
        try: lynis_scan()
        except Exception: pass
    if time.time() - HEALTH["time"] > 55:
        try: health_checks()
        except Exception: pass
    if CONF["modes"].get("integrity", "off") != "off" and time.time() - INTEG["time"] > 600:
        try: collect_integrity(gs)
        except Exception: pass
    if time.time() - KEYS["time"] > 3600:
        try: collect_keys(gs)
        except Exception: pass
    if time.time() - SECRETS["time"] > 3600:
        try: collect_secrets(gs)
        except Exception: pass
    if time.time() - CLOUD["time"] > CONF["cloud_minutes"] * 60:
        collect_cloud()
    if CONF["modes"]["scans"] != "off" and time.time() - TRIVY["time"] > 86400:
        try: collect_trivy(gs)
        except Exception: pass
    try: collect_v11(gs)
    except Exception as e: print("v11 collectors:", str(e)[:200], flush=True)
    try: collect_v12(gs)
    except Exception as e: print("v12 collectors:", str(e)[:200], flush=True)


def build_inventory(gs):
    b = backups()
    keys_known = RSTATE.get("known_keys", {})
    for k_ in KEYS["keys"]: k_["known_as"] = keys_known.get(k_["fp"])
    return {
        "v12": {"passkeys": [{"id": k["id"], "name": k["name"], "alg": k["alg"], "added": k.get("added"), "last_used": k.get("last_used")} for k in RSTATE.get("passkeys", [])],
                "lockdown": bool(RSTATE.get("lockdown")), "quarantine": {g: {k: v for k, v in q.items() if k != "prev"} for g, q in RSTATE.get("quarantine", {}).items()},
                "heal": {"config": heal_cfg(), "log": RSTATE.get("heal_log", [])[-20:]}, "baselines": V12["baselines"], "flows": V12["flows"],
                "compliance": dict(V12["compliance"], ssh_pending=RSTATE.get("ssh_pending", {})), "redteam": V12["redteam"], "canaries": V12["canaries"],
                "decoy": V12["decoy"], "playbook_auto": RSTATE.get("playbook_auto", {}), "no_quarantine": CONF.get("no_quarantine", ["100", "106"]),
                "webauthn": {"rp_id": wa_origin()[1], "origin": wa_origin()[0]}},
        "version": VERSION, "exposure": V11["exposure"], "domain": V11["domain"], "hibp": V11["hibp"], "reach": V11["reach"],
        "power": {k: v for k, v in V11["power"].items() if k != "hist"} if isinstance(V11["power"], dict) else {},
        "cf_blocks": V11["cf_blocks"], "geo": V11["geo"], "unlock_minutes": CONF["unlock_minutes"],
        "services": sorted(CONF["services"]),
        "connections": {"cloudflare": bool(_secret("cf.token")), "cloudflare_block": bool(_secret("cf-block.token")),
                        "tailscale": bool(_secret("ts-oauth.id")), "abuseipdb": bool(_secret("abuseipdb.key")),
                        "hibp": bool(_secret("hibp.key")), "ipmi": bool(shutil.which("ipmitool")) or FAKE},
        "time": time.time(), "modes": CONF["modes"], "locked_until": RSTATE.get("locked_until", 0),
        "policy": {"guided_updates": CONF["guided_updates"], "no_stop": CONF["no_stop"], "no_backup": CONF["no_backup"]},
        "guests": {gid: dict(g, snapshots=snapshots(gid, g),
                             backups=[{"time": x["time"], "size": x["size"]} for x in b.get(gid, [])[-10:]],
                             backup_count=len(b.get(gid, [])),
                             packages=PKGS["data"].get(gid)) for gid, g in gs.items()},
        "host_packages": PKGS["data"].get("host"), "packages_time": PKGS["time"],
        "network": NET, "lynis": LYNIS, "trivy": TRIVY,
        "health": HEALTH, "integrity": {"changes": INTEG["changes"], "count": len(INTEG["files"]), "time": INTEG["time"],
                                        "baseline": bool(RSTATE.get("baseline"))},
        "keys": KEYS, "secrets": SECRETS, "cloudflare": CLOUD["cf"], "ts_api": CLOUD["ts"], "tripwires": RSTATE.get("tripwires"), "honey_user": CONF["honey_user"],
        "autopatch": {"config": CONF["autopatch"], "last": RSTATE.get("autopatch_last")},
    }


# ------------------------------------------------------------------ jobs
MODULE = {"tripwires": "tripwires", "accept_change": "integrity", "autopatch_now": "autopatch", "health_now": "scans",
          "update": "updates", "snapshot": "snapshots", "power": "power", "backup": "backups",
          "drill": "drill", "scan_network": "network", "known_device": "network", "lynis": "scans", "silence": "maintenance",
          # v11
          "unlock": "session", "lock": "session", "maint": "maintenance", "exposure": "scans", "ip_lookup": "scans",
          "block_ip": "edge", "unblock_ip": "edge", "svc_restart": "fixes", "end_sessions": "fixes",
          "key_known": "access", "key_remove": "access",
          # v12
          "passkey_register": "session", "passkey_remove": "session", "lockdown": "session", "quarantine": "quarantine",
          "heal_set": "fixes", "baseline_ok": "scans", "harden": "harden", "ssh_keep": "harden", "redteam": "scans",
          "compliance_now": "scans", "playbook_set": "playbooks", "playbook": "playbooks"}
NEEDS_CODE_EVEN_DRY = {"known_device", "silence", "maint", "key_known"}
READ_ONLY = {"scan_network", "lynis", "health_now", "exposure", "ip_lookup", "lock", "redteam", "compliance_now"}   # only look, never change: no code needed
DANGEROUS = {"power", "key_remove", "end_sessions", "quarantine", "passkey_register", "passkey_remove", "playbook_set"}          # always a fresh code, even inside an unlocked hour
SID_RE = re.compile(r"^[0-9a-f]{64}$")


def dangerous(t, p):
    return t in DANGEROUS or (t == "snapshot" and p.get("action") in ("rollback", "delete"))


def approve(job, t, p, log):
    """Returns (ok, how, why). Codes and passkeys are checked here, on the host, never on the page."""
    sess = job.get("session") if SID_RE.match(str(job.get("session") or "")) else None
    fresh = None
    if job.get("passkey"):
        ok, why = check_passkey(job["passkey"]); fresh = ("passkey", ok, why)
    elif job.get("code"):
        ok, why = check_code(job.get("code")); fresh = ("code", ok, why)
    if t == "unlock":
        if not sess: return False, None, "no browser session"
        if not fresh: return False, None, "a passkey or code is needed"
        return fresh[1], fresh[0], fresh[2]
    if RSTATE.get("lockdown") and not (t == "lockdown" and fresh and fresh[1]) and t != "lockdown":
        return False, None, "LOCKDOWN is on: only turning it off is allowed (with a passkey or code)"
    if t == "lockdown" and p.get("on"):
        return True, "anyone (lockdown only makes things safer)", "ok"
    if fresh: return fresh[1], fresh[0], fresh[2]
    if t == "lockdown": return False, None, "turning lockdown off needs a passkey or code"
    if t == "passkey_register": return False, None, "registering a passkey needs your code"
    if t == "playbook" and (RSTATE.get("playbook_auto") or {}).get(str(p.get("name"))):
        recent = [x for x in RSTATE.get("playbook_runs", []) if time.time() - x < 3600]
        if len(recent) >= 3: return False, None, "playbooks already acted 3 times this hour: needs you now"
        RSTATE["playbook_runs"] = recent + [time.time()]; save_rstate()
        return True, "playbook (auto mode set by you)", "ok"
    if dangerous(t, p):
        return False, None, "this action always needs a fresh passkey or code"
    if sess and SESS.get(sess, 0) > time.time():
        return True, "unlocked session", "ok"
    return False, None, "locked: unlock first"


def svc_restart(name, log):
    where, unit = CONF["services"][name]
    if not re.fullmatch(r"(docker:)?[A-Za-z0-9@._-]{1,60}", unit): raise RuntimeError("bad unit in config")
    if unit.startswith("docker:"):
        script = f"docker restart {unit[7:]} && sleep 5 && docker inspect -f '{{{{.State.Status}}}}' {unit[7:]}"
    else:
        script = f"systemctl restart {unit} && sleep 5 && systemctl is-active {unit}"
    if where == "host":
        out = run(["sh", "-c", script], log, timeout=120)
    else:
        gs = guests()
        if where not in gs: raise RuntimeError(f"guest {where} not found")
        out = in_guest(where, gs[where]["type"], script, log, timeout=120)
    return {"service": name, "state": out.strip().splitlines()[-1] if out.strip() else "unknown"}


KEY_RM = r"""fp='%s'; n=0
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [ -f "$f" ] || continue; tmp="$f.sc-new"; : > "$tmp"
  while IFS= read -r line || [ -n "$line" ]; do
    k=$(printf '%%s
' "$line" | ssh-keygen -lf - 2>/dev/null | awk '{print $2}')
    if [ -n "$k" ] && [ "$k" = "$fp" ]; then n=$((n+1)); echo "removed from $f"; else printf '%%s
' "$line" >> "$tmp"; fi
  done < "$f"
  [ "$n" -gt 0 ] && cp -p "$f" "$f.sc-bak" && cat "$tmp" > "$f"; rm -f "$tmp"
done; echo "removed $n"
"""


def stamp():
    return time.strftime("%Y%m%d-%H%M")


def job_update_many(p, log, live):
    gs, results = guests(), {}
    ids = [str(x) for x in p.get("guests", [])][:20]
    if not ids: raise RuntimeError("no guests selected")
    for gid in ids:
        if not ID_RE.match(gid) or gid not in gs: raise RuntimeError(f"unknown guest {gid}")
    for gid in ids:
        log(f"==== guest {gid} ({gs[gid]['name']}) ====")
        sub = {"guest": gid, "scope": p.get("scope"), "pkgs": (p.get("pkgs") or {}).get(gid, [])}
        try:
            if not gs[gid]["running"]: raise RuntimeError("guest is not running")
            results[gid] = job_update(sub, gs[gid], log, live)
        except Exception as e:
            log(f"guest {gid} FAILED: {e}")
            results[gid] = {"error": str(e)[:200]}
    failed = [g for g, r in results.items() if r.get("error")]
    if failed and len(failed) == len(ids):
        raise RuntimeError("all guests failed: " + "; ".join(f"{g}: {results[g]['error']}" for g in failed))
    return {"guests": results, "failed": failed}


def job_update(p, g, log, live):
    gid = p["guest"]
    if gid in CONF["guided_updates"]:
        raise RuntimeError(f"guest {gid} uses the guided update procedure (wiki), not one-click")
    scope = p.get("scope")
    if scope not in ("security", "all", "selected"):
        raise RuntimeError("bad scope")
    log(f"[1] refresh package lists and list pending packages in {gid}")
    if live:  # fresh lists first, so the job sees the same updates the install step will see
        in_guest(gid, g["type"], "export DEBIAN_FRONTEND=noninteractive; apt-get update -q >/dev/null 2>&1; true", None, 600)
    pending = parse_inst(in_guest(gid, g["type"], APT_SIM, log, 120))
    names = {x["name"] for x in pending}
    if scope == "selected":
        want = [n for n in p.get("pkgs", []) if isinstance(n, str) and NAME_RE.match(n)]
        bad = [n for n in want if n not in names]
        if bad: raise RuntimeError(f"not pending in this guest: {' '.join(bad[:10])}")
        pk = want
    elif scope == "security":
        pk = [x["name"] for x in pending if x["security"]]
    else:
        pk = [x["name"] for x in pending]
    if not pk:
        log("nothing to install"); return {"installed": 0}
    snap = f"sc-upd-{stamp()}"
    log(f"[2] snapshot {gid} as {snap}")
    log(f"[3] install {len(pk)} package(s): {' '.join(pk[:40])}{' …' if len(pk) > 40 else ''}")
    log("[4] check whether a reboot is needed")
    if not live:
        log("DRY RUN: nothing was changed"); return {"dry": True, "would_install": pk, "snapshot": snap}
    snapshot_create(gid, g, snap, log)
    # every name is an already-installed package that apt lists as upgradable (validated above), so a plain
    # install upgrades it AND pulls any new dependency it needs (otherwise apt keeps it back)
    script = ("export DEBIAN_FRONTEND=noninteractive; apt-get update -q && "
              "apt-get install -y -q -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef "
              + " ".join(pk) + "; rc=$?; [ -f /var/run/reboot-required ] && echo REBOOT-REQUIRED; exit $rc")
    out = in_guest(gid, g["type"], script, log, 3600)
    after = parse_inst(in_guest(gid, g["type"], APT_SIM, None, 120))
    left = [x["name"] for x in after if x["name"] in set(pk)]
    newer = [x["name"] for x in after if x["security"] and x["name"] not in set(pk)]
    if newer:
        log(f"note: {len(newer)} more security update(s) appeared after the refresh: {' '.join(newer[:40])} (run again)")
    if left:
        log(f"still pending after the update ({len(left)}): {' '.join(left[:40])}")
    log(f"[5] done: {len(pk) - len(left)} of {len(pk)} upgraded" + (" · REBOOT NEEDED" if "REBOOT-REQUIRED" in out else ""))
    if len(pk) - len(left) > 0:
        prune_update_snapshots(gid, g, log)
    return {"installed": len(pk) - len(left), "requested": len(pk), "still_pending": left[:40],
            "snapshot": snap, "reboot_required": "REBOOT-REQUIRED" in out}


def prune_update_snapshots(gid, g, log):
    """Keep the newest N sc-upd-* snapshots of a guest; delete older ones. Never touches other snapshots."""
    keep = int(CONF.get("keep_update_snapshots", 2))
    if keep < 1 or (g["type"] != "lxc" and has_passthrough(gid)): return     # PBS (zvol snapshots): guided only
    try:
        out = run(["pct" if g["type"] == "lxc" else "qm", "listsnapshot", gid], None, 60)
        names = sorted(set(re.findall(r"\bsc-upd-\d{8}-\d{4,6}\b", out)))
        for name in names[:-keep]:
            log(f"[6] prune old snapshot {name} (keeping newest {keep})")
            run(["pct" if g["type"] == "lxc" else "qm", "delsnapshot", gid, name], log, 600)
    except Exception as e:
        log(f"snapshot prune skipped: {str(e)[:150]}")


def snapshot_create(gid, g, name, log):
    if g["type"] == "lxc":
        run(["pct", "snapshot", gid, name, "--description", "security command"], log)
    elif has_passthrough(gid):
        ds = zvols(gid)
        if not ds: raise RuntimeError("no ZFS disks found to snapshot")
        for d in ds: run(["zfs", "snapshot", f"{d}@{name}"], log)
    else:
        run(["qm", "snapshot", gid, name, "--description", "security command"], log)


def job_snapshot(p, g, log, live):
    gid, act = p["guest"], p.get("action")
    if act == "create":
        name = f"sc-manual-{stamp()}"
        log(f"create snapshot {name} of {gid}")
        if live: snapshot_create(gid, g, name, log)
        return {"snapshot": name, "dry": not live}
    name = p.get("name", "")
    if not SNAP_RE.match(name):
        raise RuntimeError("only snapshots made by the control centre (sc-…) can be rolled back or deleted here")
    snaps = snapshots(gid, g)
    if name not in [s["name"] for s in snaps]:
        raise RuntimeError("snapshot not found")
    if act == "delete":
        log(f"delete snapshot {name} of {gid}")
        if live:
            if g["type"] == "lxc": run(["pct", "delsnapshot", gid, name], log)
            elif has_passthrough(gid):
                for d in zvols(gid): run(["zfs", "destroy", f"{d}@{name}"], log)
            else: run(["qm", "delsnapshot", gid, name], log)
        return {"deleted": name, "dry": not live}
    if act == "rollback":
        if snaps[-1]["name"] != name:
            raise RuntimeError("only the newest snapshot can be rolled back to (protects newer ones)")
        was = g["running"]
        log(f"roll back {gid} to {name}: shut down, roll back, start again" if was else f"roll back {gid} to {name}")
        if live:
            tool = "pct" if g["type"] == "lxc" else "qm"
            if was: run([tool, "shutdown", gid, "--timeout", "120"], log, check=False); run([tool, "stop", gid], log, check=False)
            if g["type"] == "lxc": run(["pct", "rollback", gid, name], log)
            elif has_passthrough(gid):
                for d in zvols(gid): run(["zfs", "rollback", f"{d}@{name}"], log)
            else: run(["qm", "rollback", gid, name], log)
            if was: run([tool, "start", gid], log)
        return {"rolled_back": name, "dry": not live}
    raise RuntimeError("bad snapshot action")


def job_power(p, g, log, live):
    gid, act = p["guest"], p.get("action")
    if act not in ("start", "shutdown", "reboot"): raise RuntimeError("bad power action")
    if act == "shutdown" and gid in CONF["no_stop"]:
        raise RuntimeError(f"guest {gid} can't be shut down from here (it runs the control centre or the front door); use reboot")
    tool = "pct" if g["type"] == "lxc" else "qm"
    args = [tool, act, gid] + (["--timeout", "180"] if act == "shutdown" else [])
    log(f"{act} {gid}")
    if live: run(args, log, timeout=300)
    return {"action": act, "dry": not live}


def job_backup(p, g, log, live):
    gid = p["guest"]
    if gid in CONF["no_backup"]: raise RuntimeError(f"guest {gid} is not backed up (by design)")
    args = ["vzdump", gid, "--storage", CONF["backup_storage"], "--mode", "snapshot", "--notes-template", "security command {{guestname}}"]
    log("back up now to " + CONF["backup_storage"])
    if live: run(args, log, timeout=7200)
    return {"dry": not live}


def free_drill_id():
    used = set(guests())
    for i in range(CONF["drill_ids"][0], CONF["drill_ids"][1] + 1):
        if str(i) not in used: return str(i)
    raise RuntimeError("no free sandbox id")


def job_drill(p, g, log, live):
    gid = p["guest"]
    b = backups().get(gid)
    if not b: raise RuntimeError("no backup found for this guest")
    vol, nid = b[-1]["volid"], free_drill_id()
    log(f"restore {vol} into sandbox {nid} with its network UNPLUGGED, start it, check it, delete it")
    if not live: return {"dry": True, "volid": vol, "sandbox": nid}
    t0 = time.time()
    try:
        if g["type"] == "lxc":
            run(["pct", "restore", nid, vol, "--storage", CONF["restore_storage"], "--unique", "1", "--start", "0"], log, timeout=7200)
            cfg = run(["pct", "config", nid])
            for k in re.findall(r"^(net\d+):", cfg, re.M): run(["pct", "set", nid, "--delete", k], log)
            run(["pct", "set", nid, "--onboot", "0"], log)
            run(["pct", "start", nid], log)
            ok = False
            for _ in range(36):
                time.sleep(5)
                if FAKE or subprocess.run(["pct", "exec", nid, "--", "true"], capture_output=True).returncode == 0: ok = True; break
        else:
            run(["qmrestore", vol, nid, "--storage", CONF["restore_storage"], "--unique", "1", "--start", "0"], log, timeout=7200)
            cfg = run(["qm", "config", nid])
            for k, v in re.findall(r"^(net\d+): (.*)$", cfg, re.M):
                run(["qm", "set", nid, f"--{k}", v + ",link_down=1"], log)
            run(["qm", "set", nid, "--onboot", "0"], log)
            run(["qm", "start", nid], log)
            ok = False
            for _ in range(60):
                time.sleep(5)
                if FAKE or subprocess.run(["qm", "agent", nid, "ping"], capture_output=True).returncode == 0: ok = True; break
        took = int(time.time() - t0)
        log(f"sandbox {'BOOTED ✓' if ok else 'did NOT come up ✗'} after {took}s")
        return {"ok": ok, "seconds": took, "volid": vol}
    finally:
        tool = "pct" if g["type"] == "lxc" else "qm"
        run([tool, "stop", nid], log, check=False)
        run([tool, "destroy", nid, "--purge", "1"] + (["--destroy-unreferenced-disks", "1"] if tool == "qm" else []), log, check=False)
        log(f"sandbox {nid} deleted")


def job_known(p, log, live):
    mac, name = str(p.get("mac", "")).upper(), str(p.get("name", ""))[:40]
    if not MAC_RE.match(mac): raise RuntimeError("bad MAC")
    name = re.sub(r"[^A-Za-z0-9 ._'-]", "", name) or "known device"
    log(f"mark {mac} as known: {name}")
    if live:
        RSTATE.setdefault("known_devices", {})[mac] = name; save_rstate()
        for d in NET["devices"]:
            if d["mac"] == mac: d["known"], d["label"] = True, name
    return {"mac": mac, "name": name}


def execute(job):
    log = Log(job)
    t, p = job.get("type"), job.get("params") or {}
    mod = MODULE.get(t)
    if not mod:
        return log.flush("rejected", {"error": "unknown job type"})
    mode = "live" if mod == "session" else CONF["modes"].get(mod, "off")
    if mode == "off":
        return log.flush("rejected", {"error": f"module '{mod}' is switched off on the host"})
    live = mode == "live" and not job.get("dry")
    how = "read-only"
    if t == "unlock" or dangerous(t, p) or ((live or t in NEEDS_CODE_EVEN_DRY) and t not in READ_ONLY):
        ok, how, why = approve(job, t, p, log)
        if not ok:
            log(f"refused: {why}")
            return log.flush("rejected", {"error": why})
        log(f"approved by {how}")
    try:
        if t == "unlock":
            sess = job["session"]
            SESS[sess] = time.time() + CONF["unlock_minutes"] * 60
            for k_ in sorted(SESS, key=SESS.get)[:-10]: SESS.pop(k_, None)          # at most 10 unlocked browsers
            log(f"unlocked this browser for {CONF['unlock_minutes']} minutes")
            res = {"unlocked_until": SESS[sess]}
        elif t == "lock":
            SESS.pop(str(job.get("session")), None); res = {"locked": True}
        elif t == "maint":
            mins = int(p.get("minutes", 0))
            if mins not in (0, 30, 60, 120): raise RuntimeError("bad maintenance length")
            log(f"maintenance mode {'on for ' + str(mins) + ' min' if mins else 'off'}" + ("" if live else " (DRY RUN)"))
            res = {"approved": live, "minutes": mins}
        elif t == "exposure":
            res = {"exposure": collect_exposure(log)}
            try: collect_domain(log)
            except Exception: pass
        elif t == "ip_lookup":
            ip = str(ipaddress.ip_address(str(p.get("ip", ""))))
            if not ipaddress.ip_address(ip).is_global:
                res = {"info": {"org": "private / local network", "country": None, "abuse": 0}}
            else:
                res = {"info": ip_intel(ip)}
            log(f"{ip}: {res['info'].get('org')} · {res['info'].get('country')} · abuse {res['info'].get('abuse')}")
        elif t in ("block_ip", "unblock_ip"):
            ipo = ipaddress.ip_address(str(p.get("ip", "")))
            if not ipo.is_global: raise RuntimeError("only public addresses")
            if str(ipo) == (V11["exposure"] or {}).get("ip"): raise RuntimeError("that is your own home IP")
            if t == "block_ip":
                log(f"Cloudflare: block {ipo}" + ("" if live else " (DRY RUN)"))
                if live:
                    d = cf_api("POST", "", {"mode": "block", "configuration": {"target": "ip6" if ipo.version == 6 else "ip", "value": str(ipo)},
                                            "notes": "Security Command " + time.strftime("%Y-%m-%d")})
                    if not d.get("success"): raise RuntimeError("Cloudflare refused: " + json.dumps(d.get("errors"))[:200])
            else:
                d = cf_api("GET", "?" + urllib.parse.urlencode({"configuration.value": str(ipo)}))
                ids = [x["id"] for x in d.get("result", []) if re.fullmatch(r"[0-9a-f]{32}|abc", x.get("id", ""))]
                log(f"Cloudflare: remove {len(ids)} rule(s) for {ipo}" + ("" if live else " (DRY RUN)"))
                if live:
                    for i in ids: cf_api("DELETE", "/" + i)
            V11T["cf_blocks"] = 0
            res = {"ip": str(ipo)}
        elif t == "svc_restart":
            name = str(p.get("svc", ""))
            if name not in CONF["services"]: raise RuntimeError("service not in the host allow-list")
            log(f"restart {name}" + ("" if live else " (DRY RUN)"))
            res = svc_restart(name, log) if live else {"service": name}
        elif t == "end_sessions":
            log("restart Authelia: every signed-in browser has to sign in again (memory sessions)" + ("" if live else " (DRY RUN)"))
            res = svc_restart("authelia", log) if live else {}
        elif t == "key_known":
            fp = str(p.get("fp", ""))
            if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fp): raise RuntimeError("bad fingerprint")
            if live:
                RSTATE.setdefault("known_keys", {})[fp] = str(p.get("name", ""))[:40]; save_rstate(); KEYS["time"] = 0
            res = {"fp": fp}
        elif t == "key_remove":
            fp, gid = str(p.get("fp", "")), str(p.get("guest", ""))
            if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fp): raise RuntimeError("bad fingerprint")
            if fp in RSTATE.get("known_keys", {}): raise RuntimeError("this key is marked as known: unmark it on the host first")
            gs = guests()
            if gid not in gs: raise RuntimeError("guest not found (the host's keys are removed by hand: /etc/pve/priv/authorized_keys)")
            log(f"remove key {fp} from guest {gid}" + ("" if live else " (DRY RUN)"))
            res = {"out": in_guest(gid, gs[gid]["type"], KEY_RM % fp, log, timeout=60).strip()[-200:]} if live else {}
            if live: KEYS["keys"] = [k for k in KEYS["keys"] if not (k.get("fp") == fp and str(k.get("where")) == gid)]
            KEYS["time"] = 0
        elif t == "passkey_register":
            res = job_passkey_register(p, log, live)
        elif t == "passkey_remove":
            keys = RSTATE.get("passkeys", [])
            if len(keys) <= 0: raise RuntimeError("no passkeys")
            RSTATE["passkeys"] = [k for k in keys if k["id"] != str(p.get("id"))]; save_rstate()
            res = {"removed": len(keys) - len(RSTATE["passkeys"])}
        elif t == "lockdown":
            on = bool(p.get("on")); RSTATE["lockdown"] = on
            if on: SESS.clear()
            save_rstate(); log("LOCKDOWN " + ("ON: every unlocked browser locked, every action refused" if on else "off"))
            res = {"lockdown": on}
        elif t == "heal_set":
            name = str(p.get("name"))
            if name not in HEAL_DEFAULT: raise RuntimeError("unknown self-healing item")
            RSTATE.setdefault("heal_on", {})[name] = bool(p.get("on")); save_rstate(); res = {"name": name, "on": bool(p.get("on"))}
        elif t == "baseline_ok":
            b = RSTATE.get("baselines", {}).get(str(p.get("guest")), {})
            b["new"] = [n for n in b.get("new", []) if n["k"] != str(p.get("item")) and str(p.get("item")) != "ALL"]; save_rstate(); V12T["baselines"] = 0
            res = {"ok": True}
        elif t == "redteam":
            res = {"findings": len(collect_redteam(guests(), log)["findings"])}
        elif t == "compliance_now":
            collect_compliance(guests()); res = {"machines": len(V12["compliance"].get("machines", {}))}
        elif t == "ssh_keep":
            gid = str(p.get("guest")); pend = RSTATE.get("ssh_pending", {})
            if gid not in pend: raise RuntimeError("nothing waiting (it may already have reverted)")
            if live:
                gs = guests(); in_guest(gid, gs[gid]["type"], "rm -f /etc/ssh/sshd_config.d/90-strawhats.conf.sc-prev; echo kept", log, timeout=30)
                pend.pop(gid, None); save_rstate(); V12T["compliance"] = 0
            res = {"kept": gid}
        elif t == "playbook_set":
            name = str(p.get("name"))
            if name not in PLAYBOOK_ACTIONS: raise RuntimeError("unknown playbook")
            RSTATE.setdefault("playbook_auto", {})[name] = bool(p.get("auto")); save_rstate()
            res = {"name": name, "auto": bool(p.get("auto"))}
        elif t == "playbook":
            name, act = str(p.get("name")), str(p.get("action"))
            if act not in PLAYBOOK_ACTIONS.get(name, ()): raise RuntimeError("that playbook can't do that")
            log(f"playbook {name}: {act} {p.get('guest') or p.get('ip') or ''}")
            if act == "block_ip":
                ipo = ipaddress.ip_address(str(p.get("ip", "")))
                if not ipo.is_global: res = {"skipped": "not a public address"}
                else:
                    if live: cf_api("POST", "", {"mode": "block", "configuration": {"target": "ip6" if ipo.version == 6 else "ip", "value": str(ipo)}, "notes": "Security Command playbook " + name})
                    res = {"blocked": str(ipo)}; V11T["cf_blocks"] = 0
            else:
                gid = str(p.get("guest", "")); gs = guests()
                if gid not in gs: raise RuntimeError("unknown guest")
                if act == "snapshot":
                    if live: snapshot_create(gid, gs[gid], "sc-playbook-" + stamp().split("-")[1], log)
                    res = {"snapshot": gid}
                else:
                    res = job_quarantine({"on": True, "why": "playbook " + name}, gs[gid], gid, log, live)
        elif t in ("quarantine", "harden"):
            gid = str(p.get("guest", "")); gs = guests()
            if gid not in gs: raise RuntimeError("unknown guest")
            res = (job_quarantine if t == "quarantine" else job_harden)(p, gs[gid], gid, log, live)
        elif t == "health_now":
            res = {"checks": health_checks()}
        elif t == "tripwires":
            res = job_tripwires(p, log, live)
        elif t == "accept_change":
            key = str(p.get("key", ""))
            cur_keys = {c["key"] for c in INTEG["changes"]}
            if key != "ALL" and key not in cur_keys: raise RuntimeError("no such change")
            log(f"accept change(s): {key}")
            if live:
                base = RSTATE.setdefault("baseline", {})
                for k in (cur_keys if key == "ALL" else {key}):
                    if k in INTEG["files"]: base[k] = INTEG["files"][k]
                    else: base.pop(k, None)
                done_ = cur_keys if key == "ALL" else {key}
                INTEG["changes"] = [c for c in INTEG["changes"] if c["key"] not in done_]
                save_rstate(); INTEG["time"] = 0
            res = {"accepted": key}
        elif t == "autopatch_now":
            log("run tonight's auto-patch now (same rules: snapshot, security updates, health check, auto-rollback)")
            run_autopatch(force=True)
            res = {"report": RSTATE.get("autopatch_last", {}).get("guests")}
        elif t in ("scan_network", "lynis"):
            (network_scan if t == "scan_network" else lynis_scan)(log)
            res = {"done": True}
        elif t == "update":
            res = job_update_many(p, log, live)
        elif t == "known_device":
            res = job_known(p, log, live)
        elif t == "silence":
            g = str(p.get("guest", ""))
            mins = int(p.get("minutes", 0))
            if mins not in (30, 60, 120) or not (ID_RE.match(g) or g == "host"): raise RuntimeError("bad silence request")
            log(f"{'approved' if live else 'DRY RUN'}: silence alerts for {g} for {mins} minutes")
            res = {"approved": live, "guest": g, "minutes": mins}
        else:
            gid = str(p.get("guest", ""))
            gs = guests()
            if not ID_RE.match(gid) or gid not in gs: raise RuntimeError("unknown guest")
            g = gs[gid]
            res = {"snapshot": job_snapshot, "power": job_power,
                   "backup": job_backup, "drill": job_drill}[t](p, g, log, live)
        if t in ("update", "autopatch_now", "snapshot") and live:
            PKGS["time"] = 0                       # refresh package lists right after a change
        res = dict(res or {}, live=live, approval=how)
        log("finished" + ("" if live else " (dry run)"))
        log.flush("done", res)
    except Exception as e:
        log(f"FAILED: {e}")
        log.flush("failed", {"error": _clean_err(e)[:300], "live": live, "approval": how})


# ------------------------------------------------------------------ fake Proxmox for testing
def fake(args):
    a = " ".join(args)
    if "90-strawhats.conf" in a and "SSHD-LISTENING" in a:
        return "SSHD-LISTENING\n"                      # fake guest: sshd -t passed and sshd is back on :22
    if args[:2] == ["pct", "list"]:
        return "VMID Status Lock Name\n103 running wikijs\n104 running docs-automation\n106 running edge\n"
    if args[:2] == ["qm", "list"]:
        return " VMID NAME STATUS MEM(MB) BOOTDISK(GB) PID\n 100 Monitoring running 8192 32.00 1\n 102 immich running 8192 55.00 2\n 105 pbs running 4096 32.00 3\n"
    if args[:2] == ["qm", "config"]:
        if args[2] == "105": return "scsi0: local-zfs:vm-105-disk-0,size=32G\nscsi1: /dev/disk/by-id/ata-X,backup=0\nscsi2: local-zfs:vm-105-disk-1,size=32G\n"
        return "scsi0: local-zfs:vm-%s-disk-0,size=32G\nnet0: virtio=BC:24:11:00:00:01,bridge=vmbr0\n" % args[2]
    if args[:2] == ["pvesm", "path"]: return "/dev/zvol/vm_storage/" + args[2].split(":")[1] + "\n"
    if args[:2] == ["pvesm", "list"]:
        return "Volid Format Type Size VMID\npbs-ssd:backup/vm/100/2026-12-12T01:00:05Z pbs-vm backup 34359738368 100\npbs-ssd:backup/ct/103/2026-12-12T01:02:11Z pbs-ct backup 2147483648 103\npbs-ssd:backup/vm/102/2026-12-12T01:04:01Z pbs-vm backup 59055800320 102\n"
    if "listsnapshot" in a: return "`-> sc-upd-20261210-0300 2026-12-10 03:00:12 security command\n `-> current You are here!\n"
    if args[0] == "zfs" and args[1] == "list": return "%s@pre-ki36\t1796500000\n" % args[-1]
    if args[0] == "nmap":
        return ('<nmaprun><host><status state="up"/><address addr="192.168.1.1" addrtype="ipv4"/><address addr="AA:BB:CC:00:00:01" addrtype="mac" vendor="Sky"/></host>'
                '<host><status state="up"/><address addr="192.168.1.38" addrtype="ipv4"/><address addr="AA:BB:CC:00:00:38" addrtype="mac" vendor="Intel"/></host>'
                '<host><status state="up"/><address addr="192.168.1.57" addrtype="ipv4"/><address addr="DE:AD:BE:EF:00:57" addrtype="mac" vendor="' + os.environ.get("SC_FAKE_VENDOR", "Unknown") + '"/></host>'
                '<host><status state="up"/><address addr="192.168.1.100" addrtype="ipv4"/></host></nmaprun>')
    if "apt-get -s" in a:
        return ("Inst libssl3t64 [3.5.1-1] (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])\n"
                "Inst curl [8.14.1-2] (8.14.1-2+deb13u1 Debian-Security:13/stable-security [amd64])\n"
                "Inst tzdata [2025b-4] (2025c-0+deb13u1 Debian:13.3/stable [all])\n")
    if "apt-get install" in a: return "Setting up libssl3t64 ...\nREBOOT-REQUIRED\n"
    return ""


# ------------------------------------------------------------------ main loop
def setup():
    os.makedirs(ETC, mode=0o700, exist_ok=True)
    os.chmod(ETC, 0o700)
    if not os.path.exists(TOKEN_FILE):
        with open(os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f: f.write(secrets.token_hex(32))
        print("runner token created:", TOKEN_FILE)
    if not os.path.exists(CONF_FILE):
        with open(os.open(CONF_FILE, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f: json.dump(DEFAULT_CONF, f, indent=2)
        print("config created (all action modules in DRY RUN):", CONF_FILE)
    if os.path.exists(TOTP_FILE):
        print("TOTP secret already exists - not shown again. Delete", TOTP_FILE, "and re-run --setup to make a new one."); return
    sec = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    with open(os.open(TOTP_FILE, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f: f.write(sec)
    print("\nAdd this to your authenticator app (manual entry, time-based, 6 digits, SHA1).")
    print("Account: STRAWHATS control   Key:", " ".join(sec[i:i + 4] for i in range(0, len(sec), 4)))
    print("This is shown ONCE. Do not paste it anywhere else.\n")


INV_NOW = threading.Event()


def sweeper():
    """v11.0.1: the slow read-only sweep (scans, firewall rules, outside checks...) runs here,
    so jobs are picked up within seconds even while it works."""
    while True:
        t0 = time.time()
        try:
            api("/api/runner/inventory", inventory(), timeout=60)
        except Exception as e:
            print("sweep:", _clean_err(e)[:200], flush=True)
        if time.time() - t0 > 120: print(f"sweep took {int(time.time() - t0)} s", flush=True)
        INV_NOW.wait(max(5, CONF["inventory_seconds"] - (time.time() - t0)))
        INV_NOW.clear()


QUICK_LOCK = threading.Lock()


def quick_push():
    """12.0.2: right after a job, send the page an inventory built from what the runner already knows
    (no slow scans), so approved / named / removed items update within seconds, not at the next sweep."""
    if not QUICK_LOCK.acquire(blocking=False): return
    try:
        api("/api/runner/inventory", inventory(collect=False), timeout=30)
    except Exception as e:
        print("quick report:", _clean_err(e)[:200], flush=True)
    finally:
        QUICK_LOCK.release()


def decoy_watch():
    """12.0.1: a decoy touch reaches the page within ~20 s instead of waiting for the slow sweep."""
    seen = None
    while True:
        time.sleep(20)
        try:
            gs = guests()
            collect_decoy(gs)
            n = len((V12.get("decoy") or {}).get("hits") or [])
            last = ((V12.get("decoy") or {}).get("hits") or [{}])[-1:]
            key = (n, json.dumps(last))
            if seen is not None and key != seen:
                api("/api/runner/inventory", {"partial_v12": {"decoy": V12["decoy"]}}, timeout=20)
            seen = key
        except Exception as e:
            print("decoy watch:", _clean_err(e)[:200], flush=True)


def main():
    global TOKEN
    if "--setup" in sys.argv: return setup()
    TOKEN = open(TOKEN_FILE).read().strip()
    print(f"STRAWHATS runner {VERSION} started · modes:", CONF["modes"], flush=True)
    threading.Thread(target=sweeper, daemon=True).start()
    threading.Thread(target=decoy_watch, daemon=True).start()
    while True:
        try:
            run_autopatch()
        except Exception as e:
            print("autopatch:", str(e)[:200], flush=True)
        try:
            pl = api("/api/runner/poll?ch=" + ",".join(new_challenges()))
            GEO_WANTED[:] = [x for x in (pl.get("geo") or []) if isinstance(x, str)][:25]
            if isinstance(pl.get("maint_until"), (int, float)): RSTATE["maint_until"] = pl["maint_until"]
            ssh_watchdog()
            for job in pl.get("jobs", []):
                execute(job)
                if job.get("type") not in ("ip_lookup",):
                    threading.Thread(target=quick_push, daemon=True).start()   # page updates in seconds
                INV_NOW.set()                 # full refresh soon after a change
        except Exception as e:
            print("runner loop:", _clean_err(e)[:200], flush=True)
        time.sleep(3)


if __name__ == "__main__":
    main()

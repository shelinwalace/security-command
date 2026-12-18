#!/usr/bin/env python3
"""STRAWHATS SECURITY COMMAND v11: the web app (VM 100, user seccmd, no privileges).

Python standard library only. Serves the app (static/), a JSON API and keeps history in SQLite.
It has no power of its own: every change is a job that the host runner checks and runs.
Run with --demo to use built-in sample data (no Prometheus, Loki or runner needed).
"""
import base64, hashlib, hmac, ipaddress, json, os, re, secrets, sqlite3, sys, threading, time, urllib.parse, urllib.request
VERSION = "13.0.4"
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
CFG = json.load(open(os.path.join(HERE, "config.json")))
DEMO = "--demo" in sys.argv
STATE = {"model": None, "error": "starting", "updated": 0}
LAST_RAW = {}
LOCK = threading.Lock()
STATE_DIR = os.environ.get("STATE_DIRECTORY") or os.path.join(HERE, "state")
STATE_FILE = os.path.join(STATE_DIR, "state.json")
ACKS = set()
SCORE_HISTORY = []   # [[epoch, score], ...] hourly, 30 days
EVENTS = []          # newest first: {"t": epoch, "level": ok|info|warn|bad, "kind": str, "msg": str}
PREV = {}

Q = {
    "fw": "strawhats_sec_firewall_active",
    "upd": "strawhats_sec_updates_pending",
    "sec": "strawhats_sec_security_updates",
    "port": "strawhats_sec_listen_port",
    "chk": "strawhats_sec_guest_check_ok",
    "running": "strawhats_sec_guest_running",
    "pkg": "strawhats_sec_pending_pkg",
    "drops24": "sum by (guest) (increase(strawhats_sec_fw_drops_total[24h]))",
    "ts": "strawhats_sec_tailscale_peer",
    "exp_ts": "max(strawhats_sec_exporter_timestamp_seconds)",
    "guest_up": 'pve_up{id=~"qemu/.*|lxc/.*"}',
    "firing": 'ALERTS{alertstate="firing",alertname!="Watchdog"}',
    "since": 'ALERTS_FOR_STATE{alertname!="Watchdog"}',
    "backup_ok": "max(strawhats_backup_job_last_success)",
    "backup_ts": "max(strawhats_backup_last_timestamp_seconds)",
    "verify_bad": "max(strawhats_backup_failed_verify_any)",
    "offsite_ts": "max(strawhats_offsite_last_timestamp_seconds)",
    "snapshots": "sum(strawhats_backup_snapshot_count)",
    "cert_days": "(min(traefik_tls_certs_not_after) - time()) / 86400",
    "traefik_up": 'max(up{job="traefik"})',
    "authelia_up": 'max(up{job="authelia"})',
    "zfs_ok": "min(strawhats_zpool_healthy)",
    "login_ok_24h": 'sum(increase(authelia_authn{success="true"}[24h])) or vector(0)',
    "login_bad_24h": 'sum(increase(authelia_authn{success="false"}[24h])) or vector(0)',
    "login_bad_7d": 'sum(increase(authelia_authn{success="false"}[7d])) or vector(0)',
}
STREAK_Q = "avg_over_time(strawhats_backup_job_last_success[1d])"   # 13.0.1: a few minutes of 0 after a restart no longer break the streak
BACKUP_ALERT = re.compile(r"(Backup|Offsite|PBS|Verify|Datastore)", re.I)
# 13.0: plain-English meaning of the lab's own alert rules (shown on the machine page; the AI can explain more)
ALERT_INFO = {
    "STRAWHATSOffsiteTooOld": "The off-site (B2) copy is older than its limit. Run the off-site copy (Backups or Welcome back).",
    "STRAWHATSBackupTooOld": "The newest backup is older than its limit. Run a backup now.",
    "ProxmoxGuestStopped": "A VM or container is stopped. Start it, or ignore if you stopped it on purpose.",
    "ProxmoxGuestHighMemory": "A guest has used over 90% of its memory for 15 minutes.",
    "SystemdServiceFailed": "A service on a machine failed. Its name is in the alert; check its log.",
    "LogsStoppedArriving": "Fewer machines than expected sent logs in the last hour: Alloy or a machine stopped.",
    "OutOfMemoryKill": "The kernel killed a process because memory ran out.",
    "STRAWHATSNVMeHighTemperature": "The NVMe drives are running hot: check the NVMe fan and the fan mode.",
    "STRAWHATSZFSPoolDegraded": "The ZFS mirror lost a disk. Act now: the data has no second copy.",
    "AutheliaDown": "The login service is down: every *.lab page fails until it is back.",
}
TREND_Q = {
    "sec_updates_7d": ("sum(strawhats_sec_security_updates)", 168, 3600),
    "drops_24h": ("sum(increase(strawhats_sec_fw_drops_total[1h]))", 24, 3600),
    "logins_ok_24h": ('sum(increase(authelia_authn{success="true"}[1h]))', 24, 3600),
    "logins_bad_24h": ('sum(increase(authelia_authn{success="false"}[1h]))', 24, 3600),
}
TRENDS = {"data": {}, "time": 0}


def prom(query):
    url = f"{CFG['prometheus_url']}/api/v1/query?" + urllib.parse.urlencode({"query": query})
    with urllib.request.urlopen(url, timeout=8) as r:
        body = json.load(r)
    if body.get("status") != "success":
        raise RuntimeError(body.get("error", "prometheus error"))
    return body["data"]["result"]


def prom_range(query, hours, step):
    end = time.time()
    url = f"{CFG['prometheus_url']}/api/v1/query_range?" + urllib.parse.urlencode(
        {"query": query, "start": end - hours * 3600, "end": end, "step": step})
    with urllib.request.urlopen(url, timeout=10) as r:
        body = json.load(r)
    res = body.get("data", {}).get("result", [])
    return [float(v) for _, v in res[0]["values"]] if res else []


def scalar(res):
    try:
        return float(res[0]["value"][1])
    except Exception:
        return None


def fetch():
    raw = {}
    for k, q in Q.items():
        try:
            raw[k] = prom(q)
        except Exception:
            raw[k] = None
    if time.time() - TRENDS["time"] > 300:
        t = {}
        for k, (q, hrs, step) in TREND_Q.items():
            try: t[k] = prom_range(q, hrs, step)
            except Exception: t[k] = []
        TRENDS.update(data=t, time=time.time())
    try:
        raw["streak"] = prom_range(STREAK_Q, 24 * 60, 86400)
    except Exception:
        raw["streak"] = []
    return raw


# ------------------------------------------------------------------ demo data (shaped like the lab)
T0 = time.time()
NAMES_DEMO = {"100": "monitoring", "102": "immich", "103": "wikijs", "104": "docs-automation", "105": "pbs", "106": "edge"}


def demo_raw():
    now = T0
    def v(labels, val):
        return {"metric": labels, "value": [now, str(val)]}
    ids = ["host", "100", "102", "103", "104", "105", "106"]
    upd = {"host": 43, "100": 34, "102": 32, "103": 66, "104": 64, "105": 21, "106": 0}
    sec = {"host": 30, "100": 9, "102": 9, "103": 40, "104": 42, "105": 19, "106": 0}
    ports = {"host": [22, 111, 139, 445, 2049, 3128, 8006, 9100, 34779, 40369], "100": [22, 3000, 3100, 8085],
             "102": [22, 111, 2283], "103": [80, 443], "104": [8443], "105": [22, 111, 8007], "106": [80, 443, 8082]}
    pv = [{"metric": {"id": f"{'lxc' if i in ('103','104','106') else 'qemu'}/{i}"}, "value": [now, "1"]} for i in ids[1:]]
    ts = [("strawhats", "linux", 1), ("edgerouter-x-sfp-6-port", "linux", 1), ("iphone", "iOS", 1),
          ("desktop-pc", "windows", 1), ("macbook", "macOS", 0), ("remote-node", "linux", 0)]
    return {
        "fw": [v({"guest": i}, 1) for i in ids] + [v({"guest": "107"}, 0)], "upd": [v({"guest": i}, upd[i]) for i in ids] + [v({"guest": "107"}, 5)],
        "sec": [v({"guest": i}, sec[i]) for i in ids],
        "port": [v({"guest": i, "port": str(p)}, 1) for i in ids for p in ports[i]] + [v({"guest": "107", "port": p}, 1) for p in ("22", "11434", "8080")],
        "chk": [v({"guest": i}, 1) for i in ids] + [v({"guest": "107", "name": "ai-ollama", "type": "qemu"}, 1)],
        "running": [v({"guest": i, "name": NAMES_DEMO.get(i, i), "type": "lxc" if i in ("103", "104", "106") else "qemu"}, 1) for i in ids[1:]]
                   + [v({"guest": "107", "name": "ai-ollama", "type": "qemu"}, 1), v({"guest": "101", "name": "old-k8s", "type": "qemu"}, 0)],
        "ts": [v({"name": n, "os": o}, on) for n, o, on in ts],
        "exp_ts": [v({}, now - 120)], "guest_up": pv, "firing": [], "since": [],
        "backup_ok": [v({}, 1)], "backup_ts": [v({}, now - 9500)], "verify_bad": [v({}, 0)],
        "offsite_ts": [v({}, now - 20000)], "snapshots": [v({}, 54)], "cert_days": [v({}, 84.6)],
        "traefik_up": [v({}, 1)], "authelia_up": [v({}, 1)], "zfs_ok": [v({}, 1)],
        "login_ok_24h": [v({}, 3)], "login_bad_24h": [v({}, 0)], "login_bad_7d": [v({}, 0)],
        "streak": [1.0] * 14,
        "pkg": [v({"guest": "103", "pkg": p}, 1) for p in ("libssl3t64", "openssl", "libc6", "nodejs", "curl")] + [v({"guest": "105", "pkg": p}, 1) for p in ("proxmox-backup-server", "libssl3t64", "zfsutils-linux")],
        "drops24": [v({"guest": "102"}, 4), v({"guest": "105"}, 23), v({"guest": "100"}, 11)],
    }


# ------------------------------------------------------------------ build the model the page draws
def by_guest(res):
    out = {}
    for r in res or []:
        g = r["metric"].get("guest")
        if g is not None:
            out[g] = float(r["value"][1])
    return out


# ------------------------------------------------------------------ storage: one SQLite file in the state directory
DB_FILE = os.path.join(STATE_DIR, "security-command.db")
DBL = threading.Lock()
SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, t REAL NOT NULL, level TEXT, kind TEXT, msg TEXT);
CREATE INDEX IF NOT EXISTS events_t ON events(t);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, t REAL NOT NULL, kind TEXT, msg TEXT, job TEXT, who TEXT, src TEXT, approval TEXT);
CREATE INDEX IF NOT EXISTS audit_t ON audit(t);
CREATE TABLE IF NOT EXISTS attacks(id INTEGER PRIMARY KEY, t REAL NOT NULL, ip TEXT, country TEXT, action TEXT, host TEXT, path TEXT, source TEXT, layer TEXT, UNIQUE(t, ip, path));
CREATE INDEX IF NOT EXISTS attacks_t ON attacks(t);
CREATE INDEX IF NOT EXISTS attacks_ip ON attacks(ip);
CREATE TABLE IF NOT EXISTS logins(id INTEGER PRIMARY KEY, t REAL NOT NULL, ip TEXT, user TEXT, step TEXT, failed INTEGER, msg TEXT, UNIQUE(t, ip, step));
CREATE INDEX IF NOT EXISTS logins_t ON logins(t);
CREATE TABLE IF NOT EXISTS ipinfo(ip TEXT PRIMARY KEY, t REAL, data TEXT);
CREATE TABLE IF NOT EXISTS uptime(day TEXT, name TEXT, ok INTEGER, total INTEGER, PRIMARY KEY(day, name));
CREATE TABLE IF NOT EXISTS score(t REAL PRIMARY KEY, score INTEGER);
"""


def db():
    c = sqlite3.connect(DB_FILE, timeout=10, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


DBC = None


def q(sql, args=(), one=False):
    """All SQL goes through here, always with ? parameters (never string-built)."""
    with DBL:
        cur = DBC.execute(sql, args)
        rows = cur.fetchall() if sql.lstrip().upper().startswith(("SELECT", "WITH")) else None
        if rows is None: DBC.commit()
    if rows is None: return None
    rows = [dict(r) for r in rows]
    return (rows[0] if rows else None) if one else rows


def kv_get(k, default=None):
    r = q("SELECT v FROM kv WHERE k=?", (k,), one=True)
    try: return json.loads(r["v"]) if r else default
    except Exception: return default


def kv_set(k, v):
    q("INSERT INTO kv(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, json.dumps(v)))


def db_open():
    global DBC
    os.makedirs(STATE_DIR, exist_ok=True)
    DBC = db()
    with DBL:
        DBC.executescript(SCHEMA)
    os.chmod(DB_FILE, 0o600)
    migrate_v10()


def migrate_v10():
    """Pull history from the v10 JSON files into the database and leave them in place (rollback-safe).
    Runs again after a rollback + reinstall, taking only what v10 wrote since the last import."""
    since = float(kv_get("migrated_v10", 0) or 0)
    try:
        if since and os.path.getmtime(STATE_FILE) <= since: return
    except OSError:
        if since: return
    try:
        d = json.load(open(STATE_FILE))
        for e in d.get("events", []):
            if e["t"] > since: q("INSERT INTO events(t, level, kind, msg) VALUES(?,?,?,?)", (e["t"], e["level"], e["kind"], e["msg"]))
        for t, sc in d.get("score_history", []):
            q("INSERT OR IGNORE INTO score(t, score) VALUES(?,?)", (t, sc))
        if not since: kv_set("acks", d.get("acks", []))
    except Exception:
        pass
    try:
        for l in open(os.path.join(STATE_DIR, "audit.log")).read().splitlines()[-5000:]:
            e = json.loads(l)
            if e["t"] > since: q("INSERT INTO audit(t, kind, msg, job) VALUES(?,?,?,?)", (e["t"], e["kind"], e["msg"], e.get("job")))
    except Exception:
        pass
    kv_set("migrated_v10", time.time())


def prune_db():
    cut = time.time() - CFG.get("history_days", 90) * 86400
    for tbl in ("events", "audit", "attacks", "logins", "score"):
        q(f"DELETE FROM {tbl} WHERE t < ?", (cut,))          # table names are fixed literals, not input
    q("DELETE FROM ipinfo WHERE t < ?", (time.time() - 7 * 86400,))


def add_event(level, kind, msg, t=None):
    e = {"t": t or time.time(), "level": level, "kind": kind, "msg": str(msg)[:300]}
    EVENTS.insert(0, e)
    EVENTS.sort(key=lambda e: -e["t"])
    del EVENTS[60:]
    if DBC is not None:
        q("INSERT INTO events(t, level, kind, msg) VALUES(?,?,?,?)", (e["t"], level, kind, e["msg"]))


def load_state():
    EVENTS[:] = q("SELECT t, level, kind, msg FROM events ORDER BY t DESC LIMIT 60")
    ACKS.update(kv_get("acks", []))
    SCORE_HISTORY[:] = [[r["t"], r["score"]] for r in q("SELECT t, score FROM score ORDER BY t")]
    inv = kv_get("inventory")
    if inv:
        INVENTORY.update(data=inv.get("data"), time=inv.get("time", 0))


def clean_passkey_text():
    """12.0.1: older versions wrote the passkey registration data into event and audit text. Replace it."""
    q("UPDATE audit SET msg = 'passkey added' WHERE msg LIKE 'passkey_register %'")
    q("DELETE FROM events WHERE kind = 'ACTION' AND (msg LIKE 'passkey_register %' OR msg LIKE 'unlock %' OR msg LIKE 'lock %')")


def load_audit():
    AUDIT[:] = q("SELECT t, kind, msg, job, who, src, approval FROM audit ORDER BY t DESC LIMIT 100")


def save_state():
    if DBC is None: return
    try:
        kv_set("acks", sorted(ACKS))
        if SCORE_HISTORY:
            q("INSERT OR IGNORE INTO score(t, score) VALUES(?,?)", tuple(SCORE_HISTORY[-1]))
    except Exception:
        pass


def save_inventory():
    if INVENTORY["data"] and time.time() - kv_get("inventory_saved", 0) > 300:
        kv_set("inventory", {"data": INVENTORY["data"], "time": INVENTORY["time"]}); kv_set("inventory_saved", time.time())


CHECK_INFO = {
    "Zero open ports": ("Nothing on the internet can start a connection into your house. Every remote path (Tailscale, Cloudflare Tunnel) is an outbound connection.",
                        "Ticks automatically from the outside check (Exposure page): the internet must see no open ports on your home IP. Keep the ISP router with no port forwards and no DMZ."),
    "Guest firewalls": ("Each guest only accepts its own service ports, from the machines that need them (KI-29).",
                        "If one is off: VM 100 -> sudo systemctl restart vm100-firewall. Others, on the host -> /root/fw-deploy.sh test, then check, then keep."),
    "2FA + SSO": ("Every *.lab page needs password + TOTP through Authelia before the app even sees you.",
                  "Ticks automatically while Traefik and Authelia are up."),
    "Tailscale ACL": ("Only you (tailnet admin) can reach anything. Anyone invited later gets nothing until a rule is added.",
                      "Tailscale admin console -> Access controls. Manual tick in config.json."),
    "Encrypted off-site": ("A client-side encrypted copy of every backup lives in Backblaze B2, away from the house.",
                           "Ticks automatically while the B2 sync is less than 36 hours old."),
    "Auto security updates": ("AI tools turn a published patch into a working exploit in days, so patches can't wait for 'when I remember'.",
                              "unattended-upgrades (security only) on every guest, weekly check for the host and Docker images. Then set auto_security_updates to true in config.json."),
    "All LAN devices known": ("A device you don't recognise on your home network is the first sign of an intruder, or of a forgotten gadget nobody patches.",
                              "Ticks automatically when every device found by the network scan is named in known_ips. Unknown ones show in the Network panel."),
    "Egress firewall": ("An attacker inside can't download tools, call home or upload your data if guests may only talk out to what they need.",
                        "Outbound allow-lists in each guest firewall (to-do). Then set egress_firewall to true."),
    "Tripwires": ("Fake files, accounts and ports that nothing legitimate ever touches. Automated tools grab everything, so they trip them fast.",
                  "Canary files + honeypot ports that alert ntfy (to-do). Then set tripwires to true."),
    "Host change detect": ("The Proxmox host is the crown. Any unexpected change to its system files or config is the alarm.",
                           "AIDE file-integrity checks with a daily alert (to-do). Then set host_change_detection to true."),
}


def build(raw):
    now = time.time()
    names = CFG["names"]
    fw, upd, sec, chk = by_guest(raw["fw"]), by_guest(raw["upd"]), by_guest(raw["sec"]), by_guest(raw["chk"])
    ports = {}
    for r in raw["port"] or []:
        ports.setdefault(r["metric"]["guest"], []).append(int(r["metric"]["port"]))
    pkgs, drops24 = {}, by_guest(raw.get("drops24"))
    for r in raw.get("pkg") or []:
        pkgs.setdefault(r["metric"]["guest"], []).append(r["metric"]["pkg"])
    up = {}
    for r in raw["guest_up"] or []:
        up[r["metric"].get("id", "").split("/")[-1]] = float(r["value"][1])
    firing = raw["firing"] or []
    since_of = {}
    for r_ in raw.get("since") or []:
        m_ = r_["metric"]; since_of[(m_.get("alertname"), m_.get("instance"), m_.get("name"), m_.get("host"))] = float(r_["value"][1])
    alerts_by_guest, alert_rows, backup_alerts = {}, {}, []
    for a in firing:
        m = a["metric"]
        row = {"name": str(m.get("alertname", "?"))[:80], "sev": str(m.get("severity", ""))[:20],
               "since": since_of.get((m.get("alertname"), m.get("instance"), m.get("name"), m.get("host"))),
               "summary": ALERT_INFO.get(m.get("alertname"), "")}
        if BACKUP_ALERT.search(row["name"]):          # 13.0: one backup problem is not a problem on every guest
            if not any(x["name"] == row["name"] for x in backup_alerts): backup_alerts.append(dict(row, count=1))
            else: next(x for x in backup_alerts if x["name"] == row["name"])["count"] += 1
            continue
        key = next((g for g, n in names.items() if n in (m.get("host"), m.get("instance", "").split(":")[0], m.get("name"))), "host")
        alerts_by_guest[key] = alerts_by_guest.get(key, 0) + 1
        if not any(x["name"] == row["name"] for x in alert_rows.setdefault(key, [])): alert_rows[key].append(row)

    def unexpected(g):
        exp = set(CFG["expected_ports"].get(g, []))
        dyn = CFG["host_dynamic_ports_from"] if g == "host" else 10**9
        return sorted(p for p in ports.get(g, []) if p not in exp and p < dyn)

    # discover guests from the exporter (every VM/LXC on the host), plus anything Proxmox reports
    meta = {}
    for r in raw.get("running") or []:
        m_ = r["metric"]; meta[m_["guest"]] = {"name": m_.get("name", m_["guest"]), "type": m_.get("type", "qemu"), "running": r["value"][1] == "1"}
    for g in set(chk) | set(fw) | set(up):
        if g != "host" and g not in meta:
            meta[g] = {"name": names.get(g, g), "type": "qemu", "running": up.get(g, 1) == 1}
    inv = INVENTORY["data"] or {}
    apps = {}
    for c in (inv.get("health") or {}).get("checks", []):
        apps.setdefault(c["guest"], []).append({"name": c["name"], "ok": c["ok"], "code": c["code"], "ms": c["ms"]})
    guests = []
    for g in sorted(meta, key=lambda x: int(x) if x.isdigit() else 0):
        mt = meta[g]
        reviewed = g in CFG["expected_ports"]
        running = mt["running"] and up.get(g, 1) == 1
        fwok = fw.get(g) == 1
        st, reasons = "ok", []
        if not running:
            st = "off"; reasons.append("stopped")
        else:
            if not reviewed: st = "bad"; reasons.append("NEW GUEST · not reviewed")
            if not fwok: st = "bad"; reasons.append("firewall OFF")
            if chk.get(g, 0) != 1: st = "warn" if st == "ok" else st; reasons.append("check failed (agent?)")
            if reviewed and unexpected(g): st = "bad"; reasons.append("new port " + ",".join(map(str, unexpected(g))))
            if alerts_by_guest.get(g): st = "bad"; reasons.append("alert: " + ", ".join(x["name"] for x in alert_rows.get(g, []))[:120])
            down = [a["name"] for a in apps.get(g, []) if not a["ok"]]
            if down: st = "bad"; reasons.append("app down: " + ", ".join(down))
            if (sec.get(g) or 0) > 0 and st == "ok": st = "warn"; reasons.append(f"{int(sec[g])} security updates")
        ack_key = f"{g}:updates" if st == "warn" and (sec.get(g) or 0) > 0 else None
        acked = bool(ack_key and ack_key in ACKS)
        kind = "LXC" if mt["type"] == "lxc" else "VM"
        title = CFG["titles"].get(g, f"{kind} {g} {mt['name']}")
        sub = CFG["subtitles"].get(g, "NEW · not reviewed" if not reviewed else mt["name"])
        guests.append({"id": g, "name": mt["name"], "title": title, "sub": sub, "type": mt["type"],
                       "up": running, "fw": fwok, "upd": int(upd.get(g) or 0), "sec": int(sec.get(g) or 0),
                       "ports": sorted(ports.get(g, [])), "unexpected": unexpected(g) if reviewed else sorted(ports.get(g, [])),
                       "reviewed": reviewed, "alerts": alerts_by_guest.get(g, 0), "alert_rows": alert_rows.get(g, []), "state": st, "reasons": reasons,
                       "expected": CFG["expected_ports"].get(g), "pkgs": sorted(pkgs.get(g, [])), "apps": apps.get(g, []), "drops24": int(round(drops24.get(g) or 0)),
                       "ack_key": ack_key, "acked": acked, "ip": CFG.get("ips", {}).get(g, ""),
                       "fix": fixes(g, mt["type"], st, reasons, reviewed, fwok, sec.get(g) or 0, unexpected(g) if reviewed else [])})
    host = {"apps": apps.get("host", []), "pkgs": sorted(pkgs.get("host", [])), "fw": fw.get("host") == 1, "upd": int(upd.get("host") or 0), "sec": int(sec.get("host") or 0),
            "unexpected": unexpected("host"), "zfs": scalar(raw["zfs_ok"]) == 1, "alerts": alerts_by_guest.get("host", 0)}

    known = set(CFG["known_tailscale"])
    tail = [{"name": r["metric"].get("name"), "os": r["metric"].get("os"), "online": r["value"][1] == "1",
             "new": r["metric"].get("name") not in known} for r in raw["ts"] or []]
    tail = [t for t in tail if t["name"] != "strawhats"]
    new_devices = sum(1 for t in tail if t["new"])

    backup_ok = scalar(raw["backup_ok"]) == 1
    backup_ts, offsite_ts = scalar(raw["backup_ts"]), scalar(raw["offsite_ts"])
    # 13.0.3: "last backup" = the OLDEST of each guest's newest backup. The metric is the newest backup of anything,
    # and the host's own config backup runs right after every boot, which made old guest backups look fresh.
    try:
        nob = set(str(x) for x in ((inv.get("policy") or {}).get("no_backup") or []))
        per = []
        for gid, gi in (inv.get("guests") or {}).items():
            if str(gid) in nob or not isinstance(gi, dict): continue
            bks = gi.get("backups") or []
            per.append(max((float(b.get("time") or 0) for b in bks if isinstance(b, dict)), default=0.0))
        if per: backup_ts = min(per) or None
    except Exception:
        pass
    streak = 0
    for x in reversed(raw.get("streak") or []):
        if x >= 0.5: streak += 1
        else: break
    sec_total = sum(int(v or 0) for v in sec.values())
    cert = scalar(raw["cert_days"])
    m = dict(CFG["manual_checks"])
    modes = inv.get("modes") or {}
    integ = inv.get("integrity") or {}
    trip = inv.get("tripwires") or {}
    if modes.get("autopatch") == "live": m["auto_security_updates"] = True
    if modes.get("integrity") == "live" and integ.get("baseline"): m["host_change_detection"] = True
    if trip.get("deployed") and HONEY["listening"]: m["tripwires"] = True
    exp = inv.get("exposure") or {}
    if exp.get("time") and not exp.get("error") and now - exp["time"] < 2 * 86400:
        m["zero_open_ports"] = not exp.get("ports")          # proven from outside (Shodan InternetDB), not just a tick
    all_fw = host_fw_ok = fw.get("host") == 1
    all_fw = all_fw and all(g["fw"] for g in guests if g["up"])
    sso = scalar(raw["authelia_up"]) == 1 and scalar(raw["traefik_up"]) == 1
    offsite_fresh = offsite_ts is not None and now - offsite_ts < CFG["offsite_max_age_hours"] * 3600
    lan_unknown = [d for d in ((INVENTORY["data"] or {}).get("network") or {}).get("devices", []) if not d.get("known")]
    lan_scanned = bool(((INVENTORY["data"] or {}).get("network") or {}).get("devices"))
    checklist = [
        {"name": "Zero open ports", "ok": m["zero_open_ports"], "auto": False},
        {"name": "Guest firewalls", "ok": all_fw, "auto": True},
        {"name": "2FA + SSO", "ok": sso, "auto": True},
        {"name": "Tailscale ACL", "ok": m["tailscale_acl"], "auto": False},
        {"name": "Encrypted off-site", "ok": offsite_fresh, "auto": True},
        {"name": "Auto security updates", "ok": m["auto_security_updates"], "auto": False},
        {"name": "All LAN devices known", "ok": lan_scanned and not lan_unknown, "auto": True},
        {"name": "Egress firewall", "ok": m["egress_firewall"], "auto": False},
        {"name": "Tripwires", "ok": m["tripwires"], "auto": False},
        {"name": "Host change detect", "ok": m["host_change_detection"], "auto": False},
    ]
    health = [
        {"name": "No firing alerts", "ok": len(firing) == 0},
        {"name": "Backup in last 26 h", "ok": backup_ok and backup_ts is not None and now - backup_ts < CFG["backup_max_age_hours"] * 3600},
        {"name": "No security updates waiting", "ok": sec_total == 0},
        {"name": "Certificate > 14 days", "ok": cert is not None and cert > 14},
    ]
    for c in checklist:
        c["why"], c["how"] = CHECK_INFO.get(c["name"], ("", ""))
        c["points"] = 8
    for hh in health:
        hh["points"] = 5
    score = 8 * sum(1 for c in checklist if c["ok"]) + 5 * sum(1 for h in health if h["ok"])
    if not SCORE_HISTORY or now - SCORE_HISTORY[-1][0] >= 3600:
        SCORE_HISTORY.append([now, score]); del SCORE_HISTORY[:-2200]

    recent_trips = [h for h in HONEY["hits"] if now - h["t"] < 86400]
    host_down = [a["name"] for a in host["apps"] if not a["ok"]]
    bad = [g for g in guests if g["state"] == "bad"] or ([1] if not host["fw"] or host["unexpected"] or new_devices or lan_unknown
                                                         or integ.get("changes") or recent_trips or host_down else [])
    overall = "ALERT" if (bad or firing) else ("ATTENTION" if any(g["state"] == "warn" and not g["acked"] for g in guests) or (host["sec"] and "host:updates" not in ACKS) else "LOCKED")
    new_guests = [g for g in guests if not g["reviewed"] and g["up"]]

    exp_ts = scalar(raw["exp_ts"])
    model = {
        "now": now, "overall": overall, "score": score, "checklist": checklist, "health": health,
        "guests": guests, "host": host, "tailscale": tail,
        "counters": {"drops24": int(round(sum(drops24.values()))), "failed_7d": int(round(scalar(raw["login_bad_7d"]) or 0)),
                     "logins_24h": int(round(scalar(raw["login_ok_24h"]) or 0)),
                     "failed_24h": int(round(scalar(raw["login_bad_24h"]) or 0)),
                     "alerts": len(firing), "new_devices": new_devices,
                     "cert_days": cert, "sec_updates": sec_total},
        "silences": {"rows": am_silences()["rows"], "error": am_silences()["error"]},
        "backups": {"ok": backup_ok, "last_ts": backup_ts, "offsite_ts": offsite_ts,
                    "verify_bad": scalar(raw["verify_bad"]) == 1, "snapshots": scalar(raw["snapshots"]),
                    "streak": streak},
        "firing": [{"name": a["metric"].get("alertname"), "sev": a["metric"].get("severity", "")} for a in firing],
        "backup_alerts": backup_alerts, "host_alerts": alert_rows.get("host", []),
        "exporter_age": (now - exp_ts) if exp_ts else None,
        "new_guests": len(new_guests),
        "lan_unknown": [d for d in ((INVENTORY["data"] or {}).get("network") or {}).get("devices", []) if not d.get("known")],
        "runner_age": (now - INVENTORY["time"]) if INVENTORY["time"] else None,
        "modes": (INVENTORY["data"] or {}).get("modes"),
        "score_history": SCORE_HISTORY[-720:],
        "integrity": integ, "tripwires": {"hits": HONEY["hits"][:30], "listening": HONEY["listening"], "deployed": trip,
                                         "honey_user": CFG.get("honey_user")},
        "logins": LOGINS["rows"][:60],
        "secrets": [dict(x, days=int((now - x["mtime"]) / 86400)) for x in (inv.get("secrets") or {}).get("files", [])],
        "secret_max_days": CFG.get("secret_max_days", 180),
        "keys": (inv.get("keys") or {}).get("keys", []),
        "trivy": inv.get("trivy") or {},
        "cloudflare": inv.get("cloudflare") or {}, "ts_api": inv.get("ts_api") or {},
        "autopatch": inv.get("autopatch") or {},
        "health": (inv.get("health") or {}).get("checks", []),
        "trends": TRENDS["data"] if not DEMO else {"sec_updates_7d": [149]*120 + [149 - i for i in range(0, 48)],
                                                  "drops_24h": [0, 2, 0, 1, 5, 0, 0, 3, 0, 0, 1, 0, 0, 0, 2, 7, 1, 0, 0, 4, 2, 0, 1, 3],
                                                  "logins_ok_24h": [0]*18 + [1, 0, 1, 0, 1, 0], "logins_bad_24h": [0]*24},
        "host_ack": "host:updates" in ACKS,
        "events": EVENTS[:12],
    }
    detect(model)
    weekly_check(model)
    model["events"] = EVENTS[:60]
    save_state()
    return model


def fixes(g, typ, st, reasons, reviewed, fwok, sec, unexp):
    ip = CFG.get("ips", {}).get(g, "")
    out = []
    if not reviewed:
        out += ["NEW GUEST - make it reviewed:",
                "1. Proxmox host: add its rules + id to /root/fw-deploy.sh, then /root/fw-deploy.sh test -> check -> keep",
                f'2. VM 100: add "{g}": [its ports] to expected_ports in /opt/security-command/config.json',
                "3. VM 100: sudo systemctl restart security-command"]
    if not fwok and reviewed:
        out += (["VM 100: sudo systemctl restart vm100-firewall"] if g == "100" else
                ["Proxmox host: /root/fw-deploy.sh test   (then check, then keep)"])
    for p in unexp:
        out += [f"New port {p}: on the guest run  ss -tlnp | grep :{p}  to see which program opened it.",
                "If it belongs there, add it to expected_ports in config.json; if not, stop that program."]
    if sec:
        if typ == "lxc":
            out += [f'Proxmox host: pct exec {g} -- bash -c "apt update && apt upgrade -y"']
        elif g == "105":
            out += ["PBS: follow the PBS update procedure in the wiki (snapshot first, then apt full-upgrade, reboot)"]
        else:
            out += [f"ssh admin@{ip or 'the VM'}  then  sudo apt update && sudo apt upgrade -y"]
    if "check failed (agent?)" in reasons:
        out += [f"Proxmox host: qm agent {g} ping  (VM) or  pct status {g}  (LXC)"]
    return out


def detect(m):
    """Compare with the previous poll and log what changed."""
    global PREV
    p = PREV
    if not p and EVENTS:
        add_event("info", "START", f"security command restarted · watching {1 + len(m['guests'])} machines")
    elif not p:
        b = m["backups"]
        if b["offsite_ts"]: add_event("ok", "OFFSITE", "encrypted sync to Backblaze B2", b["offsite_ts"])
        if b["last_ts"]: add_event("ok" if b["ok"] else "bad", "BACKUP", "nightly backup " + ("OK" if b["ok"] else "FAILED"), b["last_ts"])
        if m["counters"]["sec_updates"]:
            add_event("warn", "PATCH", f"{m['counters']['sec_updates']} security updates waiting across the lab")
        for a in m["firing"]: add_event("bad", "ALERT", f"{a['name']} firing")
        for g in m["guests"]:
            if not g["reviewed"] and g["up"]: add_event("bad", "GUEST", f"{g['title']}: not reviewed · firewall {'ON' if g['fw'] else 'OFF'}")
        add_event("info", "START", f"security command online · watching {1 + len(m['guests'])} machines")
    else:
        for g in m["guests"]:
            pg = next((x for x in p["guests"] if x["id"] == g["id"]), None)
            if not pg: continue
            if pg["fw"] and not g["fw"]: add_event("bad", "FIREWALL", f"{g['title']}: firewall went OFF")
            if not pg["fw"] and g["fw"]: add_event("ok", "FIREWALL", f"{g['title']}: firewall back ON")
            for port in set(g["unexpected"]) - set(pg["unexpected"]):
                add_event("bad", "PORT", f"{g['title']}: new listening port {port}")
            if g["sec"] < pg["sec"]: add_event("ok", "PATCH", f"{g['title']}: {pg['sec'] - g['sec']} security updates installed")
        ph = {c["name"]: c["ok"] for c in p.get("health", [])}
        for c in m.get("health", []):
            if c["name"] in ph and ph[c["name"]] != c["ok"]:
                add_event("ok" if c["ok"] else "bad", "HEALTH", f"{c['name']} {'is back' if c['ok'] else 'is DOWN'} (HTTP {c['code']})")
                if not c["ok"]: notify(f"{c['name']} is down", f"Health check failed with HTTP {c['code']}. Check Security Command.", "critical", "health")
        pk = {c["key"] for c in (p.get("integrity") or {}).get("changes", [])}
        for c in (m.get("integrity") or {}).get("changes", []):
            if c["key"] not in pk:
                add_event("bad", "CHANGE", f"config {c['what']}: {c['key']}")
                notify("Config change detected", f"{c['key']} was {c['what']}. If you did it, approve it in Security Command → Change detection.", "warning", "changes")
        pa_ = ((p.get("autopatch") or {}).get("last") or {}).get("time")
        la_ = ((m.get("autopatch") or {}).get("last") or {})
        if la_.get("time") and la_.get("time") != pa_:
            gs_ = la_.get("guests") or {}
            rb = [g for g, r in gs_.items() if r.get("rolled_back")]
            inst = sum(int(r.get("installed") or 0) for r in gs_.values())
            msg = f"auto-patch {'(dry run) ' if not la_.get('live') else ''}{inst} updates on {len(gs_)} guests" + (f" · ROLLED BACK {', '.join(rb)}" if rb else "")
            if la_.get("skipped"): msg = f"auto-patch skipped: {la_['skipped']}"
            add_event("bad" if rb else "ok", "AUTOPATCH", msg)
            if la_.get("live"): notify("Auto-patch finished", msg, "critical" if rb else "warning", "autopatch")
        pmacs = {d["mac"] for d in p.get("lan_unknown", [])}
        for d in m.get("lan_unknown", []):
            if d["mac"] not in pmacs:
                add_event("bad", "NETWORK", f"unknown device on the LAN: {d['ip']} {d['mac']} {d.get('vendor','')}".strip())
                notify("Unknown device on your network", f"{d['ip']} · {d['mac']} · {d.get('vendor') or 'unknown vendor'}", "warning", "devices")
        pids = {x["id"] for x in p["guests"]}
        for g in m["guests"]:
            if g["id"] not in pids: add_event("bad" if not g["reviewed"] else "info", "GUEST", f"new guest appeared: {g['title']}")
        pn = {t["name"]: t for t in p["tailscale"]}
        for t in m["tailscale"]:
            if t["name"] not in pn: add_event("bad" if t["new"] else "info", "DEVICE", f"Tailscale device joined: {t['name']}")
            elif t["online"] != pn[t["name"]]["online"]:
                add_event("info", "DEVICE", f"{t['name']} {'online' if t['online'] else 'offline'}")
        # batch 2: Cloudflare edge events and Tailscale API (read-only)
        pcf = p.get("cloudflare") or {}; ncf = m.get("cloudflare") or {}
        if ncf.get("events") is not None and pcf.get("events") is not None:
            last = max([e["t"] for e in pcf["events"]] or [0])
            new = [e for e in ncf["events"] if e["t"] > last]
            for e in new[:5]:
                add_event("warn", "EDGE", f"Cloudflare {e['action']}: {e['ip']} {e['country']} {e['host']}{e['path']}"[:140])
            if len(new) >= 10:
                notify("Cloudflare is blocking a burst", f"{len(new)} firewall events since the last check on {CFG.get('cf_zone_name', 'example.com')}. See Security Command.", "warning", "attacks")
        if ncf.get("error") and not pcf.get("error"): add_event("warn", "EDGE", f"Cloudflare feed: {ncf['error'][:100]}")
        pts = {d["id"]: d for d in (p.get("ts_api") or {}).get("devices", [])}
        nts = (m.get("ts_api") or {}).get("devices")
        if nts is not None and pts:
            for d in nts:
                if d["id"] not in pts:
                    add_event("bad", "DEVICE", f"new Tailscale device (API): {d['name']} {d['os']} {d['ip']}")
                    notify("New Tailscale device", f"{d['name']} ({d['os']}, {d['ip']}) joined your tailnet. If it isn't yours, remove it in the Tailscale admin console now.", "critical", "devices")
                    continue
                o = pts[d["id"]]
                if d.get("expires") and not d.get("key_expiry_disabled"):
                    soon = lambda x: x.get("expires") and x["expires"] - m["now"] < 14 * 86400
                    if soon(d) and not soon(o):
                        add_event("warn", "DEVICE", f"{d['name']}: Tailscale key expires in {max(0, int((d['expires'] - m['now']) / 86400))} days")
                        notify("Tailscale key expiring", f"{d['name']} loses Tailscale access in under 14 days. Re-authenticate it or disable key expiry.", "warning", "devices")
                if not d.get("authorized") and o.get("authorized"):
                    add_event("bad", "DEVICE", f"{d['name']} is no longer authorized on the tailnet")
        if m["counters"]["failed_7d"] > p["counters"]["failed_7d"]:
            add_event("warn", "LOGIN", f"failed Authelia login ({m['counters']['failed_7d']} in 7 days)")
        if m["counters"]["logins_24h"] > p["counters"]["logins_24h"]:
            add_event("ok", "LOGIN", "successful Authelia login (password + 2FA)")
        pa = {a["name"] for a in p["firing"]}; na = {a["name"] for a in m["firing"]}
        for a in na - pa: add_event("bad", "ALERT", f"{a} firing")
        for a in pa - na: add_event("ok", "ALERT", f"{a} resolved")
        if m["backups"]["last_ts"] and m["backups"]["last_ts"] != p["backups"]["last_ts"]:
            add_event("ok" if m["backups"]["ok"] else "bad", "BACKUP", "nightly backup " + ("OK" if m["backups"]["ok"] else "FAILED"))
        if m["host"]["fw"] != p["host"]["fw"]:
            add_event("ok" if m["host"]["fw"] else "bad", "FIREWALL", "host firewall " + ("ON" if m["host"]["fw"] else "OFF"))
    PREV = m


def poller():
    while True:
        try:
            raw = demo_raw() if DEMO else fetch()
            LAST_RAW["raw"] = raw
            with LOCK:
                model = build(raw)
            with LOCK:
                STATE.update(model=model, error=None, updated=time.time())
        except Exception as e:
            with LOCK:
                STATE["error"] = str(e)[:200]
        time.sleep(5 if DEMO else CFG["poll_seconds"])



# ================================================================== control centre (jobs go to the host runner)
JOBS = {}             # id -> job
INVENTORY = {"data": None, "time": 0}
AUDIT = []            # newest first
RATE = []
ALLOWED = {
    "update":       {"guests": "guest_list", "scope": ("security", "all", "selected"), "pkgs": "pkg_map"},
    "snapshot":     {"guest": "guest", "action": ("create", "rollback", "delete"), "name": "snap"},
    "power":        {"guest": "guest", "action": ("start", "shutdown", "reboot")},
    "backup":       {"guest": "guest"},
    "drill":        {"guest": "guest"},
    "scan_network": {},
    "lynis":        {},
    "known_device": {"mac": "mac", "name": "label"},
    "silence":      {"guest": "guest_or_host", "minutes": (30, 60, 120)},
    "tripwires":    {},
    "accept_change": {"key": "integ_key"},
    "autopatch_now": {},
    "health_now":   {},
    # v11
    "unlock":       {},
    "lock":         {},
    "maint":        {"minutes": (0, 30, 60, 120, 10080)},
    "exposure":     {},
    "ip_lookup":    {"ip": "ip_any"},
    "block_ip":     {"ip": "ip_public"},
    "unblock_ip":   {"ip": "ip_public"},
    "svc_restart":  {"svc": "svc"},
    "end_sessions": {},
    "key_known":    {"fp": "fp", "name": "label"},
    "key_remove":   {"fp": "fp", "guest": "guest"},
    # v12
    "passkey_register": {"name": "label", "att": "blob", "cd": "blob", "challenge": "nonce"},
    "passkey_remove": {"id": "credid"},
    "lockdown":     {"on": (True, False)},
    "quarantine":   {"guest": "guest", "on": (True, False)},
    "heal_set":     {"name": ("Authelia", "Traefik gate", "ntfy", "Grafana", "Loki"), "on": (True, False)},
    "baseline_ok":  {"guest": "guest_or_host", "item": "item"},
    "harden":       {"guest": "guest", "kind": ("sysctl", "ssh"), "key": "item"},
    "ssh_keep":     {"guest": "guest"},
    "redteam":      {},
    "compliance_now": {},
    "playbook_set": {"name": ("tripwire", "decoy", "burst"), "auto": (True, False)},
    "playbook":     {"name": ("tripwire", "decoy", "burst"), "action": ("snapshot", "quarantine", "block_ip"), "guest": "guest", "ip": "ip_any"},
    # v13
    "fan_mode":     {"mode": ("standard", "full", "optimal", "heavyio")},
    "fan_custom":   {"pct": "pct", "minutes": "fanmin"},
    "hw_refresh":   {},
    "host_power":   {"action": ("shutdown", "reboot", "cancel"), "confirm": "confirm"},
    "ai_power":     {"action": ("start", "stop")},
    "ai_auto":      {"on": (True, False)},
    "ai_explain":   {"name": "alert_name", "text": "alert_text", "start": (True, False)},
    "catchup":      {"what": ("backup", "sync", "both")},
    "mon_up":       {},
    "hc":           {"action": ("pause", "resume")},
    "ext_token":    {"action": ("create", "revoke"), "name": "label", "scopes": "scopes", "id": "tokid"},
}
OPTIONAL = {("host_power", "confirm"), ("ai_explain", "text"), ("ai_explain", "start"),
            ("ext_token", "name"), ("ext_token", "scopes"), ("ext_token", "id")}
EXT_SCOPES = ("status", "ai", "maint")
PUSH_HOSTS = ("web.push.apple.com", "fcm.googleapis.com", "updates.push.services.mozilla.com")
PKG_RE = re.compile(r"^[a-z0-9][a-z0-9.+:~-]{0,80}$")
# services that guided fixes may restart (the host runner has the authoritative guest/unit map)
SERVICES_DEFAULT = ["authelia", "traefik", "vm100-firewall", "cloudflared", "ntfy", "grafana", "loki", "prometheus"]
DANGEROUS = {"power", "key_remove", "end_sessions", "ext_token"}           # always need a fresh code, even when unlocked
DANGEROUS_SNAP = {"rollback", "delete"}


def runner_token():
    try:
        return open(CFG.get("runner_token_file", "")).read().strip()
    except Exception:
        return ""


def known_guest_ids():
    inv = INVENTORY["data"] or {}
    return set((inv.get("guests") or {}).keys())


def validate_job(d):
    t = d.get("type")
    if t not in ALLOWED:
        raise ValueError("unknown action")
    spec, raw, params = ALLOWED[t], d.get("params") or {}, {}
    if not isinstance(raw, dict):
        raise ValueError("bad params")
    for k, rule in spec.items():
        v = raw.get(k)
        if v is None:
            if k in ("pkgs", "name") or (t == "playbook" and k in ("guest", "ip")) or (t, k) in OPTIONAL:
                continue
            raise ValueError(f"missing {k}")
        if rule == "guest_list":
            if not isinstance(v, list) or not v or len(v) > 20: raise ValueError("pick 1-20 guests")
            v = [str(x) for x in v]
            if any(x not in known_guest_ids() for x in v): raise ValueError("unknown guest")
        elif rule == "pkg_map":
            if not isinstance(v, dict) or len(v) > 20: raise ValueError("bad package list")
            out = {}
            for g_, lst in v.items():
                if str(g_) not in known_guest_ids() or not isinstance(lst, list) or len(lst) > 300 \
                        or not all(isinstance(x, str) and PKG_RE.match(x) for x in lst):
                    raise ValueError("bad package list")
                out[str(g_)] = lst
            v = out
        elif rule == "guest":
            v = str(v)
            if v not in known_guest_ids(): raise ValueError("unknown guest")
        elif rule == "guest_or_host":
            v = str(v)
            if v != "host" and v not in known_guest_ids(): raise ValueError("unknown guest")
        elif rule == "pkgs":
            if not isinstance(v, list) or len(v) > 300 or not all(isinstance(x, str) and PKG_RE.match(x) for x in v):
                raise ValueError("bad package list")
        elif rule == "snap":
            v = str(v)
            if not re.fullmatch(r"sc-[a-z0-9-]{1,40}", v): raise ValueError("bad snapshot name")
        elif rule == "mac":
            v = str(v).upper()
            if not re.fullmatch(r"([0-9A-F]{2}:){5}[0-9A-F]{2}", v): raise ValueError("bad MAC")
        elif rule == "integ_key":
            v = str(v)
            if v != "ALL" and not re.fullmatch(r"(host|[0-9]{3,4}):/[A-Za-z0-9._/*-]{1,160}", v): raise ValueError("bad change key")
        elif rule in ("ip_any", "ip_public"):
            try: ipo = ipaddress.ip_address(str(v).strip())
            except ValueError: raise ValueError("bad IP address")
            if rule == "ip_public" and not ipo.is_global: raise ValueError("only public internet addresses can be blocked")
            v = str(ipo)
        elif rule == "svc":
            v = str(v)
            if v not in CFG.get("services", SERVICES_DEFAULT): raise ValueError("unknown service")
        elif rule == "fp":
            v = str(v)
            if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", v): raise ValueError("bad key fingerprint")
        elif rule == "blob":
            v = str(v)
            if not re.fullmatch(r"[A-Za-z0-9_-]{16,8000}", v): raise ValueError("bad passkey data")
        elif rule == "nonce":
            v = str(v)
            if not re.fullmatch(r"[A-Za-z0-9_-]{43}", v): raise ValueError("bad challenge")
        elif rule == "credid":
            v = str(v)
            if not re.fullmatch(r"[A-Za-z0-9_-]{8,700}", v): raise ValueError("bad passkey id")
        elif rule == "item":
            v = str(v)
            if not re.fullmatch(r"[A-Za-z0-9:._/+-]{1,80}", v): raise ValueError("bad item")
        elif rule == "label":
            v = re.sub(r"[^A-Za-z0-9 ._'-]", "", str(v))[:40]
        elif rule == "pct":
            if not isinstance(v, int) or isinstance(v, bool) or not 35 <= v <= 100: raise ValueError("fan speed must be 35-100 %")
        elif rule == "fanmin":
            if not isinstance(v, int) or isinstance(v, bool) or not 5 <= v <= 1440: raise ValueError("duration must be 5 minutes to 24 hours")
        elif rule == "confirm":
            v = str(v)
            if v != "strawhats": raise ValueError("type strawhats to confirm")
        elif rule == "alert_name":
            v = str(v)
            if not re.fullmatch(r"[A-Za-z0-9_ .:-]{1,80}", v): raise ValueError("bad alert name")
        elif rule == "alert_text":
            v = re.sub(r"[^A-Za-z0-9 .,:;%()/'_-]", " ", str(v))[:400]
        elif rule == "scopes":
            if not isinstance(v, list) or not v or any(x not in EXT_SCOPES for x in v): raise ValueError("bad permissions")
            v = sorted(set(v))
        elif rule == "tokid":
            v = str(v)
            if not re.fullmatch(r"[0-9a-f]{8}", v): raise ValueError("bad token id")
        elif isinstance(rule, tuple):
            if v not in rule: raise ValueError(f"bad {k}")
        params[k] = v
    if t == "key_known" and not params.get("name"): raise ValueError("give the key a name")
    if t == "host_power" and params["action"] != "cancel" and params.get("confirm") != "strawhats": raise ValueError("type strawhats to confirm")
    if t == "ext_token" and params["action"] == "create" and not params.get("scopes"): raise ValueError("pick at least one permission")
    if t == "ext_token" and params["action"] == "revoke" and not params.get("id"): raise ValueError("which token?")
    if t == "update" and params.get("scope") == "selected" and not params.get("pkgs"):
        raise ValueError("no packages selected")
    code = d.get("code")
    if code is not None and not (isinstance(code, str) and re.fullmatch(r"[0-9]{6}", code)):
        raise ValueError("code must be 6 digits")
    pk = d.get("passkey")
    if pk is not None:
        if not isinstance(pk, dict) or set(pk) - {"id", "ad", "cd", "sig", "challenge"}: raise ValueError("bad passkey answer")
        for k_, rx in (("id", r"[A-Za-z0-9_-]{8,700}"), ("ad", r"[A-Za-z0-9_-]{40,2000}"), ("cd", r"[A-Za-z0-9_-]{40,4000}"), ("sig", r"[A-Za-z0-9_-]{40,1500}"), ("challenge", r"[A-Za-z0-9_-]{43}")):
            if not re.fullmatch(rx, str(pk.get(k_, ""))): raise ValueError("bad passkey answer")
    if t == "unlock":
        m_ = d.get("params", {}).get("minutes") if isinstance(d.get("params"), dict) else None
        if m_ in (15, 60): params["minutes"] = m_
    return {"type": t, "params": params, "dry": bool(d.get("dry")), "code": code, "passkey": pk}


def audit(kind, msg, job=None, who=None, src=None, approval=None):
    e = {"t": time.time(), "kind": kind, "msg": str(msg)[:400], "job": job, "who": who, "src": src, "approval": approval}
    AUDIT.insert(0, e); del AUDIT[200:]
    if DBC is not None:
        try:
            q("INSERT INTO audit(t, kind, msg, job, who, src, approval) VALUES(?,?,?,?,?,?,?)",
              (e["t"], kind, e["msg"], job, who, src, approval))
        except Exception:
            pass


# notification categories the user can switch on/off in Settings (critical ones ignore quiet hours)
NOTIFY_DEFAULTS = {"attacks": True, "logins": True, "tripwires": True, "backups": True, "autopatch": True,
                   "changes": True, "devices": True, "health": True, "actions": True, "morning": True, "weekly": True,
                   "quiet": True, "quiet_from": "23:00", "quiet_to": "07:00"}


def prefs():
    return dict(NOTIFY_DEFAULTS, **(kv_get("prefs", {}) if DBC is not None else {}))


def in_quiet(p):
    try:
        now = time.strftime("%H:%M")
        a_, b_ = p["quiet_from"], p["quiet_to"]
        return (a_ <= now or now < b_) if a_ > b_ else (a_ <= now < b_)
    except Exception:
        return False


def maint_until():
    return kv_get("maint_until", 0) if DBC is not None else 0


def notify(summary, desc, severity="warning", cat="actions"):
    """Send to the phone through the existing Alertmanager -> ntfy path (no new secrets).
    Honours the user's categories, quiet hours and maintenance mode. Tripwires always go through."""
    p = prefs()
    if cat != "tripwires":
        if not p.get(cat, True): return
        if time.time() < maint_until(): return
        if severity != "critical" and p.get("quiet") and in_quiet(p): return
    push_queue(cat, severity)
    if DEMO: return
    now = time.time()
    body = json.dumps([{"labels": {"alertname": "SecurityCommandAction", "severity": severity, "host": "security-command"},
                        "annotations": {"summary": summary[:200], "description": desc[:500]},
                        "startsAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                        "endsAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + 120))}]).encode()
    try:
        urllib.request.urlopen(urllib.request.Request(CFG.get("alertmanager_url", "http://127.0.0.1:9093") + "/api/v2/alerts",
                               data=body, method="POST", headers={"Content-Type": "application/json"}), timeout=5)
    except Exception:
        pass


# 13.0 Web Push. The push itself carries no text (no payload encryption needed); the phone's service worker asks
# /api/v1/push/latest, which only ever answers with these vague, category-level lines: no hostnames, IPs or names.
PUSH = {"pending": False, "urgent": False, "latest": []}
PUSH_TEXT = {"attacks": "Security event", "logins": "Sign-in activity", "tripwires": "A tripwire was touched",
             "backups": "Backup status changed", "autopatch": "Updates were installed", "changes": "A watched file changed",
             "devices": "A new device on your network", "health": "A service needs attention", "actions": "An action finished",
             "morning": "Your morning summary is ready", "weekly": "Your weekly report is ready", "hardware": "Hardware warning",
             "boot": "STRAWHATS has started again", "test": "Test notification: notifications are working"}


def push_queue(cat, severity):
    PUSH["latest"].insert(0, {"t": time.time(), "title": "Security Command", "body": PUSH_TEXT.get(cat, "Something needs a look") + ("" if cat == "test" else ": open to see details"),
                              "tag": cat if cat in PUSH_TEXT else "other", "urgent": severity == "critical"})
    del PUSH["latest"][10:]
    if kv_get("push_subs", []) if DBC is not None else False:
        PUSH["pending"] = True; PUSH["urgent"] = PUSH["urgent"] or severity == "critical"


def push_ok_endpoint(ep):
    try: u = urllib.parse.urlparse(str(ep))
    except ValueError: return False
    return u.scheme == "https" and u.port in (None, 443) and not u.username and len(str(ep)) < 1200 and \
        any(u.hostname == h or (u.hostname or "").endswith("." + h) for h in PUSH_HOSTS)


AM_URL = lambda: CFG.get("alertmanager_url", "http://127.0.0.1:9093")


def am_api(method, path, body=None, timeout=5):
    req = urllib.request.Request(AM_URL() + path, data=json.dumps(body).encode() if body is not None else None,
                                 method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
    return json.loads(raw) if raw.strip() else {}


def silence(guest, minutes):
    if guest == "all":
        # 13.0.4: everything EXCEPT the Watchdog. The Watchdog pings healthchecks.io (the dead-man's switch);
        # silencing it during maintenance stopped the pings, so the outside watchdog went quiet too.
        matchers = [{"name": "alertname", "value": ".+", "isRegex": True, "isEqual": True},
                    {"name": "alertname", "value": "Watchdog", "isRegex": False, "isEqual": False}]
        unsilence_maintenance()                                   # a new maintenance window replaces the old one
    else:
        matchers = None
    name = CFG["names"].get(guest) or ((INVENTORY["data"] or {}).get("guests", {}).get(guest, {}).get("name")) or guest
    if guest == "host": name = "strawhats"
    now = time.time()
    body = json.dumps({"matchers": matchers or [{"name": "host", "value": name, "isRegex": False, "isEqual": True}],
                       "startsAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                       "endsAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + minutes * 60)),
                       "createdBy": "security-command", "comment": f"maintenance mode {minutes} min"}).encode()
    if DEMO: return True
    try:
        r = am_api("POST", "/api/v2/silences", json.loads(body))
        if guest == "all" and r.get("silenceID"):
            ids = [x for x in kv_get("sc_silences", []) if x.get("end", 0) > now][-20:]
            kv_set("sc_silences", ids + [{"id": str(r["silenceID"])[:64], "end": now + minutes * 60}])
        return True
    except Exception:
        return False


SIL_ID = re.compile(r"[0-9a-f-]{8,64}")


def unsilence_maintenance():
    """13.0.4: end every maintenance silence Security Command made: the ones it remembers, and any older one it
    finds (comment "maintenance mode …", made by security-command). Turning maintenance off used to leave a
    7-day silence behind, so no alert reached the phone. Never touches silences made by anyone else."""
    if DEMO: kv_set("sc_silences", []); return 0
    gone = 0
    ids = {x.get("id") for x in kv_get("sc_silences", []) if isinstance(x, dict)}
    try:
        for sl in am_api("GET", "/api/v2/silences") or []:
            st = (sl.get("status") or {}).get("state")
            if st in ("active", "pending") and (sl.get("id") in ids or (sl.get("createdBy") == "security-command"
                                                and str(sl.get("comment", "")).startswith("maintenance mode"))):
                ids.add(sl.get("id"))
    except Exception:
        pass
    for i in ids:
        if not i or not SIL_ID.fullmatch(str(i)): continue
        try: am_api("DELETE", f"/api/v2/silence/{i}"); gone += 1
        except Exception: pass
    kv_set("sc_silences", [])
    return gone


AM_SIL = {"t": 0, "rows": [], "error": None}


def am_silences():
    """Active Alertmanager silences, for the Welcome back check (cached 60 s)."""
    if time.time() - AM_SIL["t"] < 60: return AM_SIL
    rows, err = [], None
    if DEMO:
        rows = []
    else:
        try:
            for sl in am_api("GET", "/api/v2/silences", timeout=3) or []:
                if (sl.get("status") or {}).get("state") != "active": continue
                ms = sl.get("matchers") or []
                every = any(m.get("name") == "alertname" and m.get("isRegex") and m.get("value") in (".+", ".*") for m in ms)
                wd_kept = any(m.get("name") == "alertname" and m.get("value") == "Watchdog" and m.get("isEqual") is False for m in ms)
                rows.append({"id": str(sl.get("id"))[:64], "by": str(sl.get("createdBy", ""))[:40], "comment": str(sl.get("comment", ""))[:80],
                             "ends": sl.get("endsAt", "")[:20], "all": every, "watchdog": every and not wd_kept})
        except Exception as e:
            err = "Alertmanager not reachable"
    AM_SIL.update(t=time.time(), rows=rows, error=err)
    return AM_SIL


HIDDEN_PARAMS = ("att", "cd", "challenge", "ad", "sig")       # passkey data: never in events, audit text or push messages


def describe(job):
    p = job["params"]
    if job["type"] == "passkey_register": return f'passkey added "{p.get("name", "")}"'
    if job["type"] == "passkey_remove": return "passkey removed"
    bits = [job["type"]] + [f"{k}={v if k != 'pkgs' else str(sum(len(x) for x in v.values())) + ' pkgs'}" for k, v in p.items() if k not in HIDDEN_PARAMS]
    return " ".join(bits) + (" (dry run)" if job.get("dry") else "")


def public_job(j, full=False):
    out = {k: j[k] for k in ("id", "type", "params", "dry", "status", "created", "updated", "result")}
    out["log"] = j.get("log", []) if full else j.get("log", [])[-3:]
    return out


def needs_fresh_code(job):
    return job["type"] in DANGEROUS or (job["type"] == "snapshot" and job["params"].get("action") in DANGEROUS_SNAP) or \
        (job["type"] == "host_power" and job["params"].get("action") in ("shutdown", "reboot"))


def queue_job(d, sess=None, who=None, src=None):
    now = time.time()
    RATE[:] = [t for t in RATE if now - t < 600]
    if len(RATE) >= CFG.get("max_jobs_per_10min", 30):
        raise ValueError("too many actions, wait a few minutes")
    job = validate_job(d)
    RATE.append(now)
    job.update(id=secrets.token_hex(8), status="queued", created=now, updated=now, log=[], result=None,
               session=sess, who=who, src=src)
    JOBS[job["id"]] = job
    while len(JOBS) > 200:
        JOBS.pop(min(JOBS, key=lambda k: JOBS[k]["created"]))
    approval = "code" if job.get("code") else ("unlocked session" if sess and unlocked(sess) else "not yet approved")
    audit("QUEUED", describe(job), job["id"], who, src, approval)
    return job


# ================================================================== tripwires: honeypot ports + honey account (Loki)
import socket
HONEY = {"hits": [], "listening": []}
HONEY_NOTIFIED = {}


def honeypot(port):
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1" if DEMO else CFG["listen"], port)); srv.listen(16)
        HONEY["listening"].append(port)
    except Exception:
        return
    while True:
        try:
            c, addr = srv.accept()
            ip = addr[0]
            with LOCK:
                HONEY["hits"].insert(0, {"t": time.time(), "ip": ip, "port": port, "kind": "port"})
                del HONEY["hits"][100:]
                add_event("bad", "TRIPWIRE", f"honeypot port {port} touched by {ip}")
                if time.time() - HONEY_NOTIFIED.get(ip, 0) > 600:
                    HONEY_NOTIFIED[ip] = time.time()
                    notify(f"TRIPWIRE: {ip} touched honeypot port {port}", "Something on your network is probing ports nothing legitimate uses. Check Security Command.", "critical", "tripwires")
                save_state()
            if port == 2222 and TARPIT_SLOTS.acquire(blocking=False):
                threading.Thread(target=tarpit, args=(c,), daemon=True).start()
            else:
                try:
                    c.settimeout(2)
                    try: c.recv(256)
                    except Exception: pass
                finally:
                    c.close()
        except Exception:
            time.sleep(1)


TARPIT_SLOTS = threading.BoundedSemaphore(16)


def tarpit(c):
    """Port 2222: an SSH client waits for the banner; we drip one harmless junk line every 10 s for up to 10 minutes
    (lines before 'SSH-' are allowed by the protocol), so a scanner wastes its time here. Max 16 at once."""
    import random
    try:
        c.settimeout(15)
        end = time.time() + 600
        while time.time() < end:
            c.sendall(("%x\r\n" % random.getrandbits(32)).encode())
            time.sleep(10)
    except Exception:
        pass
    finally:
        try: c.close()
        except Exception: pass
        TARPIT_SLOTS.release()


LOGINS = {"rows": [], "time": 0}
HONEY_LOKI = {"seen": set()}


def loki_range(query, hours=168, limit=200):
    end = time.time()
    url = CFG.get("loki_url", "http://192.168.1.101:3100") + "/loki/api/v1/query_range?" + urllib.parse.urlencode(
        {"query": query, "start": int((end - hours * 3600) * 1e9), "end": int(end * 1e9), "limit": limit, "direction": "backward"})
    with urllib.request.urlopen(url, timeout=10) as r:
        d = json.load(r)
    rows = []
    for st in d.get("data", {}).get("result", []):
        for ts, line in st["values"]:
            rows.append((int(ts) / 1e9, st["stream"], line))
    return sorted(rows, key=lambda x: -x[0])


def parse_login(t, line):
    ip = (re.search(r"remote_ip=([0-9a-fA-F.:]+)", line) or [None, ""])[1]
    user = (re.search(r"(?:username=|user ')([A-Za-z0-9._@-]+)", line) or [None, ""])[1]
    path = (re.search(r"path=(\S+)", line) or [None, ""])[1]
    msg = (re.search(r'msg="([^"]*)"', line) or [None, line[:120]])[1]
    failed = bool(re.search(r"(?i)unsuccessful|level=error|banned|invalid", line))
    step = "2FA" if "secondfactor" in path else ("password" if "firstfactor" in path else "")
    return {"t": t, "ip": ip, "user": user, "step": step, "failed": failed, "msg": msg[:140]}


def loki_poller():
    while True:
        try:
            if DEMO:
                now = time.time()
                rows = [{"t": now - 1200, "ip": "203.0.113.9", "user": "admin", "step": "2FA", "failed": False, "msg": "2FA ok"},
                        {"t": now - 3 * 86400, "ip": "152.58.120.4", "user": "admin", "step": "2FA", "failed": False, "msg": "2FA ok"},
                        {"t": now - 300, "ip": "192.168.1.100", "user": "admin", "step": "password", "failed": False, "msg": "requires 2FA, cannot be redirected yet"},
                        {"t": now - 290, "ip": "192.168.1.100", "user": "admin", "step": "2FA", "failed": False, "msg": "2FA ok"},
                        {"t": now - 86400, "ip": "192.168.1.57", "user": "admin", "step": "password", "failed": True, "msg": "Unsuccessful 1FA authentication attempt by user 'admin'"}]
            else:
                rows = [parse_login(t, l) for t, _, l in loki_range('{host="edge"} |~ "path=/api/(firstfactor|secondfactor)|(?i)unsuccessful|banned"', 168, 150)]
            hu = CFG.get("honey_user", "svc-backup-admin")
            hits = [] if DEMO else loki_range('{job="journal"} |= "%s" != "old-passwords.txt" !~ "(?i)tripwire|alertmanager|ntfy|security-command|strawhats-runner"' % hu, 24 * 7, 50)
            with LOCK:
                LOGINS.update(rows=rows[:100], time=time.time())
                for t, st, line in hits:
                    key = f"{t}:{hash(line)}"
                    if key in HONEY_LOKI["seen"]: continue
                    HONEY_LOKI["seen"].add(key)
                    if time.time() - t > 3600 and HONEY_LOKI.get("primed"): continue
                    HONEY["hits"].insert(0, {"t": t, "ip": (re.search(r"from ([0-9.]+)", line) or re.search(r"remote_ip=([0-9.]+)", line) or [None, "?"])[1],
                                             "port": None, "kind": "honey account", "host": st.get("host", "?"), "line": line[:160]})
                    if HONEY_LOKI.get("primed"):
                        add_event("bad", "TRIPWIRE", f"honey account '{hu}' used on {st.get('host', '?')}")
                        notify(f"TRIPWIRE: honey account used on {st.get('host', '?')}", "Someone tried to log in with the decoy account. Check Security Command -> Tripwires.", "critical", "tripwires")
                HONEY_LOKI["primed"] = True
                del HONEY["hits"][100:]
        except Exception:
            pass
        time.sleep(120)


# ================================================================== weekly report
def report_due():
    lt = time.localtime()
    hh, mm = map(int, CFG.get("report_time", "08:30").split(":"))
    wk = time.strftime("%G-W%V")
    return lt.tm_wday == CFG.get("report_day", 0) and (lt.tm_hour, lt.tm_min) >= (hh, mm) and REPORT.get("sent") != wk


REPORT = {}


def weekly_check(m):
    if DEMO or not report_due(): return
    REPORT["sent"] = time.strftime("%G-W%V")
    k = m["counters"]
    summary = (f"Score {m['score']}/100 · {k['sec_updates']} security updates waiting · {k['failed_7d']} failed logins · "
               f"{len(HONEY['hits'])} tripwire hits · {sum(1 for g in m['guests'] if g['state'] == 'bad')} guests in alert. "
               "Full report: https://security.lab.example.com/report")
    notify("Weekly security report", summary, "warning", "weekly")
    add_event("info", "REPORT", "weekly security report sent")


def report_html(m):
    inv = INVENTORY["data"] or {}
    e = lambda x: str(x).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    t = lambda x: time.strftime("%d %b %H:%M", time.localtime(x)) if x else "—"
    rows = lambda items: "".join(f"<tr>{''.join(f'<td>{e(c)}</td>' for c in r)}</tr>" for r in items)
    jobs = [j for j in JOBS.values() if j.get("status") in ("done", "failed", "rejected") and time.time() - j["created"] < 7 * 86400]
    hc = (inv.get("health") or {}).get("checks", [])
    ap = ((inv.get("autopatch") or {}).get("last") or {})
    html = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>STRAWHATS weekly security report</title>
<style>body{{font:13px/1.5 "JetBrains Mono",Consolas,monospace;color:#111;max-width:980px;margin:30px auto;padding:0 20px}}
h1{{letter-spacing:4px;font-size:22px;margin:0}}h2{{font-size:14px;letter-spacing:3px;border-bottom:1px solid #999;padding-bottom:4px;margin-top:26px}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #ddd;padding:4px 6px;text-align:left;vertical-align:top}}
.big{{font-size:40px;font-weight:800}}.k{{display:inline-block;margin-right:28px}}@media print{{button{{display:none}}}}</style></head><body>
<p style="color:#666">Press Ctrl+P (or Cmd+P) to save this report as a PDF.</p>
<h1>STRAWHATS · WEEKLY SECURITY REPORT</h1><div>{time.strftime('%A %d %B %Y, %H:%M')}</div>
<h2>SUMMARY</h2><div class="k"><div class="big">{m['score']}</div>score / 100</div><div class="k"><div class="big">{m['counters']['sec_updates']}</div>security updates waiting</div>
<div class="k"><div class="big">{m['counters']['failed_7d']}</div>failed logins (7 d)</div><div class="k"><div class="big">{len(HONEY['hits'])}</div>tripwire hits</div>
<div class="k"><div class="big">{m['counters']['alerts']}</div>alerts firing</div>
<h2>CHECKLIST</h2><table>{rows([(('✓' if c['ok'] else '○') + ' ' + c['name'], ('+' if c['ok'] else '0/') + str(c['points'])) for c in m['checklist']])}</table>
<h2>MACHINES</h2><table><tr><th>guest</th><th>state</th><th>firewall</th><th>security upd</th><th>ports</th><th>notes</th></tr>{rows([(g['title'], g['state'], 'on' if g['fw'] else 'OFF', g['sec'], ' '.join(map(str, g['ports'])), '; '.join(g['reasons'])) for g in m['guests']])}</table>
<h2>APP HEALTH</h2><table>{rows([(c['name'], 'ok' if c['ok'] else 'FAIL', c['code'], str(c['ms']) + ' ms') for c in hc])}</table>
<h2>BACKUPS</h2><table>{rows([('last nightly', ('OK ' if m['backups']['ok'] else 'FAILED ') + t(m['backups']['last_ts'])), ('off-site (B2)', t(m['backups']['offsite_ts'])), ('verify', 'FAILED' if m['backups']['verify_bad'] else 'all OK'), ('streak', str(m['backups']['streak']) + ' nights')])}</table>
<h2>AUTO-PATCH (LAST RUN)</h2><table>{rows([(g, json.dumps(r)[:160]) for g, r in (ap.get('guests') or {}).items()]) or '<tr><td>no run yet</td></tr>'}</table>
<h2>ACTIONS THIS WEEK</h2><table>{rows([(t(j['created']), j['type'], j['status'], json.dumps(j['params'])[:90]) for j in sorted(jobs, key=lambda j: -j['created'])]) or '<tr><td>none</td></tr>'}</table>
<h2>TRIPWIRES</h2><table>{rows([(t(h['t']), h['kind'], h.get('ip', ''), h.get('port') or h.get('host', '')) for h in HONEY['hits'][:30]]) or '<tr><td>untouched ✓</td></tr>'}</table>
<h2>CONFIG CHANGES</h2><table>{rows([(c['key'], c['what'], t(c['since'])) for c in (inv.get('integrity') or {}).get('changes', [])]) or '<tr><td>none ✓</td></tr>'}</table>
<h2>LOGIN FAILURES (7 D)</h2><table>{rows([(t(r['t']), r['user'], r['ip'], r['msg']) for r in LOGINS['rows'] if r['failed']][:30]) or '<tr><td>none ✓</td></tr>'}</table>
</body></html>"""
    return html.encode()


# ================================================================== v11: sessions, unlock, background work
READ_ONLY_JOBS = {"scan_network", "lynis", "health_now", "exposure", "ip_lookup", "lock", "redteam", "compliance_now", "unlock", "hw_refresh"}


def passkeys_registered():
    return bool((((INVENTORY["data"] or {}).get("v12") or {}).get("passkeys")))


UNLOCK = {}          # sha256(session id) -> unlocked-until (set only from a runner result)
CHALLENGES = {"list": [], "t": 0, "used": set()}     # passkey challenges issued by the HOST runner (one use each)
APPROVALS = {}       # phone approval token -> {"sess": desktop session hash, "t", "ip", "ua", "state", "job"}
THREAT = {"level": 0, "reasons": [], "since": 0}
LEVELS = ["CALM", "ELEVATED", "HIGH", "LOCKDOWN"]
SESS_RATE = {}       # sha256(session id) -> [times of unlock attempts]
STATIC = {"app.js": "application/javascript; charset=utf-8", "app.css": "text/css; charset=utf-8",
          "favicon.svg": "image/svg+xml", "qr.js": "application/javascript; charset=utf-8", "wall.js": "application/javascript; charset=utf-8",
          "lab3d.js": "application/javascript; charset=utf-8", "wall.css": "text/css; charset=utf-8",
          "icon-180.png": "image/png", "icon-192.png": "image/png", "icon-512.png": "image/png", "icon-mask-512.png": "image/png",
          "widget.js": "text/plain; charset=utf-8"}
ROOT_FILES = {"/sw.js": ("sw.js", "application/javascript; charset=utf-8"), "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json")}
STATIC_DIR = os.path.join(HERE, "static")
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "font-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
LOG_QUERIES = {     # fixed Loki queries for guided fixes (no user input reaches Loki)
    "authelia": '{host="edge"} |~ "(?i)authelia"',
    "traefik": '{host="edge"} |~ "(?i)traefik"',
    "firewall": '{job="journal"} |~ "(?i)vm100-firewall|nft"',
    "runner": '{host="strawhats"} |= "strawhats-runner"',
    "backup": '{host="strawhats"} |~ "(?i)vzdump"',
}


def server_key():
    k = kv_get("server_key")
    if not k:
        k = secrets.token_hex(32); kv_set("server_key", k)
    return bytes.fromhex(k)


SERVER_KEY = b""


def sid_hash(sid):
    return hashlib.sha256(("sc:" + sid).encode()).hexdigest()


def csrf_for(sid):
    return hmac.new(SERVER_KEY, ("csrf:" + sid).encode(), hashlib.sha256).hexdigest()


def unlocked(sh):
    return UNLOCK.get(sh, 0) > time.time()


def is_private(ip):
    try:
        o = ipaddress.ip_address(ip)
        return not o.is_global
    except ValueError:
        return True


def on_job_finished(j, st, r):
    """Side effects of finished jobs that the page itself keeps (the runner already did the real work)."""
    t, p = j["type"], j["params"]
    for tok, a in APPROVALS.items():
        if a.get("job") == j["id"] and st != "done": a["state"] = "failed"
    if st != "done": return
    for tok, a in APPROVALS.items():
        if a.get("job") == j["id"]: a["state"] = "approved" if st == "done" else "failed"
    if t == "lockdown": add_event("bad" if p.get("on") else "ok", "LOCKDOWN", "LOCKDOWN " + ("ON" if p.get("on") else "off"))
    if t == "unlock" and r.get("unlocked_until") and j.get("session"):
        UNLOCK[j["session"]] = min(float(r["unlocked_until"]), time.time() + 4 * 3600)
        for k in [k for k, v in UNLOCK.items() if v < time.time()]: UNLOCK.pop(k, None)
        add_event("info", "SESSION", f"unlocked for {int((UNLOCK[j['session']] - time.time()) / 60)} min")
    elif t == "lock" and j.get("session"):
        UNLOCK.pop(j["session"], None)
    elif t == "maint" and r.get("approved"):
        mins = int(p.get("minutes", 0))
        kv_set("maint_until", time.time() + mins * 60 if mins else 0); kv_set("maint_auto", 0)
        if mins: silence("all", mins)
        else: unsilence_maintenance()
        AM_SIL["t"] = 0
        add_event("info", "MAINT", f"maintenance mode {'on for ' + str(mins) + ' min' if mins else 'off'}")
    elif t == "ip_lookup" and isinstance(r.get("info"), dict):
        q("INSERT INTO ipinfo(ip, t, data) VALUES(?,?,?) ON CONFLICT(ip) DO UPDATE SET t=excluded.t, data=excluded.data",
          (p["ip"], time.time(), json.dumps(r["info"])[:4000]))
    elif t == "block_ip":
        add_event("ok", "BLOCK", f"{p['ip']} blocked at Cloudflare")
    elif t == "end_sessions":
        add_event("warn", "SESSION", "all sign-in sessions ended (Authelia restarted)")


def store_geo(geo):
    for ip, info in (geo or {}).items():
        try:
            ipaddress.ip_address(ip)
            q("INSERT INTO ipinfo(ip, t, data) VALUES(?,?,?) ON CONFLICT(ip) DO UPDATE SET t=excluded.t, data=excluded.data",
              (ip, time.time(), json.dumps({k: info.get(k) for k in ("country", "cc", "city", "org", "lat", "lon", "abuse", "reports", "tor")})[:2000]))
        except Exception:
            pass


def ipinfo(ip):
    r = q("SELECT data FROM ipinfo WHERE ip=?", (ip,), one=True)
    try: return json.loads(r["data"]) if r else None
    except Exception: return None


def wanted_geo():
    """IPs the runner should look up (country/owner/location), newest first, ones we don't know yet."""
    rows = q("""SELECT ip FROM (SELECT ip, MAX(t) t FROM attacks WHERE t > ? GROUP BY ip
                UNION SELECT ip, MAX(t) t FROM logins WHERE t > ? GROUP BY ip) ORDER BY t DESC LIMIT 200""",
             (time.time() - 7 * 86400, time.time() - 30 * 86400))
    out = []
    for r_ in rows:
        ip = r_["ip"]
        if ip and not is_private(ip) and ip not in out and not ipinfo(ip): out.append(ip)
        if len(out) >= 25: break
    return out


def ingest():
    """Every minute: copy edge events and logins into history, track uptime, morning push, housekeeping."""
    last_health, last_prune = 0, 0
    while True:
        try:
            inv = INVENTORY["data"] or {}
            for e in (inv.get("cloudflare") or {}).get("events", []) or []:
                q("INSERT OR IGNORE INTO attacks(t, ip, country, action, host, path, source, layer) VALUES(?,?,?,?,?,?,?,?)",
                  (e.get("t"), e.get("ip"), e.get("country"), e.get("action"), e.get("host"), e.get("path"), e.get("source"), "Cloudflare"))
            store_geo(inv.get("geo"))
            known_ips = set(kv_get("login_ips", []))
            for r_ in LOGINS["rows"]:
                q("INSERT OR IGNORE INTO logins(t, ip, user, step, failed, msg) VALUES(?,?,?,?,?,?)",
                  (r_["t"], r_["ip"], r_["user"], r_["step"], int(r_["failed"]), r_["msg"]))
                if r_["step"] == "2FA" and not r_["failed"] and r_["ip"] and r_["ip"] not in known_ips and time.time() - r_["t"] < 3600:
                    known_ips.add(r_["ip"])
                    if known_ips and kv_get("login_ips_primed"):
                        pend = kv_get("verify", [])
                        pend.insert(0, {"t": r_["t"], "ip": r_["ip"], "user": r_["user"]}); kv_set("verify", pend[:20])
                        add_event("warn", "LOGIN", f"sign-in from a new address {r_['ip']} · was it you?")
                        notify("New sign-in: was this you?", f"{r_['user']} signed in from {r_['ip']}. Open Security Command → Logins to confirm or lock it.", "warning", "logins")
            if not kv_get("login_ips_primed"):
                known_ips |= {r_["ip"] for r_ in LOGINS["rows"] if r_["ip"]}; kv_set("login_ips_primed", True)
            kv_set("login_ips", sorted(known_ips)[-500:])
            ht = (inv.get("health") or {}).get("time", 0)
            if ht and ht != last_health:
                last_health = ht
                day = time.strftime("%Y-%m-%d")
                for c in (inv.get("health") or {}).get("checks", []):
                    q("""INSERT INTO uptime(day, name, ok, total) VALUES(?,?,?,1) ON CONFLICT(day, name)
                         DO UPDATE SET ok=ok+excluded.ok, total=total+1""", (day, c["name"], int(bool(c["ok"]))))
            morning_check()
            with LOCK:
                compute_threat()
                run_playbooks()
            save_inventory()
            if time.time() - last_prune > 86400:
                prune_db(); last_prune = time.time()
        except Exception as e:
            print("ingest:", str(e)[:200], flush=True)
        time.sleep(5 if DEMO else 60)


def wall_ok(handler, tok):
    if not tok or not re.fullmatch(r"[A-Za-z0-9_-]{20,64}", tok): return False
    src = handler.src()
    if not is_private(src) and not DEMO: return False                 # home network only
    h = hashlib.sha256(tok.encode()).hexdigest()
    links = kv_get("wall_links", [])
    for l_ in links:
        if hmac.compare_digest(l_["hash"], h):
            if not l_.get("last") or time.time() - l_["last"] > 300: l_["last"] = time.time(); kv_set("wall_links", links)
            return True
    return False


WALL_CACHE = {"t": 0, "d": {}}
COLO = {"lhr": (-0.45, 51.47), "man": (-2.27, 53.35), "edi": (-3.36, 55.95), "dub": (-6.27, 53.42), "ams": (4.76, 52.31), "cdg": (2.55, 49.0),
        "fra": (8.57, 50.03), "bru": (4.48, 50.9), "cph": (12.65, 55.62), "arn": (17.92, 59.65), "mad": (-3.57, 40.47), "mxp": (8.72, 45.63)}


def prom_series(query, hours=1, step=300):
    end = time.time()
    url = f"{CFG['prometheus_url']}/api/v1/query_range?" + urllib.parse.urlencode({"query": query, "start": end - hours * 3600, "end": end, "step": step})
    with urllib.request.urlopen(url, timeout=10) as r:
        body = json.load(r)
    return body.get("data", {}).get("result", [])


def wall_metrics():
    """Live numbers for the TV, read from Prometheus every 20 s. Missing exporters just show a dash."""
    if time.time() - WALL_CACHE["t"] < 20: return WALL_CACHE["d"]
    hi = CFG.get("host_instance", "192.168.1.100:9100")
    gid = lambda m: (m.get("id") or "").split("/")[-1]
    d = {"cpu": {}, "ram": {}, "net": {}}
    if DEMO:
        import random
        rnd = random.Random(int(time.time() // 20))
        base = {"host": (9, 41), "100": (14, 62), "102": (6, 38), "103": (2, 22), "104": (1, 18), "105": (3, 44), "106": (4, 26), "107": (22, 71)}
        for k, (c, r) in base.items():
            d["cpu"][k], d["ram"][k] = max(0, c + rnd.randint(-2, 3)), r
            d["net"][k] = [max(0, c / 2 + rnd.random() * c) for _ in range(12)]
        d.update(pve="9.3.1", kernel="7.0.14-33", uptime=356000 + time.time() - T0, alloc_cpu=38, alloc_ram=61, iowait=0.6,
                 temps=[["CPU", 54], ["NVMe", 41], ["HBA", 48], ["GPU", 36], ["PCH", 52], ["SSD", 33]], fans="900 · 1000",
                 storage=[["ZFS", 29, "online"], ["PBS", 4, "datastore"], ["ROOT", 31, "local"], ["NVMe", 12, "local-lvm"]],
                 tunnel=[["LHR", -0.45, 51.47, 2], ["MAN", -2.27, 53.35, 2]], cpu24=[12, 10, 9, 8, 8, 9, 14, 18, 22, 25, 24, 20, 18, 19, 21, 26, 30, 28, 22, 18, 15, 14, 13, 12])
        WALL_CACHE.update(t=time.time(), d=d); return d
    def one(qq):
        try: return scalar(prom(qq))
        except Exception: return None
    try:
        for r_ in prom('pve_cpu_usage_ratio{id=~"qemu/.*|lxc/.*|node/.*"}'):
            k = "host" if r_["metric"].get("id", "").startswith("node/") else gid(r_["metric"]); d["cpu"][k] = round(float(r_["value"][1]) * 100)
        for r_ in prom('pve_memory_usage_bytes{id=~"qemu/.*|lxc/.*|node/.*"} / pve_memory_size_bytes'):
            k = "host" if r_["metric"].get("id", "").startswith("node/") else gid(r_["metric"]); d["ram"][k] = round(float(r_["value"][1]) * 100)
        for r_ in prom_series('rate(pve_network_receive_bytes{id=~"qemu/.*|lxc/.*"}[5m]) + rate(pve_network_transmit_bytes{id=~"qemu/.*|lxc/.*"}[5m])'):
            d["net"][gid(r_["metric"])] = [round(float(v) / 1024, 1) for _, v in r_["values"]][-12:]
    except Exception: pass
    try: d["pve"] = (prom("pve_version_info")[0]["metric"].get("release") or prom("pve_version_info")[0]["metric"].get("version"))
    except Exception: d["pve"] = None
    try: d["kernel"] = prom(f'node_uname_info{{instance="{hi}"}}')[0]["metric"].get("release")
    except Exception: d["kernel"] = None
    d["uptime"] = one(f'time() - node_boot_time_seconds{{instance="{hi}"}}')
    a = one('sum(pve_cpu_usage_limit{id=~"qemu/.*|lxc/.*"}) / sum(pve_cpu_usage_limit{id=~"node/.*"})')
    d["alloc_cpu"] = round(a * 100) if a is not None else None
    a = one('sum(pve_memory_size_bytes{id=~"qemu/.*|lxc/.*"}) / sum(pve_memory_size_bytes{id=~"node/.*"})')
    d["alloc_ram"] = round(a * 100) if a is not None else None
    a = one(f'avg(rate(node_cpu_seconds_total{{mode="iowait",instance="{hi}"}}[5m]))')
    d["iowait"] = round(a * 100, 1) if a is not None else None
    temps = []
    for lab, qq in (CFG.get("wall_temps") or [["CPU", f'max(node_hwmon_temp_celsius{{instance="{hi}",chip=~".*(coretemp|k10temp|cpu).*"}})'],
                                              ["NVMe", f'max(node_hwmon_temp_celsius{{instance="{hi}",chip=~".*nvme.*"}})'],
                                              ["MAX", f'max(node_hwmon_temp_celsius{{instance="{hi}"}})']]):
        v = one(qq); temps.append([lab, round(v) if v is not None else None])
    d["temps"] = temps
    a = one(f'max(node_hwmon_fan_rpm{{instance="{hi}"}})'); d["fans"] = f"{round(a)}" if a is not None else None
    st = []
    try:
        want = CFG.get("wall_storage") or []
        for r_ in prom('pve_disk_usage_bytes{id=~"storage/.*"} / pve_disk_size_bytes'):
            name = r_["metric"].get("id", "").split("/")[-1]
            if want and name not in want: continue
            st.append([name[:8].upper(), round(float(r_["value"][1]) * 100), r_["metric"].get("id", "").split("/")[1] if "/" in r_["metric"].get("id", "") else ""])
        st.sort(key=lambda x: (want.index(x[0].lower()) if x[0].lower() in want else 99, -x[1]))
    except Exception: pass
    d["storage"] = st[:4]
    tun = {}
    try:
        for r_ in prom("cloudflared_tunnel_server_locations"):
            loc = (r_["metric"].get("edge_location") or "")[:3].lower()
            if loc: tun[loc] = tun.get(loc, 0) + 1
    except Exception: pass
    d["tunnel"] = [[k.upper(), *COLO[k], n] for k, n in tun.items() if k in COLO] or [[n, lon, lat, 0] for n, lon, lat in CFG.get("cf_tunnel", [["LHR", -0.45, 51.47]])]
    try: d["cpu24"] = [round(float(v) * 100) for _, v in prom_series('avg(pve_cpu_usage_ratio{id=~"node/.*"})', 24, 3600)[0]["values"]]
    except Exception: d["cpu24"] = []
    WALL_CACHE.update(t=time.time(), d=d); return d


def wall_data():
    """Everything the TV shows: no buttons, no secrets, nothing it could change."""
    m, inv = STATE["model"] or {}, INVENTORY["data"] or {}
    v12, now = inv.get("v12") or {}, time.time()
    att = q("SELECT COUNT(*) n FROM attacks WHERE t > ?", (now - 86400,), one=True)["n"]
    per_h = [0] * 24
    for r_ in q("SELECT t FROM attacks WHERE t > ?", (now - 86400,)): per_h[min(23, int((now - r_["t"]) // 3600))] += 1
    top = q("SELECT ip, COUNT(*) n, MAX(country) c FROM attacks WHERE t > ? GROUP BY ip ORDER BY n DESC LIMIT 6", (now - 86400,))
    red = []
    for r_ in top:
        i = ipinfo(r_["ip"]) or {}
        red.append({"n": r_["n"], "cc": i.get("cc") or r_["c"], "org": (i.get("org") or "")[:28], "lat": i.get("lat"), "lon": i.get("lon")})
    guests = [{"id": g["id"], "title": g["title"], "sub": g["sub"], "type": g["type"], "name": g["name"], "up": g["up"], "state": g["state"], "sec": g["sec"], "fw": g["fw"],
               "bk": ((((inv.get("guests") or {}).get(g["id"]) or {}).get("backups") or [{}])[-1:] or [{}])[0].get("time")} for g in m.get("guests", [])]
    comp = (v12.get("compliance") or {}).get("machines") or {}
    cidx = [x.get("index") for x in comp.values() if isinstance(x, dict) and x.get("index")]
    pw = inv.get("power") or {}
    return {"now": now, "threat": {"level": LEVELS[THREAT["level"]], "reasons": THREAT["reasons"][:3]}, "score": m.get("score"),
            "guests": guests, "host": {"sec": (m.get("host") or {}).get("sec"), "fw": (m.get("host") or {}).get("fw"), "ip": CFG.get("runner_ip", "")},
            "attacks_24h": att, "per_hour": list(reversed(per_h)), "top": red, "home": CFG.get("home", {"lat": 51.51, "lon": -0.13}),
            "layers": {"cloudflare": att, "firewall": (m.get("counters") or {}).get("drops24", 0), "authelia": (m.get("counters") or {}).get("failed_24h", 0),
                       "got_in": len([h for h in HONEY["hits"] if now - h["t"] < 86400])},
            "backups": m.get("backups"), "backup_time": CFG.get("backup_time", "01:30"), "cert_days": (m.get("counters") or {}).get("cert_days"),
            "sec_updates": (m.get("counters") or {}).get("sec_updates"), "logins_24h": (m.get("counters") or {}).get("logins_24h"),
            "exposure_ports": len((inv.get("exposure") or {}).get("ports") or []) if (inv.get("exposure") or {}).get("time") else None,
            "tripwires": len(HONEY["hits"]), "honeypots": len(HONEY["listening"]),
            "decoy": {"installed": (v12.get("decoy") or {}).get("installed"), "hits": len((v12.get("decoy") or {}).get("hits") or [])},
            "canaries": len([c for c in (v12.get("canaries") or {}).get("tokens", []) if c.get("state") == "armed"]),
            "baselines_new": sum(len(b.get("new", [])) for b in (v12.get("baselines") or {}).values()),
            "changes": len((inv.get("integrity") or {}).get("changes", [])), "lan_unknown": len(m.get("lan_unknown") or []),
            "healed_7d": len([x for x in (v12.get("heal") or {}).get("log", []) if now - x["t"] < 7 * 86400 and x.get("ok")]),
            "compliance": round(sum(cidx) / len(cidx)) if cidx else None, "quarantined": len(v12.get("quarantine") or {}),
            "power": {"watts": pw.get("watts"), "month_gbp": pw.get("month_gbp")}, "storage": CFG.get("wall_storage"),
            "cf_tunnel": CFG.get("cf_tunnel", [["LHR", -0.45, 51.47], ["MAN", -2.27, 53.35]]),
            "ts_online": len([d for d in (inv.get("ts_api") or {}).get("devices", []) if d.get("online")]), "ts_total": len((inv.get("ts_api") or {}).get("devices", [])),
            "trivy_crit": sum(i.get("critical") or 0 for i in (inv.get("trivy") or {}).get("images", [])),
            "events": [e for e in EVENTS[:8]], "health": [{"name": c["name"], "ok": c["ok"]} for c in (inv.get("health") or {}).get("checks", [])],
            "lockdown": bool(v12.get("lockdown")), "m": WALL_CACHE["d"], "alerts": (m.get("counters") or {}).get("alerts", 0), "ver": VERSION}


def compute_threat():
    now, inv = time.time(), INVENTORY["data"] or {}
    v12 = inv.get("v12") or {}
    reasons, lvl = [], 0
    att_1h = q("SELECT COUNT(*) n FROM attacks WHERE t > ?", (now - 3600,), one=True)["n"]
    bad_login_1h = q("SELECT COUNT(*) n FROM logins WHERE t > ? AND failed=1", (now - 3600,), one=True)["n"]
    # 13.0.1: a passkey answer for a challenge the page no longer knows (page restarted by an update, or it timed out) is not a wrong code
    bad_unlock_1h = q("SELECT COUNT(*) n FROM audit WHERE t > ? AND kind='REJECTED' AND msg LIKE 'unlock%' AND msg NOT LIKE '%challenge unknown or expired%'", (now - 3600,), one=True)["n"]
    trips = [h for h in HONEY["hits"] if now - h["t"] < 7200]
    decoy = [h for h in (v12.get("decoy") or {}).get("hits", []) if now - decoy_t(h) < 7200]
    new_base = sum(len(b.get("new", [])) for b in (v12.get("baselines") or {}).values())
    if att_1h >= 10: lvl = max(lvl, 1); reasons.append(f"{att_1h} attacks in the last hour")
    if bad_unlock_1h: lvl = max(lvl, 1); reasons.append(f"{bad_unlock_1h} wrong unlock code(s)")
    if new_base: lvl = max(lvl, 1); reasons.append(f"{new_base} never-seen-before behaviour")
    if bad_login_1h >= 5: lvl = max(lvl, 2); reasons.append(f"{bad_login_1h} failed sign-ins in an hour")
    if trips: lvl = max(lvl, 2); reasons.append(f"tripwire touched ({trips[0].get('ip')})")
    if decoy: lvl = max(lvl, 2); reasons.append(f"decoy touched ({decoy[-1].get('ip')})")
    if v12.get("lockdown"): lvl = 3; reasons.insert(0, "lockdown is on")
    if lvl != THREAT["level"]:
        add_event("bad" if lvl > THREAT["level"] else "ok", "THREAT", f"threat level {LEVELS[THREAT['level']]} → {LEVELS[lvl]}" + (f": {reasons[0]}" if reasons else ""))
        if lvl > THREAT["level"] and lvl >= 1:
            notify(f"Threat level {LEVELS[lvl]}", "; ".join(reasons)[:400], "critical" if lvl >= 2 else "warning", "attacks")
        THREAT["since"] = now
    THREAT.update(level=lvl, reasons=reasons, att_1h=att_1h)


DECOY_SEEN = {}


def decoy_t(h):
    """When a decoy hit happened: the decoy log's own ISO time; first-seen time only if that can't be read."""
    try:
        import calendar
        tt = time.strptime(str(h["t"])[:19], "%Y-%m-%dT%H:%M:%S")
        return calendar.timegm(tt) if str(h["t"]).endswith("Z") else time.mktime(tt)
    except Exception: return DECOY_SEEN.setdefault(str(h.get("t")) + str(h.get("ip")), time.time())


def propose(name, actions, why):
    props = kv_get("proposals", [])
    key = name + ":" + json.dumps(actions, sort_keys=True)
    if any(p_["key"] == key and time.time() - p_["t"] < 3600 for p_ in props): return
    auto = bool(((INVENTORY["data"] or {}).get("v12") or {}).get("playbook_auto", {}).get(name))
    props.insert(0, {"id": secrets.token_hex(6), "key": key, "t": time.time(), "name": name, "actions": actions, "why": why[:200],
                     "state": "countdown" if auto else "ask", "deadline": time.time() + 60 if auto else None})
    kv_set("proposals", props[:30])
    add_event("bad", "PLAYBOOK", f"{name}: {why}" + (" · acting in 60 s (undo in the app)" if auto else " · waiting for you"))
    notify(f"Playbook {name}" + (": acting in 60 s" if auto else ": needs you"), why + (" Undo in Security Command." if auto else " Approve or dismiss in Security Command."), "critical", "tripwires")


def run_playbooks():
    """Turn fresh bad signals into proposals; act on auto proposals once their undo window has passed."""
    now, inv = time.time(), INVENTORY["data"] or {}
    v12 = inv.get("v12") or {}
    ip2guest = {v: k for k, v in CFG.get("ips", {}).items()}
    seen = kv_get("pb_seen", {})
    host_ip = CFG.get("runner_ip", "192.168.1.100")
    for h in HONEY["hits"][:20]:
        k = f"trip:{h['t']}:{h.get('ip')}"
        if k in seen or now - h["t"] > 900: continue
        seen[k] = now
        if h.get("ip") == host_ip: continue          # from the Proxmox host: shown and alerted, but there is nothing to quarantine or block
        g = ip2guest.get(h.get("ip"))
        acts = ([{"action": "snapshot", "guest": g}, {"action": "quarantine", "guest": g}] if g and g not in (v12.get("no_quarantine") or ["100", "106"]) else []) + \
               ([{"action": "block_ip", "ip": h["ip"]}] if h.get("ip") and not is_private(h["ip"]) else [])
        if acts: propose("tripwire", acts, f"tripwire touched by {h.get('ip')}" + (f" ({g})" if g else ""))
    for h in (v12.get("decoy") or {}).get("hits", [])[-20:]:
        k = f"decoy:{h['t']}:{h['ip']}"
        DECOY_SEEN.setdefault(h["t"] + h["ip"], now)
        if k in seen: continue
        seen[k] = now
        if now - decoy_t(h) > 900 or h["ip"] == host_ip: continue
        g = ip2guest.get(h["ip"])
        acts = ([{"action": "quarantine", "guest": g}] if g and g not in (v12.get("no_quarantine") or ["100", "106"]) else []) + ([{"action": "block_ip", "ip": h["ip"]}] if not is_private(h["ip"]) else [])
        propose("decoy", acts or [{"action": "watch"}], f"decoy machine touched by {h['ip']} on port {h['port']}")
    if THREAT.get("att_1h", 0) >= 50:
        k = "burst:" + time.strftime("%Y%m%d%H")
        if k not in seen:
            seen[k] = now
            top = q("SELECT ip, COUNT(*) n FROM attacks WHERE t > ? GROUP BY ip ORDER BY n DESC LIMIT 5", (now - 3600,))
            propose("burst", [{"action": "block_ip", "ip": r_["ip"]} for r_ in top if not is_private(r_["ip"])], f"{THREAT['att_1h']} attacks in an hour")
    kv_set("pb_seen", {k: v for k, v in seen.items() if now - v < 7 * 86400})
    props = kv_get("proposals", [])
    changed = False
    for p_ in props:
        if p_["state"] == "countdown" and now >= (p_.get("deadline") or 0):
            for a in p_["actions"]:
                if a["action"] == "watch": continue
                try:
                    j = queue_job({"type": "playbook", "params": dict(name=p_["name"], **a)}, None, "playbook", "auto")
                    a["job"] = j["id"]
                except ValueError as e:
                    a["error"] = str(e)
            p_["state"] = "acted"; changed = True
    if changed: kv_set("proposals", props)


def night_window(now=None):
    lt = time.localtime(now or time.time())
    end = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 7, 0, 0, 0, 0, -1))
    if (now or time.time()) < end: end -= 86400
    return end - 8 * 3600, end


def morning_summary():
    a_, b_ = night_window()
    if time.time() - b_ > 16 * 3600: a_, b_ = time.time() - 8 * 3600, time.time()
    inv = INVENTORY["data"] or {}
    m = STATE["model"] or {}
    attacks = q("SELECT COUNT(*) n FROM attacks WHERE t BETWEEN ? AND ?", (a_, b_), one=True)["n"]
    top = q("SELECT ip, COUNT(*) n, MIN(t) t, MAX(path) path FROM attacks WHERE t BETWEEN ? AND ? GROUP BY ip ORDER BY n DESC LIMIT 1", (a_, b_), one=True)
    lg = q("SELECT COUNT(*) n, SUM(failed) f FROM logins WHERE t BETWEEN ? AND ?", (a_, b_), one=True)
    ch = [c for c in (inv.get("integrity") or {}).get("changes", []) if a_ <= c.get("since", 0) <= b_]
    trips = [h for h in HONEY["hits"] if a_ <= h["t"] <= b_]
    ap = ((inv.get("autopatch") or {}).get("last") or {})
    b = m.get("backups") or {}
    rows = []
    rows.append(["ok" if b.get("ok") and b.get("last_ts") and a_ - 3600 <= b["last_ts"] <= b_ + 3600 else "bad", "Backups",
                 ("nightly backup OK" if b.get("ok") else "nightly backup FAILED") + (" · verify OK" if not b.get("verify_bad") else " · verify FAILED")])
    if ap.get("time") and a_ <= ap["time"] <= b_:
        gs_ = ap.get("guests") or {}
        rb = [g for g, r in gs_.items() if r.get("rolled_back")]
        rows.append(["bad" if rb else "ok", "Auto-patch", ap.get("skipped") or f"{len(gs_)} guests · {sum(int(r.get('installed') or 0) for r in gs_.values())} packages" + (f" · ROLLED BACK {', '.join(rb)}" if rb else " · no rollbacks")])
    else:
        rows.append(["info", "Auto-patch", "did not run in this window"])
    rows.append(["ok" if not attacks else "info", "Attacks", f"{attacks} blocked at Cloudflare" + (f" · busiest {top['ip']} ({top['n']})" if top and top["n"] else "")])
    rows.append(["warn" if (lg["f"] or 0) else "ok", "Logins", f"{lg['n'] or 0} sign-in steps · {lg['f'] or 0} failed"])
    rows.append(["bad" if ch else "ok", "Change detection", f"{len(ch)} unexpected changes" if ch else "no unexpected changes"])
    rows.append(["bad" if trips else "ok", "Tripwires", f"{len(trips)} hits" if trips else "untouched"])
    waiting = [g["title"] for g in m.get("guests", []) if g.get("sec") and g.get("up")]
    if waiting: rows.append(["warn", "Waiting on you", f"security updates on {', '.join(waiting)}"])
    worst = "bad" if any(r_[0] == "bad" for r_ in rows) else ("warn" if any(r_[0] == "warn" for r_ in rows) else "ok")
    return {"from": a_, "to": b_, "rows": rows, "state": worst, "read": kv_get("morning_read", 0) >= b_}


def morning_check():
    if DEMO: return
    p = prefs()
    lt = time.localtime()
    day = time.strftime("%Y-%m-%d")
    hh, mm = map(int, CFG.get("morning_time", "07:30").split(":"))
    if (lt.tm_hour, lt.tm_min) < (hh, mm) or kv_get("morning_sent") == day: return
    kv_set("morning_sent", day)
    if not p.get("morning"): return
    s_ = morning_summary()
    msg = " · ".join(f"{r_[1]}: {r_[2]}" for r_ in s_["rows"])
    notify("While you were asleep: " + {"ok": "quiet night", "warn": "1+ thing waiting", "bad": "something needs you"}[s_["state"]], msg, "warning", "morning")


# ================================================================== HTTP
ONCE = {}            # job id -> a secret shown once (new widget/Siri token)
EXT_RATE = {}        # token hash -> recent request times
NOTICE_SEEN = set()


def v13_ingest(v):
    """Runner news: notices (fan watchdog, catch-up, AI auto-stop) and the once-per-boot report."""
    # 13.0.3: maintenance mode on while a catch-up runs (backups are being made on purpose; no alert noise),
    # and off again when it ends. Maintenance you set yourself is left exactly as it is.
    cu = v.get("catchup") or {}
    auto = kv_get("maint_auto", 0)
    if cu.get("state") == "running" and not auto and maint_until() < time.time():
        kv_set("maint_until", time.time() + 4 * 3600); kv_set("maint_auto", time.time())
        silence("all", 120)
        add_event("info", "MAINT", "maintenance mode on while the catch-up runs")
    elif cu.get("state") != "running" and auto:
        if maint_until() <= kv_get("maint_auto", 0) + 4 * 3600 + 5:                               # still ours: switch it off
            kv_set("maint_until", 0); unsilence_maintenance(); AM_SIL["t"] = 0
        kv_set("maint_auto", 0)
        add_event("info", "MAINT", "maintenance mode off: catch-up finished")
    for n in v.get("notices") or []:
        key = (n.get("t"), n.get("msg"))
        if key in NOTICE_SEEN or not isinstance(n.get("msg"), str): continue
        NOTICE_SEEN.add(key)
        lvl = n.get("level") if n.get("level") in ("ok", "info", "warn", "bad") else "info"
        add_event(lvl, "SYSTEM", n["msg"][:200])
        cat = "hardware" if "fan" in n["msg"].lower() else "backups" if "catch-up" in n["msg"].lower() else "actions"
        notify("Security Command", n["msg"][:200], "critical" if lvl == "bad" and cat == "hardware" else "warning", cat)
    if len(NOTICE_SEEN) > 500: NOTICE_SEEN.clear()
    b = v.get("boot") or {}
    if b.get("state") == "checked" and b.get("final") and isinstance(b.get("booted"), int) and kv_get("boot_reported") != b["booted"]:
        kv_set("boot_reported", b["booted"])
        bad = (b.get("down") or []) + (b.get("apps_down") or []) + [f"container {c}" for c in b.get("containers_down") or []]
        add_event("bad" if bad else "ok", "BOOT", "STRAWHATS started again" + (": not up yet: " + ", ".join(bad)[:160] if bad else ": everything is back"))
        notify("STRAWHATS is back" + (" (needs a look)" if bad else ""), ("Not up yet: " + ", ".join(bad)) if bad else "All machines and services are back.",
               "warning", "boot")


def ext_status():
    m = STATE["model"] or {}
    inv = INVENTORY["data"] or {}
    b = m.get("backups") or {}
    ai = ((inv.get("v13") or {}).get("ai") or {})
    return {"score": m.get("score"), "state": {"ALERT": "Needs a look", "ATTENTION": "Attention"}.get(m.get("overall"), "All normal"),
            "threat": LEVELS[THREAT["level"]].capitalize(), "alerts": len(m.get("firing") or []),
            "backup_ok": bool(b.get("ok")), "backup_age_h": round((time.time() - b["last_ts"]) / 3600, 1) if b.get("last_ts") else None,
            "ai": "on" if ai.get("running") else "off", "maintenance": maint_until() > time.time(), "updated": STATE["updated"]}


def ext_token_scope(raw, scope):
    if not isinstance(raw, str) or not re.fullmatch(r"sct_[A-Za-z0-9_-]{43}", raw): return None
    h = hashlib.sha256(raw.encode()).hexdigest()
    for t in ((INVENTORY["data"] or {}).get("v13") or {}).get("ext_tokens") or []:
        if hmac.compare_digest(str(t.get("hash", "")), h) and scope in (t.get("scopes") or []): return h
    return None


class H(BaseHTTPRequestHandler):
    server_version = "security-command"
    sys_version = ""
    timeout = 20                      # slow clients get dropped
    protocol_version = "HTTP/1.1"

    def log_message(self, *a): pass

    # ---------------------------------------------------------------- helpers
    def via_edge(self):
        return self.client_address[0] in CFG.get("proxy_ips", ["192.168.1.106"])

    def who(self):
        u = self.headers.get("Remote-User", "") if self.via_edge() else ""
        return re.sub(r"[^A-Za-z0-9._@-]", "", u)[:60] or None

    def src(self):
        if self.via_edge():
            xff = (self.headers.get("X-Forwarded-For", "") or "").split(",")[0].strip()
            try: return str(ipaddress.ip_address(xff))
            except ValueError: pass
        return self.client_address[0]

    def secure(self):
        return self.via_edge() and self.headers.get("X-Forwarded-Proto", "") == "https" or CFG.get("cookie_secure", False)

    def cookie_name(self):
        return "__Host-sc" if self.secure() else "sc_sid"

    def sid(self):
        for part in (self.headers.get("Cookie", "") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == self.cookie_name() and re.fullmatch(r"[A-Za-z0-9_-]{43}", v): return v
        return None

    def send(self, code, body, ctype, extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", REPORT_CSP if (extra or {}).pop("_report", False) else CSP)
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)

    def json(self, obj, code=200, extra=None):
        self.send(code, json.dumps(obj, separators=(",", ":")), "application/json", extra)

    def err(self, code, msg):
        self.json({"error": msg}, code)

    def body(self, limit):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n <= 0 or n > limit: raise ValueError("size")
        d = json.loads(self.rfile.read(n))
        if not isinstance(d, dict): raise ValueError("shape")
        return d

    def same_origin(self):
        sfs = self.headers.get("Sec-Fetch-Site")
        if sfs is not None: return sfs == "same-origin"
        o = self.headers.get("Origin")
        if not o: return False
        return urllib.parse.urlparse(o).netloc == (self.headers.get("Host") or "")

    # ---------------------------------------------------------------- 13.0: widget / Siri tokens (/ext/v1/*, no Authelia, LAN + Tailscale only)
    def ext_auth(self, scope):
        """Returns the token hash or None (and answers the request). Only from the edge proxy, only from private
        addresses, rate-limited; actions are verified AGAIN by the runner against its own copy of the token hash."""
        now = time.time()
        fails = [t for t in EXT_RATE.get("_fail", []) if now - t < 600]; EXT_RATE["_fail"] = fails
        if len(fails) >= 20: self.err(429, "too many bad tokens: wait 10 minutes"); return None
        if not (self.via_edge() or DEMO) or not is_private(self.src()):
            self.err(403, "home network or Tailscale only"); return None
        auth = self.headers.get("Authorization", "")
        raw = auth[7:].strip() if auth.startswith("Bearer ") else ""
        h = ext_token_scope(raw, scope)
        if not h:
            fails.append(now); audit("DENIED", f"widget/Siri token refused for {scope}", None, None, self.src())
            self.err(401, "token not valid for this"); return None
        hits = [t for t in EXT_RATE.get(h, []) if now - t < 300]
        if len(hits) >= 30: self.err(429, "slow down"); return None
        EXT_RATE[h] = hits + [now]
        return raw

    # ---------------------------------------------------------------- runner side (unchanged protocol + wanted list)
    def is_runner(self):
        tok = runner_token()
        given = self.headers.get("X-Runner-Token", "")
        ip_ok = self.client_address[0] == CFG.get("runner_ip", "192.168.1.100") or (DEMO and self.client_address[0] == "127.0.0.1")
        return bool(tok) and ip_ok and hmac.compare_digest(tok, given)

    def runner_post(self, path):
        if not self.is_runner():
            audit("DENIED", f"runner call refused from {self.client_address[0]}")
            return self.send(403, b"forbidden", "text/plain")
        try:
            d = self.body(6_000_000)
        except Exception:
            return self.send(400, b"bad request", "text/plain")
        with LOCK:
            if path == "/api/runner/inventory" and isinstance(d.get("partial_v12"), dict):
                cur = INVENTORY["data"] or {}
                for k_, v_ in d["partial_v12"].items():
                    if k_ in ("decoy",) and isinstance(v_, dict): cur.setdefault("v12", {})[k_] = v_
                INVENTORY["data"] = cur
            elif path == "/api/runner/inventory":
                INVENTORY.update(data=d, time=time.time())
                v13_ingest(d.get("v13") or {})
            elif path == "/api/runner/push-gone":
                ids = {str(x) for x in (d.get("ids") or []) if isinstance(x, str)}
                kv_set("push_subs", [x for x in kv_get("push_subs", []) if x["id"] not in ids])
            else:
                j = JOBS.get(str(d.get("id")))
                if not j: return self.send(404, b"no job", "text/plain")
                st = d.get("status")
                if st not in ("running", "done", "failed", "rejected"): return self.send(400, b"bad status", "text/plain")
                j.update(status=st, updated=time.time(), log=[str(x)[:500] for x in (d.get("log") or [])][-400:],
                         result=d.get("result") if isinstance(d.get("result"), (dict, type(None))) else None)
                if j["type"] == "ext_token" and isinstance(j["result"], dict) and j["result"].get("token"):
                    ONCE[j["id"]] = str(j["result"].pop("token"))[:80]         # shown once to the browser that asked, then gone
                if st in ("done", "failed", "rejected"):
                    r = j["result"] or {}
                    live = bool(r.get("live"))
                    audit(st.upper(), describe(j) + (" (dry run)" if st == "done" and r.get("live") is False and j["type"] not in ("unlock", "lock") else "") + (f" · {r.get('error')}" if r.get("error") else ""), j["id"],
                          j.get("who"), j.get("src"), r.get("approval"))
                    if j["type"] == "silence" and st == "done" and r.get("approved"):
                        ok = silence(j["params"]["guest"], j["params"]["minutes"])
                        audit("SILENCE", f"alerts for {j['params']['guest']} silenced {j['params']['minutes']} min" if ok else "silence FAILED", j["id"])
                    on_job_finished(j, st, r)
                    quiet_types = ("unlock", "lock", "ip_lookup", "exposure")
                    if j["type"] not in quiet_types and (live or st == "rejected" or (st == "failed" and not j.get("dry"))):
                        lvl = "critical" if st == "rejected" else "warning"
                        notify(f"Security Command: {j['type']} {st}", describe(j) + (f" · {r.get('error')}" if r.get('error') else ""), lvl, "actions")
                    if j["type"] not in ("ip_lookup", "unlock", "lock", "passkey_register", "passkey_remove") or st != "done":
                        add_event({"done": "ok", "failed": "bad", "rejected": "bad"}[st], "ACTION", f"{describe(j)} → {st}" + (" (dry run)" if st == "done" and r.get("live") is False else ""))
        self.send(200, b'{"ok":true}', "application/json")

    # ---------------------------------------------------------------- browser side
    def do_POST(self):
        path = self.path.split("?")[0]
        if path in ("/api/runner/inventory", "/api/runner/result", "/api/runner/push-gone"):
            return self.runner_post(path)
        if path in ("/ext/v1/ai", "/ext/v1/maint"):
            scope = path.rsplit("/", 1)[-1]
            with LOCK:
                raw = self.ext_auth(scope)
                if not raw: return
                try:
                    d = self.body(200) if int(self.headers.get("Content-Length", "0") or 0) else {}
                    if not isinstance(d, dict): raise ValueError("bad request")
                    if scope == "ai":
                        if d.get("action", "start") != "start": raise ValueError("a widget token can only start the AI VM")
                        job = queue_job({"type": "ai_power", "params": {"action": "start"}}, None, "widget/Siri", self.src())
                    else:
                        job = queue_job({"type": "maint", "params": {"minutes": 60 if d.get("on", True) else 0}}, None, "widget/Siri", self.src())
                except ValueError as e:
                    return self.err(400, str(e))
                job["ext"] = raw                       # the runner checks the token itself; dropped once sent
                return self.json({"ok": True, "queued": job["type"]})
        sid = self.sid()
        if not sid or not self.same_origin() or not hmac.compare_digest(self.headers.get("X-CSRF", ""), csrf_for(sid)):
            audit("DENIED", f"request without valid session/CSRF to {path[:60]}", None, self.who(), self.src())
            return self.err(403, "session expired: reload the page")
        sh = sid_hash(sid)
        try:
            d = self.body(20_000)
        except Exception:
            return self.err(400, "bad request")
        who, src = self.who(), self.src()
        try:
            with LOCK:
                if path == "/api/v1/jobs":
                    if THREAT["level"] >= 2 and d.get("type") not in READ_ONLY_JOBS and not d.get("code") and not d.get("passkey") and d.get("type") != "lockdown":
                        return self.err(423, f"threat level {LEVELS[THREAT['level']]}: changes need a fresh passkey or code right now")
                    job = queue_job(d, sh, who, src)
                    return self.json({"id": job["id"], "fresh_code": needs_fresh_code(job)})
                if path == "/api/v1/unlock":
                    now = time.time()
                    SESS_RATE[sh] = [t for t in SESS_RATE.get(sh, []) if now - t < 900] + [now]
                    if len(SESS_RATE[sh]) > 6: return self.err(429, "too many tries: wait 15 minutes")
                    if THREAT["level"] >= 2 and d.get("code") and passkeys_registered():
                        return self.err(423, "threat level HIGH: unlock with your passkey")
                    mins = 15 if THREAT["level"] >= 1 else 60
                    job = queue_job({"type": "unlock", "params": {"minutes": mins}, "code": d.get("code"), "passkey": d.get("passkey")}, sh, who, src)
                    return self.json({"id": job["id"], "minutes": mins})
                if path == "/api/v1/approve/start":
                    for k_ in [k_ for k_, a in APPROVALS.items() if time.time() - a["t"] > 180]: APPROVALS.pop(k_, None)
                    if sum(1 for a in APPROVALS.values() if a["sess"] == sh) >= 3: return self.err(429, "too many open requests")
                    tok = secrets.token_urlsafe(18)
                    APPROVALS[tok] = {"sess": sh, "t": time.time(), "ip": src, "ua": re.sub(r"[^A-Za-z0-9 ._;/()-]", "", self.headers.get("User-Agent", ""))[:120], "state": "pending"}
                    return self.json({"token": tok, "expires": 120})
                if path.startswith("/api/v1/approve/"):
                    tok = path.rsplit("/", 1)[-1]; a = APPROVALS.get(tok)
                    if not a or time.time() - a["t"] > 120 or a["state"] != "pending": return self.err(410, "this request has expired or was used")
                    if d.get("deny"):
                        a["state"] = "denied"
                        add_event("bad", "SESSION", f"unlock request from {a['ip']} denied on your phone")
                        notify("Unlock request denied", f"You pressed 'Not me' for an unlock request from {a['ip']}.", "critical", "logins")
                        return self.json({"ok": True})
                    job = queue_job({"type": "unlock", "params": {"minutes": 15 if THREAT["level"] >= 1 else 60}, "passkey": d.get("passkey")}, a["sess"], who, src)
                    a.update(state="pending", job=job["id"])
                    return self.json({"id": job["id"]})
                if path.startswith("/api/v1/proposals/"):
                    pid = path.rsplit("/", 1)[-1]; act = d.get("act")
                    props = kv_get("proposals", []); p_ = next((x for x in props if x["id"] == pid), None)
                    if not p_: return self.err(404, "no such proposal")
                    if act == "undo" and p_["state"] == "countdown":
                        p_["state"] = "undone"; add_event("ok", "PLAYBOOK", f"{p_['name']}: you pressed Undo")
                    elif act == "dismiss" and p_["state"] in ("ask", "countdown"):
                        p_["state"] = "dismissed"; add_event("info", "PLAYBOOK", f"{p_['name']}: dismissed")
                    else:
                        return self.err(400, "nothing to do")
                    kv_set("proposals", props); audit("PLAYBOOK", f"{act} {p_['name']}", None, who, src, "session")
                    return self.json({"ok": True})
                if path == "/api/v1/lock":
                    UNLOCK.pop(sh, None)
                    queue_job({"type": "lock", "params": {}}, sh, who, src)
                    return self.json({"ok": True})
                if path == "/api/v1/morning/read":
                    kv_set("morning_read", time.time()); return self.json({"ok": True})
                # everything below changes page-side settings: needs an unlocked session
                if not unlocked(sh):
                    return self.err(401, "locked: enter your code first")
                if path == "/api/v1/ack":
                    key = str(d.get("key", ""))
                    if not re.fullmatch(r"(host|[0-9]{3,4}):updates", key): return self.err(400, "bad key")
                    (ACKS.add if d.get("ack") else ACKS.discard)(key)
                    add_event("info", "ACK", f"{'acknowledged' if d.get('ack') else 'un-acknowledged'} {key}")
                elif path == "/api/v1/review":
                    g = str(d.get("guest", ""))
                    gm = next((x for x in (STATE["model"] or {}).get("guests", []) if x["id"] == g), None)
                    if not gm: return self.err(400, "unknown guest")
                    rv = kv_get("reviewed", {}); rv[g] = gm["ports"]; kv_set("reviewed", rv)
                    CFG["expected_ports"][g] = gm["ports"]
                    add_event("ok", "GUEST", f"{gm['title']} reviewed · expected ports {' '.join(map(str, gm['ports'])) or 'none'}")
                elif path == "/api/v1/prefs":
                    p = prefs()
                    for k, v in d.items():
                        if k in NOTIFY_DEFAULTS and isinstance(v, bool) and isinstance(NOTIFY_DEFAULTS[k], bool): p[k] = v
                        elif k in ("quiet_from", "quiet_to") and isinstance(v, str) and re.fullmatch(r"([01][0-9]|2[0-3]):[0-5][0-9]", v): p[k] = v
                    kv_set("prefs", p)
                elif path == "/api/v1/verify":
                    ip = str(d.get("ip", ""))
                    kv_set("verify", [x for x in kv_get("verify", []) if x["ip"] != ip])
                    add_event("ok", "LOGIN", f"sign-in from {ip} confirmed as you")
                elif path == "/api/v1/wall-links":
                    links = kv_get("wall_links", [])
                    if d.get("revoke"):
                        links = [l_ for l_ in links if l_["id"] != str(d["revoke"])]; kv_set("wall_links", links)
                    else:
                        tok = secrets.token_urlsafe(24); name = re.sub(r"[^A-Za-z0-9 ._'-]", "", str(d.get("name", "TV")))[:30] or "TV"
                        links.append({"id": secrets.token_hex(4), "name": name, "hash": hashlib.sha256(tok.encode()).hexdigest(), "t": time.time(), "last": None})
                        kv_set("wall_links", links[-10:])
                        audit("SETTING", f"wall link '{name}' created", None, who, src, "unlocked session")
                        return self.json({"ok": True, "token": tok})
                elif path == "/api/v1/push/subscribe":
                    ep = str(d.get("endpoint", ""))
                    if not push_ok_endpoint(ep): return self.err(400, "this browser's push service is not on the allow-list")
                    subs = [x for x in kv_get("push_subs", []) if x["endpoint"] != ep]
                    name = re.sub(r"[^A-Za-z0-9 ._'-]", "", str(d.get("name", "")))[:30] or "This device"
                    subs.append({"id": secrets.token_hex(4), "endpoint": ep, "name": name, "t": time.time()})
                    kv_set("push_subs", subs[-10:])
                    audit("SETTING", f"push notifications on for '{name}'", None, who, src, "unlocked session")
                    return self.json({"ok": True})
                elif path == "/api/v1/push/unsubscribe":
                    sid_ = str(d.get("id", ""))
                    kv_set("push_subs", [x for x in kv_get("push_subs", []) if x["id"] != sid_])
                elif path == "/api/v1/push/test":
                    push_queue("test", "info")
                    return self.json({"ok": True})
                elif path == "/api/v1/am/unsilence":
                    # 13.0.4: ending a silence only ever turns alerts back ON, so an unlocked session is enough
                    sid = str(d.get("id", ""))
                    if not SIL_ID.fullmatch(sid) or sid not in {r["id"] for r in am_silences()["rows"]}: raise ValueError("unknown silence")
                    if not DEMO: am_api("DELETE", f"/api/v2/silence/{sid}")
                    kv_set("sc_silences", [x for x in kv_get("sc_silences", []) if x.get("id") != sid]); AM_SIL["t"] = 0
                    audit("DONE", f"alert silence {sid[:8]}… removed", None, who, src, "unlocked session")
                    add_event("info", "MAINT", "an alert silence was removed: alerts reach you again")
                    return self.json({"ok": True})
                elif path == "/api/v1/welcome/dismiss":
                    kv_set("welcome_dismissed", int(((INVENTORY["data"] or {}).get("v13") or {}).get("boot", {}).get("booted") or 0))
                elif path == "/api/v1/safe-ip":
                    ipaddress.ip_address(str(d.get("ip", "")))
                    sf = set(kv_get("safe_ips", [])); sf.add(str(d["ip"])); kv_set("safe_ips", sorted(sf)[-500:])
                else:
                    return self.err(404, "not found")
                audit("SETTING", f"{path.rsplit('/', 1)[-1]} {json.dumps(d)[:120]}", None, who, src, "unlocked session")
                if LAST_RAW.get("raw"): STATE["model"] = build(LAST_RAW["raw"])
                save_state()
                return self.json({"ok": True})
        except ValueError as e:
            return self.err(400, str(e))
        except Exception:
            return self.err(400, "bad request")

    def do_HEAD(self):
        return self.do_GET()

    def do_GET(self):
        try:
            return self._get()
        except (ValueError, KeyError, TypeError):
            return self.err(400, "bad request")
        except Exception as e:
            print("GET error:", type(e).__name__, str(e)[:120], flush=True)
            return self.err(500, "server error")

    def _get(self):
        u = urllib.parse.urlparse(self.path)
        path, qs = u.path, urllib.parse.parse_qs(u.query)
        if path in ("/", "/index.html"):
            extra = {}
            sid = self.sid()
            if not sid:
                sid = secrets.token_urlsafe(32)
                extra["Set-Cookie"] = f"{self.cookie_name()}={sid}; Path=/; HttpOnly; SameSite=Strict" + ("; Secure" if self.secure() else "")
            return self.send(200, open(os.path.join(STATIC_DIR, "index.html"), "rb").read(), "text/html; charset=utf-8", extra)
        if path.startswith("/static/"):
            name = path[8:]
            if name not in STATIC: return self.send(404, b"not found", "text/plain")
            return self.send(200, open(os.path.join(STATIC_DIR, name), "rb").read(), STATIC[name])
        if path == "/wall":
            if not wall_ok(self, (qs.get("k") or [""])[0]): return self.send(403, b"This wall link is not valid here (home network only, revocable in Settings).", "text/plain")
            return self.send(200, open(os.path.join(STATIC_DIR, "wall.html"), "rb").read(), "text/html; charset=utf-8")
        if path == "/api/wall":
            with LOCK: ok_ = wall_ok(self, (qs.get("k") or [""])[0])
            if not ok_: return self.err(403, "not allowed")
            wall_metrics()                                   # Prometheus reads happen outside the lock
            with LOCK:
                if not wall_ok(self, (qs.get("k") or [""])[0]): return self.err(403, "not allowed")
                return self.json(wall_data())
        if path in ROOT_FILES:
            fn, ct = ROOT_FILES[path]
            extra = {"Service-Worker-Allowed": "/"} if fn == "sw.js" else None
            return self.send(200, open(os.path.join(STATIC_DIR, fn), "rb").read(), ct, extra)
        if path == "/ext/v1/status":
            with LOCK:
                if not self.ext_auth("status"): return
                return self.json(ext_status())
        if path == "/api/health":
            with LOCK:
                ok = STATE["model"] is not None and STATE["error"] is None
            return self.json({"ok": ok, "version": VERSION}, 200 if ok else 503)
        if path == "/api/runner/poll":
            if not self.is_runner():
                audit("DENIED", f"runner poll refused from {self.client_address[0]}")
                return self.send(403, b"forbidden", "text/plain")
            with LOCK:
                now, out = time.time(), []
                for j in sorted(JOBS.values(), key=lambda j: j["created"]):
                    # 13.0.3: a job the runner stopped reporting on (runner restarted mid-job) doesn't stay "running" forever
                    if j["status"] == "running" and now - j.get("updated", now) > 900:
                        j.update(status="failed", updated=now, result={"error": "no news from the runner for 15 minutes (restarted?): check the job's work by hand"})
                        audit("FAILED", describe(j) + " · no news from the runner for 15 minutes", j["id"])
                        add_event("bad", "ACTION", f"{describe(j)} → failed (runner stopped reporting)")
                        continue
                    if j["status"] == "queued":
                        if now - j["created"] > 600:
                            j.update(status="rejected", result={"error": "expired: runner did not pick it up in 10 min"}); continue
                        out.append({"id": j["id"], "type": j["type"], "params": j["params"], "dry": j["dry"],
                                    "code": j.get("code"), "passkey": j.get("passkey"), "session": j.get("session"), "ext": j.get("ext")})
                        j["status"], j["updated"] = "sent", now
                        j.pop("code", None); j.pop("passkey", None); j.pop("ext", None)          # proofs never stay on the page
                        if len(out) >= 1: break      # one at a time
                wanted = wanted_geo()
                ch = [c for c in (qs.get("ch") or [""])[0].split(",") if re.fullmatch(r"[A-Za-z0-9_-]{43}", c)][:10]
                if ch: CHALLENGES.update(list=ch, t=time.time(), used=set(x for x in CHALLENGES["used"] if x in ch))
                push = None
                if PUSH["pending"]:
                    push = {"send": True, "urgent": PUSH["urgent"], "subs": [{"id": x["id"], "endpoint": x["endpoint"]} for x in kv_get("push_subs", [])]}
                    PUSH.update(pending=False, urgent=False)
            return self.json({"jobs": out, "geo": wanted, "maint_until": maint_until(), "push": push})
        # ---- everything else needs a browser session (cookie set by the app page)
        sid = self.sid()
        if not sid:
            return self.err(401, "no session: open the app page first")
        sh = sid_hash(sid)
        with LOCK:
            v12 = (INVENTORY["data"] or {}).get("v12") or {}
            if path == "/api/v1/passkey/options":
                left = [c for c in CHALLENGES["list"] if c not in CHALLENGES["used"]]
                if not left or time.time() - CHALLENGES["t"] > 150: return self.err(503, "runner not connected: use your code")
                ch = left[0]; CHALLENGES["used"].add(ch)
                return self.json({"challenge": ch, "rp_id": (v12.get("webauthn") or {}).get("rp_id"), "ids": [k["id"] for k in v12.get("passkeys", [])],
                                  "user": self.who() or "admin"})
            if path.startswith("/api/v1/approve/"):
                parts = path.split("/"); tok = parts[4] if len(parts) > 4 else ""
                a = APPROVALS.get(tok)
                if not a: return self.err(404, "no such request")
                if path.endswith("/status"):
                    if a["sess"] != sh: return self.err(403, "not yours")
                    st_ = a["state"] if time.time() - a["t"] < 120 or a["state"] != "pending" else "expired"
                    return self.json({"state": st_})
                return self.json({"ip": a["ip"], "ua": a["ua"], "t": a["t"], "state": a["state"], "expired": time.time() - a["t"] > 120})
            if path == "/api/v1/push/latest":           # for the phone's service worker: vague text only, works while locked
                return self.json({"rows": PUSH["latest"][:3]})
            own_job = path.startswith("/api/v1/jobs/") and (JOBS.get(path.rsplit("/", 1)[-1]) or {}).get("session") == sh
            if path not in ("/api/v1/me",) and not own_job and not unlocked(sh):
                return self.err(401, "locked")            # locked: no data at all, except the result of this browser's own unlock
            if path == "/api/v1/proposals":
                return self.json({"rows": kv_get("proposals", [])[:20]})
            if path == "/api/v1/wall-links":
                return self.json({"rows": [{k: v for k, v in l_.items() if k != "hash"} for l_ in kv_get("wall_links", [])]})
            if path == "/api/v1/wall-preview":
                return self.json(wall_data())
            if path == "/api/v1/replay":
                a_ = float((qs.get("from") or [time.time() - 3600])[0]); b_ = float((qs.get("to") or [time.time()])[0])
                if b_ - a_ > 7 * 86400 or b_ < a_: return self.err(400, "range too large")
                ev = q("SELECT t, level, kind, msg FROM events WHERE t BETWEEN ? AND ? ORDER BY t LIMIT 2000", (a_, b_))
                at = q("SELECT t, ip, country, action, path FROM attacks WHERE t BETWEEN ? AND ? ORDER BY t LIMIT 3000", (a_, b_))
                lg = q("SELECT t, ip, user, step, failed FROM logins WHERE t BETWEEN ? AND ? ORDER BY t LIMIT 500", (a_, b_))
                geo = {}
                for r_ in at:
                    if r_["ip"] not in geo:
                        i = ipinfo(r_["ip"]) or {}; geo[r_["ip"]] = [i.get("lat"), i.get("lon"), i.get("org")]
                return self.json({"events": ev, "attacks": at, "logins": lg, "geo": geo})
            if path == "/api/v1/me":
                return self.json({"csrf": csrf_for(sid), "version": VERSION, "user": self.who() or "you",
                                  "unlocked_until": UNLOCK.get(sh, 0) if unlocked(sh) else 0,
                                  "maint_until": maint_until(), "now": time.time(), "demo": DEMO,
                                  "unlock_minutes": CFG.get("unlock_minutes", 60), "prefs": prefs(),
                                  "links": CFG.get("links", {"grafana": "https://grafana.lab.example.com", "cloudflare": "https://dash.cloudflare.com",
                                                             "tailscale": "https://login.tailscale.com/admin/machines", "wiki": "https://wiki.lab.example.com"}),
                                  "backup_time": CFG.get("backup_time", "01:30"), "home": CFG.get("home", {"lat": 51.51, "lon": -0.13}),
                                  "threat": {"level": THREAT["level"], "name": LEVELS[THREAT["level"]], "reasons": THREAT["reasons"]},
                                  "passkeys": len(v12.get("passkeys", [])), "lockdown": bool(v12.get("lockdown")),
                                  "welcome_dismissed": kv_get("welcome_dismissed", 0)})
            if path == "/api/state":
                return self.json({"model": STATE["model"], "error": STATE["error"],
                                  "age": time.time() - STATE["updated"] if STATE["updated"] else None,
                                  "verify": kv_get("verify", []), "maint_until": maint_until()})
            if path == "/api/inventory":
                return self.json({"inventory": INVENTORY["data"], "age": time.time() - INVENTORY["time"] if INVENTORY["time"] else None,
                                  "jobs": [public_job(j) for j in sorted(JOBS.values(), key=lambda j: -j["created"])[:60]]})
            if path.startswith("/api/v1/jobs/"):
                j = JOBS.get(path.rsplit("/", 1)[-1])
                if not j: return self.err(404, "no job")
                out = public_job(j, True)
                if j["id"] in ONCE and j.get("session") == sh:
                    out = dict(out, result=dict(out.get("result") or {}, token=ONCE.pop(j["id"])))
                return self.json(out)
            if path == "/api/v1/push/subs":
                return self.json({"rows": [{"id": x["id"], "name": x["name"], "t": x["t"],
                                            "service": urllib.parse.urlparse(x["endpoint"]).hostname} for x in kv_get("push_subs", [])],
                                  "key": ((INVENTORY["data"] or {}).get("v13") or {}).get("push_key")})
            if path == "/api/v1/audit":
                before = float((qs.get("before") or [time.time() + 1])[0])
                rows = q("SELECT t, kind, msg, job, who, src, approval FROM audit WHERE t < ? ORDER BY t DESC LIMIT 100", (before,))
                return self.json({"rows": rows})
            if path == "/api/v1/events":
                hours = min(max(int((qs.get("hours") or [24])[0]), 1), 24 * 90)
                return self.json({"rows": q("SELECT t, level, kind, msg FROM events WHERE t > ? ORDER BY t DESC LIMIT 500", (time.time() - hours * 3600,))})
            if path == "/api/v1/attacks":
                hours = min(max(int((qs.get("hours") or [24])[0]), 1), 24 * 90)
                since = time.time() - hours * 3600
                rows = q("SELECT t, ip, country, action, host, path, source, layer FROM attacks WHERE t > ? ORDER BY t DESC LIMIT 300", (since,))
                by_ip = q("SELECT ip, COUNT(*) n, MAX(t) last, MAX(country) country, MAX(path) path FROM attacks WHERE t > ? GROUP BY ip ORDER BY n DESC LIMIT 100", (since,))
                hours_ = [0] * 24
                for r_ in q("SELECT t FROM attacks WHERE t > ?", (time.time() - 30 * 86400,)):
                    hours_[time.localtime(r_["t"]).tm_hour] += 1
                for r_ in by_ip: r_["info"] = ipinfo(r_["ip"])
                blocked = set(((INVENTORY["data"] or {}).get("cf_blocks") or {}).get("ips", []))
                for r_ in by_ip: r_["blocked"] = r_["ip"] in blocked
                return self.json({"rows": rows, "by_ip": by_ip, "by_hour": hours_, "total": len(rows)})
            if path == "/api/v1/map":
                hours = min(max(int((qs.get("hours") or [24])[0]), 1), 24 * 30)
                since = time.time() - hours * 3600
                red = []
                for r_ in q("SELECT ip, COUNT(*) n, MAX(t) last, MAX(path) path, MAX(country) country FROM attacks WHERE t > ? GROUP BY ip ORDER BY n DESC LIMIT 60", (since,)):
                    i = ipinfo(r_["ip"]) or {}
                    if i.get("lat") is not None: red.append(dict(r_, lat=i["lat"], lon=i["lon"], org=i.get("org"), country=i.get("country") or r_["country"]))
                green, local = [], 0
                for r_ in q("SELECT ip, user, COUNT(*) n, MAX(t) last FROM logins WHERE t > ? AND failed=0 AND step='2FA' GROUP BY ip, user", (time.time() - 30 * 86400,)):
                    if is_private(r_["ip"]): local += 1; continue
                    i = ipinfo(r_["ip"]) or {}
                    if i.get("lat") is not None: green.append(dict(r_, lat=i["lat"], lon=i["lon"], org=i.get("org"), country=i.get("country")))
                return self.json({"home": CFG.get("home", {"lat": 51.51, "lon": -0.13}), "red": red, "green": green, "local_logins": local})
            if path == "/api/v1/logins":
                rows = q("SELECT t, ip, user, step, failed, msg FROM logins WHERE t > ? ORDER BY t DESC LIMIT 300", (time.time() - 30 * 86400,))
                for r_ in rows: r_["info"] = None if is_private(r_["ip"] or "") else ipinfo(r_["ip"])
                return self.json({"rows": rows, "verify": kv_get("verify", [])})
            if path.startswith("/api/v1/ip/"):
                ip = urllib.parse.unquote(path[11:])
                try: ip = str(ipaddress.ip_address(ip))
                except ValueError: return self.err(400, "bad IP")
                hist = q("SELECT t, action, host, path, layer FROM attacks WHERE ip=? ORDER BY t DESC LIMIT 50", (ip,))
                lg = q("SELECT t, user, step, failed FROM logins WHERE ip=? ORDER BY t DESC LIMIT 20", (ip,))
                blocked = ip in set(((INVENTORY["data"] or {}).get("cf_blocks") or {}).get("ips", []))
                return self.json({"ip": ip, "private": is_private(ip), "info": ipinfo(ip), "attacks": hist, "logins": lg,
                                  "blocked": blocked, "safe": ip in set(kv_get("safe_ips", []))})
            if path == "/api/v1/uptime":
                since = time.strftime("%Y-%m-%d", time.localtime(time.time() - 30 * 86400))
                rows = q("SELECT name, SUM(ok) ok, SUM(total) total FROM uptime WHERE day >= ? GROUP BY name", (since,))
                return self.json({"rows": [dict(r_, pct=round(100.0 * r_["ok"] / r_["total"], 2) if r_["total"] else None) for r_ in rows]})
            if path == "/api/v1/morning":
                return self.json(morning_summary())
            if path == "/api/v1/report":
                wk = []
                for i in range(8, 0, -1):
                    a_, b_ = time.time() - i * 7 * 86400, time.time() - (i - 1) * 7 * 86400
                    r_ = q("SELECT AVG(score) s FROM score WHERE t BETWEEN ? AND ?", (a_, b_), one=True)
                    wk.append(round(r_["s"]) if r_ and r_["s"] is not None else None)
                a_ = time.time() - 7 * 86400
                return self.json({"weeks": wk,
                                  "attacks": q("SELECT COUNT(*) n FROM attacks WHERE t > ?", (a_,), one=True)["n"],
                                  "failed": q("SELECT COUNT(*) n FROM logins WHERE t > ? AND failed=1", (a_,), one=True)["n"],
                                  "actions": q("SELECT COUNT(*) n FROM audit WHERE t > ? AND kind='DONE'", (a_,), one=True)["n"],
                                  "events": q("SELECT t, level, kind, msg FROM events WHERE t > ? AND level IN ('bad','warn') ORDER BY t DESC LIMIT 30", (a_,))})
            if path == "/api/v1/logs":
                app = (qs.get("app") or [""])[0]
                if app not in LOG_QUERIES: return self.err(400, "unknown log")
                if DEMO:
                    return self.json({"lines": [[time.time() - 60 * i, f"demo log line {i} for {app}"] for i in range(10)]})
                try:
                    return self.json({"lines": [[t, l[:300]] for t, _, l in loki_range(LOG_QUERIES[app], 6, 30)]})
                except Exception:
                    return self.err(502, "Loki not reachable")
            if path == "/report":
                m = STATE["model"]
                return self.send(200, report_html(m) if m else b"starting", "text/html; charset=utf-8", {"_report": True})
        return self.err(404, "not found")


def main():
    global SERVER_KEY
    db_open()
    SERVER_KEY = server_key()
    CFG["expected_ports"].update(kv_get("reviewed", {}))
    clean_passkey_text()
    load_state()
    load_audit()
    host = "127.0.0.1" if DEMO else CFG["listen"]
    threading.Thread(target=poller, daemon=True).start()
    threading.Thread(target=loki_poller, daemon=True).start()
    threading.Thread(target=ingest, daemon=True).start()
    for port in CFG.get("honeypot_ports", []):
        threading.Thread(target=honeypot, args=(port,), daemon=True).start()
    srv = ThreadingHTTPServer((host, CFG["port"]), H)
    srv.daemon_threads = True
    print(f"STRAWHATS SECURITY COMMAND {VERSION} on http://{host}:{CFG['port']}/ ({'demo' if DEMO else 'live'})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()

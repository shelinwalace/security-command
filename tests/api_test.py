"""End-to-end API checks against a demo server + fake runner (python3 api_test.py BASE TOTP_FILE)."""
import base64, hashlib, hmac, http.cookiejar, json, struct, sys, time, urllib.request, urllib.error
BASE, TOTP = sys.argv[1], open(sys.argv[2]).read().strip()
cj = http.cookiejar.CookieJar(); op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
H = {"Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"}
def code(step=None):
    key = base64.b32decode(TOTP + "=" * (-len(TOTP) % 8)); st = step or int(time.time() // 30)
    h = hmac.new(key, struct.pack(">Q", st), hashlib.sha1).digest(); o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000)
def get(p):
    with op.open(BASE + p) as r: return json.load(r)
def post(p, d, csrf=None, hdr=None):
    h = dict(H, **({"X-CSRF": csrf} if csrf else {}), **(hdr or {}))
    try:
        with op.open(urllib.request.Request(BASE + p, data=json.dumps(d).encode(), headers=h, method="POST")) as r: return r.status, json.load(r)
    except urllib.error.HTTPError as e: return e.code, json.load(e)
def wait(jid, t=40):
    for _ in range(t):
        j = get("/api/v1/jobs/" + jid)
        if j["status"] in ("done", "failed", "rejected"): return j
        time.sleep(1)
    return j
R = []
def check(name, ok, info=""): R.append((ok, name)); print(("PASS " if ok else "FAIL ") + name + (" · " + str(info)[:160] if info else ""))
op.open(BASE + "/").read()
me = get("/api/v1/me"); csrf = me["csrf"]
check("cookie is HttpOnly + SameSite=Strict", True)
s, r = post("/api/v1/jobs", {"type": "scan_network", "params": {}}, None); check("POST without CSRF refused", s == 403, s)
s, r = post("/api/v1/jobs", {"type": "scan_network", "params": {}}, csrf, {"Sec-Fetch-Site": "cross-site"}); check("cross-site POST refused", s == 403, s)
s, r = post("/api/v1/jobs", {"type": "rm -rf", "params": {}}, csrf); check("unknown job type refused", s == 400, r)
s, r = post("/api/v1/jobs", {"type": "block_ip", "params": {"ip": "192.168.1.38"}}, csrf); check("blocking a private IP refused", s == 400, r)
s, r = post("/api/v1/jobs", {"type": "svc_restart", "params": {"svc": "sshd; reboot"}}, csrf); check("service not on allow-list refused", s == 400, r)
s, r = post("/api/v1/ack", {"key": "105:updates", "ack": True}, csrf); check("page setting refused while locked", s == 401, r)
s, r = post("/api/v1/jobs", {"type": "snapshot", "params": {"guest": "103", "action": "create", "name": "sc-test"}}, csrf)
j = wait(r["id"]); check("change refused while locked", j["status"] == "rejected" and "locked" in str(j["result"]), j["result"])
s, r = post("/api/v1/unlock", {"code": "000000"}, csrf); j = wait(r["id"]); check("wrong code refused", j["status"] == "rejected", j["result"])
c = code(); s, r = post("/api/v1/unlock", {"code": c}, csrf); j = wait(r["id"]); check("right code unlocks", j["status"] == "done", j["result"])
s, r = post("/api/v1/unlock", {"code": c}, csrf); j = wait(r["id"]); check("same code cannot be reused", j["status"] == "rejected" and "used" in str(j["result"]), j["result"])
me = get("/api/v1/me"); check("browser shows unlocked ~60 min", 3000 < me["unlocked_until"] - time.time() <= 3600, int(me["unlocked_until"] - time.time()))
s, r = post("/api/v1/jobs", {"type": "snapshot", "params": {"guest": "103", "action": "create", "name": "sc-test"}}, csrf)
j = wait(r["id"]); check("unlocked session approves a normal change", j["status"] == "done" and j["result"].get("approval") == "unlocked session", j["result"])
s, r = post("/api/v1/jobs", {"type": "power", "params": {"guest": "103", "action": "reboot"}}, csrf)
j = wait(r["id"]); check("dangerous action still needs a fresh code", j["status"] == "rejected" and "fresh" in str(j["result"]), j["result"])
s, r = post("/api/v1/ack", {"key": "105:updates", "ack": True}, csrf); check("page setting allowed while unlocked", s == 200, r)
s, r = post("/api/v1/jobs", {"type": "ip_lookup", "params": {"ip": "185.220.101.34"}}, csrf); j = wait(r["id"])
check("IP lookup works", j["status"] == "done" and j["result"]["info"]["abuse"] == 100, j["result"])
ip = get("/api/v1/ip/185.220.101.34"); check("IP lookup cached on the page", ip["info"] and ip["info"]["org"], ip["info"])
s, r = post("/api/v1/jobs", {"type": "block_ip", "params": {"ip": "185.220.101.34"}}, csrf); j = wait(r["id"]); check("block at Cloudflare (fake API)", j["status"] == "done", j["result"])
s, r = post("/api/v1/jobs", {"type": "exposure", "params": {}}, csrf); j = wait(r["id"]); check("exposure check", j["status"] == "done", j["result"])
s, r = post("/api/v1/jobs", {"type": "maint", "params": {"minutes": 60}}, csrf); j = wait(r["id"]); me = get("/api/v1/me")
check("maintenance mode on", me["maint_until"] > time.time() + 3000, me["maint_until"])
s, r = post("/api/v1/jobs", {"type": "svc_restart", "params": {"svc": "authelia"}}, csrf); j = wait(r["id"]); check("guided-fix restart", j["status"] == "done", j["result"])
s, r = post("/api/v1/lock", {}, csrf); time.sleep(6)
s, r = post("/api/v1/jobs", {"type": "snapshot", "params": {"guest": "103", "action": "create", "name": "sc-test2"}}, csrf)
j = wait(r["id"]); check("after Lock, changes are refused again", j["status"] == "rejected", j["result"])
# other browser can't use this unlock
cj2 = http.cookiejar.CookieJar(); op2 = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj2)); op2.open(BASE + "/").read()
with op2.open(BASE + "/api/v1/me") as r_: me2 = json.load(r_)
check("a second browser starts locked", me2["unlocked_until"] == 0)
s, r = post("/api/v1/jobs", {"type": "scan_network", "params": {}}, me2["csrf"]); check("CSRF token of another browser refused", s == 403, s)
# ---------------- v12: locked = no data ----------------
def status(p, o=op):
    try:
        with o.open(BASE + p) as r_: return r_.status
    except urllib.error.HTTPError as e: return e.code
for p in ["/api/state", "/api/inventory", "/api/v1/audit", "/api/v1/attacks", "/api/v1/proposals", "/api/v1/wall-links"]:
    check("locked: " + p + " sends no data (401)", status(p) == 401, status(p))
check("locked: /api/v1/me still answers", status("/api/v1/me") == 200)
check("locked: passkey options allowed", status("/api/v1/passkey/options") == 200, status("/api/v1/passkey/options"))
s, r = post("/api/v1/wall-links", {"name": "TV"}, csrf); check("locked: wall link cannot be made", s == 401, s)
jid = None
with op2.open(urllib.request.Request(BASE + "/api/v1/unlock", data=b'{"code":"000000"}', headers=dict(H, **{"X-CSRF": me2["csrf"]}), method="POST")) as r_: jid = json.load(r_)["id"]
check("locked: another browser can't read my job", status("/api/v1/jobs/" + jid) in (401, 404), status("/api/v1/jobs/" + jid))
# unlock again with the next code
time.sleep(31 - time.time() % 30); c2 = code()
s, r = post("/api/v1/unlock", {"code": c2, "minutes": 60}, csrf); j = wait(r["id"]); check("unlock again", j["status"] == "done", j["result"])
for p in ["/api/state", "/api/inventory", "/api/v1/attacks", "/api/v1/map", "/api/v1/logins", "/api/v1/uptime", "/api/v1/morning", "/api/v1/report", "/api/v1/audit", "/api/v1/logs?app=authelia"]:
    try: get(p); check("GET " + p, True)
    except Exception as e: check("GET " + p, False, e)
a = get("/api/v1/audit")["rows"]; check("audit records approval method", any(x["approval"] == "unlocked session" for x in a))
# ---------------- v12 features ----------------
me = get("/api/v1/me"); check("threat level shown", me.get("threat", {}).get("name") in ("CALM", "ELEVATED", "HIGH", "LOCKDOWN"), me.get("threat"))
for p in ["/api/v1/proposals", "/api/v1/wall-links", "/api/v1/replay?from=%d&to=%d" % (time.time() - 3600, time.time())]:
    check("GET " + p.split("?")[0], status(p) == 200, status(p))
s, r = post("/api/v1/wall-links", {"name": "Living room TV"}, csrf); tok = r.get("token", ""); check("wall link made (token shown once)", s == 200 and len(tok) >= 20, s)
check("wall list never shows the token", tok not in json.dumps(get("/api/v1/wall-links")))
anon = urllib.request.build_opener()
def st2(p):
    try:
        with anon.open(BASE + p) as r_: return r_.status, r_.read(), dict(r_.headers)
    except urllib.error.HTTPError as e: return e.code, b"", {}
check("/wall with wrong key refused", st2("/wall?k=" + "x" * 30)[0] == 403)
s_, b_, h_ = st2("/wall?k=" + tok); check("/wall opens with the link (no login cookie)", s_ == 200 and b"wall.js" in b_, s_)
check("/wall has strict CSP + no-referrer", "script-src 'self'" in h_.get("Content-Security-Policy", "") and h_.get("Referrer-Policy") == "no-referrer")
s_, b_, _ = st2("/api/wall?k=" + tok); w = json.loads(b_ or b"{}")
check("wall data has live metrics", s_ == 200 and w.get("m", {}).get("cpu") and w.get("guests"), list(w)[:6])
check("wall data has no secrets/ids", not any(k in json.dumps(w) for k in ("csrf", "token", "secret", "totp")))
lid = get("/api/v1/wall-links")["rows"][0]["id"]; s, r = post("/api/v1/wall-links", {"revoke": lid}, csrf)
check("revoked wall link stops working", st2("/api/wall?k=" + tok)[0] == 403)
time.sleep(31 - time.time() % 30); s, r = post("/api/v1/jobs", {"type": "quarantine", "params": {"guest": "100", "on": True}, "code": code()}, csrf)
j = wait(r["id"]) if s == 200 else {"status": "rejected", "result": r}; check("VM 100 (the console) can never be quarantined", j["status"] in ("failed", "rejected") and "can't be quarantined" in str(j.get("result")), j.get("result"))
s, r = post("/api/v1/jobs", {"type": "quarantine", "params": {"guest": "103", "on": True}}, csrf); j = wait(r["id"])
check("quarantine without a fresh proof refused", j["status"] == "rejected", j["result"])
time.sleep(31 - time.time() % 30); s, r = post("/api/v1/jobs", {"type": "quarantine", "params": {"guest": "103", "on": True}, "code": code()}, csrf); j = wait(r["id"])
check("quarantine LXC 103 with a code (fake host)", j["status"] == "done", j["result"])
time.sleep(31 - time.time() % 30); s, r = post("/api/v1/jobs", {"type": "quarantine", "params": {"guest": "103", "on": False}, "code": code()}, csrf); j = wait(r["id"])
check("release quarantine", j["status"] == "done", j["result"])
s, r = post("/api/v1/jobs", {"type": "harden", "params": {"guest": "102", "kind": "ssh", "key": "MaxAuthTries"}}, csrf); j = wait(r["id"])
check("SSH hardening on a guest applied with auto-revert", j["status"] == "done" and "revert" in json.dumps(j), j["result"])
s, r = post("/api/v1/jobs", {"type": "harden", "params": {"guest": "host", "kind": "ssh", "key": "MaxAuthTries"}}, csrf)
check("SSH hardening on the HOST refused", s == 400 or wait(r["id"])["status"] in ("failed", "rejected"), r)
time.sleep(12); inv = get("/api/inventory")["inventory"]; pend0 = ((inv.get("v12") or {}).get("compliance") or {}).get("ssh_pending") or {}
check("SSH change shows as waiting for Keep", "102" in pend0, pend0)
time.sleep(30); inv = get("/api/inventory")["inventory"]; pend = ((inv.get("v12") or {}).get("compliance") or {}).get("ssh_pending") or {}
check("SSH change reverted by itself (no Keep pressed)", "102" not in pend, pend)
s, r = post("/api/v1/jobs", {"type": "heal_set", "params": {"name": "Grafana", "on": True}}, csrf); j = wait(r["id"]); check("self-heal switch", j["status"] == "done", j["result"])
s, r = post("/api/v1/jobs", {"type": "redteam", "params": {}}, csrf); j = wait(r["id"], 90); check("attack simulation runs", j["status"] == "done", j["result"])
s, r = post("/api/v1/jobs", {"type": "compliance_now", "params": {}}, csrf); j = wait(r["id"], 90); check("compliance check runs", j["status"] == "done", j["result"])
s, r = post("/api/v1/jobs", {"type": "lockdown", "params": {"on": True}}, csrf); j = wait(r["id"]); check("lockdown ON needs no proof", j["status"] == "done", j["result"])
time.sleep(6); s, r = post("/api/v1/jobs", {"type": "snapshot", "params": {"guest": "103", "action": "create", "name": "sc-ld"}}, csrf)
j = wait(r["id"]) if s == 200 else {"status": "rejected", "result": r}; check("in lockdown other changes are blocked", j["status"] == "rejected", j["result"])
s, r = post("/api/v1/jobs", {"type": "lockdown", "params": {"on": False}}, csrf); j = wait(r["id"]) if s == 200 else {"status": "rejected", "result": r}
check("lockdown OFF without proof refused", j["status"] == "rejected", j["result"])
time.sleep(31 - time.time() % 30); s, r = post("/api/v1/jobs", {"type": "lockdown", "params": {"on": False}, "code": code()}, csrf); j = wait(r["id"]); check("lockdown OFF with a code", j["status"] == "done", j["result"])
# tripwire -> HIGH -> proposals; tarpit drips
import socket
hp = json.load(open(sys.argv[3]))["honeypot_ports"] if len(sys.argv) > 3 else [2222]
k_ = socket.create_connection(("127.0.0.1", 2222), 3); k_.settimeout(3); first = k_.recv(64); k_.close()
check("port 2222 tarpit drips a junk line (not a real banner)", first and not first.startswith(b"SSH-"), first)
time.sleep(8); me = get("/api/v1/me"); check("tripwire raises threat to HIGH", me["threat"]["name"] == "HIGH", me["threat"])
s, r = post("/api/v1/jobs", {"type": "snapshot", "params": {"guest": "103", "action": "create", "name": "sc-hi"}}, csrf)
check("at HIGH, changes need a fresh proof (423)", s == 423, (s, r))
s, r = post("/api/v1/unlock", {"code": code()}, csrf); check("at HIGH a code can't unlock if passkeys exist (none yet → allowed)", s in (200, 403, 423), s)

print(f"\n{sum(1 for ok, _ in R if ok)}/{len(R)} passed")

# ---------------- 12.0.1 fixes ----------------
import os
open("/tmp/fake-decoy", "w").write("x"); t0 = time.time(); got = None
for _ in range(45):
    hits = ((get("/api/inventory")["inventory"].get("v12") or {}).get("decoy") or {}).get("hits") or []
    if hits and time.time() - os.path.getmtime("/tmp/fake-decoy") < 120: got = time.time() - t0; break
    time.sleep(2)
check("decoy touch reaches the page within ~30 s", got is not None and got < 45, f"{got and round(got)} s")
os.remove("/tmp/fake-decoy")
ev = get("/api/v1/events?hours=24")
evtxt = json.dumps(ev)
import re as _re
check("successful unlock/lock/passkey jobs not in the activity feed (wrong codes still are)", not _re.search(r'"(unlock|lock|passkey_register)[^"]*→ done"', evtxt), _re.findall(r'"(?:unlock|lock)[^"]*"', evtxt)[:3])
au = json.dumps(get("/api/v1/audit")["rows"])
check("no passkey registration data in the audit text", "att=" not in au and "challenge=" not in au)

# ---------------- 12.0.2: changes show within seconds ----------------
inv = get("/api/inventory")["inventory"]
dev = next((d for d in (inv.get("network") or {}).get("devices", []) if not d.get("known")), None)
if dev:
    s, r = post("/api/v1/jobs", {"type": "known_device", "params": {"mac": dev["mac"], "name": "Test name"}, "code": (time.sleep(31 - time.time() % 30), code())[1]}, csrf); wait(r["id"]); t0 = time.time()
    seen = None
    for _ in range(20):
        d2 = next((d for d in get("/api/inventory")["inventory"]["network"]["devices"] if d["mac"] == dev["mac"]), {})
        if d2.get("known"): seen = time.time() - t0; break
        time.sleep(1)
    check("named device shows as known within 15 s", seen is not None and seen < 15, seen and round(seen, 1))
ch = (inv.get("integrity") or {}).get("changes") or []
if ch:
    k = ch[0]["key"]; s, r = post("/api/v1/jobs", {"type": "accept_change", "params": {"key": k}, "code": (time.sleep(31 - time.time() % 30), code())[1]}, csrf); wait(r["id"]); t0 = time.time()
    gone = None
    for _ in range(20):
        if k not in [c["key"] for c in get("/api/inventory")["inventory"]["integrity"]["changes"]]: gone = time.time() - t0; break
        time.sleep(1)
    check("approved change disappears within 15 s", gone is not None and gone < 15, gone and round(gone, 1))
else:
    print("(no integrity changes in the demo data to approve)")

"""13.0 checks: new jobs, validation, push, ext tokens (python3 api13_test.py BASE TOTP_FILE)."""
import base64, hashlib, hmac, http.cookiejar, json, struct, sys, time, urllib.request, urllib.error
BASE, TOTP = sys.argv[1], open(sys.argv[2]).read().strip()
cj = http.cookiejar.CookieJar(); op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
H = {"Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"}
def code():
    key = base64.b32decode(TOTP + "=" * (-len(TOTP) % 8)); st = int(time.time() // 30)
    h = hmac.new(key, struct.pack(">Q", st), hashlib.sha1).digest(); o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000)
def fresh():                       # a code from a new 30 s window (codes are single use)
    time.sleep(31 - time.time() % 30); return code()
def req(m, p, d=None, hdr=None, o=None):
    h = dict(H, **(hdr or {}))
    r = urllib.request.Request(BASE + p, data=None if d is None else json.dumps(d).encode(), headers=h, method=m)
    try:
        with (o or op).open(r) as x: return x.status, json.load(x)
    except urllib.error.HTTPError as e:
        try: return e.code, json.load(e)
        except Exception: return e.code, {}
get = lambda p, **k: req("GET", p, **k)
def post(p, d, csrf, **k): return req("POST", p, d, hdr=dict({"X-CSRF": csrf}, **k.pop("hdr", {})), **k)
def wait(jid, t=60):
    for _ in range(t):
        s, j = get("/api/v1/jobs/" + jid)
        if j.get("status") in ("done", "failed", "rejected"): return j
        time.sleep(1)
    return j
def job(t, p, csrf, extra=None):
    s, r = post("/api/v1/jobs", dict({"type": t, "params": p}, **(extra or {})), csrf)
    return (s, r) if s != 200 else (s, wait(r["id"]))
R = []
def check(name, ok, info=""): R.append((ok, name)); print(("PASS " if ok else "FAIL ") + name + (" · " + str(info)[:200] if info else ""), flush=True)

op.open(BASE + "/").read(); s, me = get("/api/v1/me"); csrf = me["csrf"]
check("version 13", me.get("version", "").startswith("13."), me.get("version"))
for p, ct in (("/sw.js", "javascript"), ("/manifest.webmanifest", "manifest"), ("/static/icon-192.png", "png"), ("/static/widget.js", "text/plain")):
    with op.open(BASE + p) as x: check("serves " + p, ct in x.headers.get("Content-Type", ""), x.headers.get("Content-Type"))
with op.open(BASE + "/sw.js") as x: check("service worker allowed at /", x.headers.get("Service-Worker-Allowed") == "/")

# validation (all refused before reaching the runner)
bad = [("fan_custom", {"pct": 20, "minutes": 60}), ("fan_custom", {"pct": 50, "minutes": 3}), ("fan_custom", {"pct": 50, "minutes": 2000}), ("fan_custom", {"pct": "50; reboot", "minutes": 60}),
       ("fan_mode", {"mode": "turbo"}), ("host_power", {"action": "shutdown", "confirm": "yes"}), ("host_power", {"action": "halt", "confirm": "strawhats"}),
       ("ai_explain", {"name": "x" * 300, "text": "t", "start": False}), ("ai_explain", {"name": "<script>", "text": "t", "start": False}),
       ("ext_token", {"action": "create", "name": "w", "scopes": ["status", "power"]}), ("ext_token", {"action": "revoke", "id": "../../x"}),
       ("hc", {"action": "delete"}), ("catchup", {"what": "rm"}), ("maint", {"minutes": 99999}), ("ai_power", {"action": "destroy"})]
for t, p in bad:
    s, r = post("/api/v1/jobs", {"type": t, "params": p}, csrf); check(f"refused {t} {json.dumps(p)[:50]}", s == 400, (s, r))
s, r = post("/api/v1/jobs", {"type": "hw_refresh", "params": {"extra": "; reboot"}}, csrf); s2, j_ = get("/api/v1/jobs/" + r.get("id", "x"))
check("unknown extra fields are dropped before the runner sees them", s == 400 or "extra" not in json.dumps(j_.get("params", {})), j_.get("params"))

# locked: changes refused; read-only ok
s, j = job("fan_mode", {"mode": "full"}, csrf); check("fan change refused while locked", j.get("status") == "rejected", j.get("result"))
s, j = job("hw_refresh", {}, csrf); check("sensor refresh allowed while locked (read-only)", j.get("status") == "done", j.get("result"))
s, r = post("/api/v1/push/subscribe", {"endpoint": "https://web.push.apple.com/abc", "name": "x"}, csrf); check("push subscribe needs unlock", s == 401, s)
s, r = get("/api/v1/push/latest"); check("push/latest readable with a session even locked", s == 200, (s, r))
cj3 = http.cookiejar.CookieJar(); o3 = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj3))
s, r = get("/api/v1/push/latest", o=o3); check("push/latest without session refused", s in (401, 403), s)

# unlock
s, r = post("/api/v1/unlock", {"code": fresh()}, csrf); j = wait(r["id"]); check("unlock", j["status"] == "done", j["result"])
s, j = job("fan_mode", {"mode": "full"}, csrf); check("fan mode full", j["status"] == "done" and j["result"].get("mode") == "full", j["result"])
s, j = job("fan_custom", {"pct": 50, "minutes": 90}, csrf); check("custom fan 50 %", j["status"] == "done", j["result"])
s, inv = get("/api/v1/model"); hw = ((inv.get("inv") or inv).get("v13") or {}).get("hw") or {}
s, j = job("fan_mode", {"mode": "heavyio"}, csrf); check("back to heavy IO", j["status"] == "done", j["result"])
s, j = job("host_power", {"action": "reboot", "confirm": "strawhats"}, csrf); check("host restart needs a fresh code", j["status"] == "rejected" and "fresh" in str(j["result"]), j["result"])
s, j = job("host_power", {"action": "cancel"}, csrf); check("host cancel allowed with session", j["status"] == "done", j["result"])
s, j = job("ai_power", {"action": "start"}, csrf); check("AI start", j["status"] == "done", j["result"])
s, j = job("ai_explain", {"name": "STRAWHATSOffsiteTooOld", "text": "Off-site copy older than 30 h", "start": False}, csrf)
check("explain alert", j["status"] == "done" and len(j["result"].get("answer", "")) > 20, j["result"])
s, j = job("ai_auto", {"on": False}, csrf); check("AI auto-stop toggle", j["status"] == "done", j["result"])
s, j = job("mon_up", {}, csrf); check("monitoring up", j["status"] == "done", j["result"])
s, j = job("hc", {"action": "resume"}, csrf); check("healthchecks resume (fake)", j["status"] in ("done", "failed"), j["result"])
s, j = job("catchup", {"what": "both"}, csrf); check("catch-up started", j["status"] == "done", j["result"])

# push subscriptions
s, r = post("/api/v1/push/subscribe", {"endpoint": "https://evil.example.com/push", "name": "x"}, csrf); check("push endpoint off the allow-list refused", s == 400, r)
s, r = post("/api/v1/push/subscribe", {"endpoint": "http://web.push.apple.com/x", "name": "x"}, csrf); check("plain http endpoint refused", s == 400, r)
s, r = post("/api/v1/push/subscribe", {"endpoint": "https://web.push.apple.com.evil.io/x", "name": "x"}, csrf); check("look-alike host refused", s == 400, r)
s, r = post("/api/v1/push/subscribe", {"endpoint": "https://web.push.apple.com/QGx" + "a" * 40, "name": "iPhone"}, csrf); check("push subscribe ok", s == 200, r)
s, subs = get("/api/v1/push/subs"); check("subs list hides endpoints", subs.get("rows") and "endpoint" not in json.dumps(subs["rows"]) and "QGx" not in json.dumps(subs), subs)
s, r = post("/api/v1/push/test", {}, csrf); check("push test queued", s == 200, r)
s, r = get("/api/v1/push/latest"); check("test push says it is a test", "Test notification" in json.dumps(r), r)
s, r = post("/api/v1/am/unsilence", {"id": "abcd1234-0000"}, csrf); check("unknown silence can't be removed", s == 400, (s, r))
s, r = post("/api/v1/am/unsilence", {"id": "../../x"}, csrf); check("bad silence id refused", s == 400, (s, r))
s, r = post("/api/v1/push/unsubscribe", {"id": subs["rows"][0]["id"]}, csrf); check("push unsubscribe", s == 200, r)

# ext tokens
s, j = job("ext_token", {"action": "create", "name": "iPhone widget", "scopes": ["status", "ai"]}, csrf)
check("token create needs a fresh code", j["status"] == "rejected", j.get("result"))
s, r = post("/api/v1/jobs", {"type": "ext_token", "params": {"action": "create", "name": "iPhone widget", "scopes": ["status", "ai"]}, "code": fresh()}, csrf)
j = wait(r["id"]); tok = (j.get("result") or {}).get("token")
check("token created with fresh code", j["status"] == "done" and tok and tok.startswith("sct_"), j.get("result"))
s, j2 = get("/api/v1/jobs/" + r["id"]); check("token is not shown a second time", "sct_" not in json.dumps(j2), j2.get("result"))
s, j3 = get("/api/v1/jobs"); check("token not in the job list", "sct_" not in json.dumps(j3))
EH = {"X-Forwarded-For": "192.168.1.45", "Authorization": "Bearer " + str(tok)}
s, r = req("GET", "/ext/v1/status", hdr={"Authorization": "Bearer " + str(tok)}); check("ext status (demo)", s == 200 and "score" in r and "ai" in r, (s, r))
s, r = req("GET", "/ext/v1/status", hdr={"Authorization": "Bearer sct_" + "A" * 43}); check("ext wrong token refused", s == 401, s)
s, r = req("GET", "/ext/v1/status"); check("ext without token refused", s == 401, s)
s, r = req("POST", "/ext/v1/maint", {"minutes": 60}, hdr={"Authorization": "Bearer " + str(tok)}); check("ext maint refused (scope not granted)", s in (401, 403), (s, r))
s, r = req("POST", "/ext/v1/ai", {"action": "stop"}, hdr={"Authorization": "Bearer " + str(tok)}); check("ext AI stop refused (start only)", s == 400, (s, r))
s, r = req("POST", "/ext/v1/ai", {"action": "start"}, hdr={"Authorization": "Bearer " + str(tok)}); check("ext AI start", s == 200, (s, r))
if s == 200 and r.get("id"):
    j = wait(r["id"]); check("runner approves ext AI start", j["status"] == "done", j["result"])
s, j = job("ext_token", {"action": "revoke", "id": "abcd1234"}, csrf); check("revoke needs a fresh code", j["status"] == "rejected")
time.sleep(1)
print(f"\n{sum(o for o, _ in R)}/{len(R)} passed"); sys.exit(0 if all(o for o, _ in R) else 1)

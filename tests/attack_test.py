"""Attack tests against a demo server + fake runner started with hostile data:
   SC_FAKE_VENDOR='&lt;img src=x onerror=window.__xss=1&gt;'  SC_FAKE_PATH='/"><script>window.__xss=2</script><img src=x onerror=window.__xss=3>'
   python3 attack_test.py http://127.0.0.1:8090 /path/to/totp.secret"""
import base64, hashlib, hmac, http.client, http.cookiejar, json, socket, struct, sys, time, urllib.request, urllib.error
BASE, TOTP = sys.argv[1], open(sys.argv[2]).read().strip()
HOST, PORT = BASE.split("//")[1].split(":")[0], int(BASE.rsplit(":", 1)[1])
R = []
def check(name, ok, info=""): R.append(ok); print(("PASS " if ok else "FAIL ") + name + (" · " + str(info)[:150] if info else ""))
cj = http.cookiejar.CookieJar(); op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
H = {"Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"}
def raw(method, path, body=None, headers=None):
    c = http.client.HTTPConnection(HOST, PORT, timeout=10); c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse(); d = r.read(); c.close(); return r.status, dict(r.getheaders()), d
def post(p, d, csrf, extra=None, rawbody=None):
    h = dict(H, **{"X-CSRF": csrf}, **(extra or {}))
    try:
        with op.open(urllib.request.Request(BASE + p, data=rawbody if rawbody is not None else json.dumps(d).encode(), headers=h, method="POST")) as r: return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        try: return e.code, json.load(e)
        except Exception: return e.code, {}
def get(p):
    try:
        with op.open(BASE + p) as r: return r.status, json.load(r)
    except urllib.error.HTTPError as e: return e.code, {}

# ---- headers and cookie
st, hd, body = raw("GET", "/")
ck = hd.get("Set-Cookie", "")
check("session cookie is HttpOnly and SameSite=Strict", "HttpOnly" in ck and "SameSite=Strict" in ck, ck.split("=")[0])
for h_, want in [("Content-Security-Policy", "script-src 'self'"), ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("Cross-Origin-Opener-Policy", "same-origin")]:
    check(f"header {h_}", want in hd.get(h_, ""), hd.get(h_, "missing")[:60])
check("CSP forbids inline script and framing", "'unsafe-inline'" not in hd["Content-Security-Policy"] and "frame-ancestors 'none'" in hd["Content-Security-Policy"])
check("no CORS header (other sites can't read the API)", "Access-Control-Allow-Origin" not in hd)
check("server version not advertised", "Python" not in hd.get("Server", ""), hd.get("Server"))
op.open(BASE + "/").read(); csrf = get("/api/v1/me")[1]["csrf"]

# ---- paths and inputs
for p in ["/static/../sec_server.py", "/static/..%2fsec_server.py", "/static/config.json", "/config.json", "/sec_server.py", "/etc/passwd"]:
    st, _, b = raw("GET", p); check(f"no file leak: {p}", st in (401, 404) and b"CFG" not in b and b"root:" not in b, st)
st, _, _ = raw("GET", "/api/state"); check("API without session refused", st == 401, st)
check("locked: data API refused before any input is read", get("/api/v1/audit?before=1%20OR%201=1")[0] == 401)
st, r = post("/api/v1/jobs", None, csrf, rawbody=b"{not json"); check("malformed JSON refused", st == 400, st)
st, r = post("/api/v1/jobs", None, csrf, rawbody=b'{"type":"scan_network","params":{},"x":"' + b"A" * 30000 + b'"}'); check("oversized body refused", st == 400, st)
st, r = post("/api/v1/jobs", {"type": "update", "params": {"guests": ["103"], "scope": "selected", "pkgs": {"103": ["curl; rm -rf /"]}}}, csrf); check("shell in package name refused", st == 400, r)
st, r = post("/api/v1/jobs", {"type": "snapshot", "params": {"guest": "103", "action": "create", "name": "sc-a$(reboot)"}}, csrf); check("shell in snapshot name refused", st == 400, r)
st, r = post("/api/v1/jobs", {"type": "snapshot", "params": {"guest": "../../etc", "action": "create", "name": "sc-a"}}, csrf); check("unknown guest refused", st == 400, r)
st, r = post("/api/v1/jobs", {"type": "key_remove", "params": {"fp": "SHA256:'; rm -rf / #", "guest": "103"}}, csrf); check("bad key fingerprint refused", st == 400, r)
st, r = post("/api/v1/jobs", {"type": "block_ip", "params": {"ip": "127.0.0.1"}}, csrf); check("blocking loopback refused", st == 400, r)
st, r = post("/api/v1/jobs", {"type": "scan_network", "params": {}, "code": "12345a"}, csrf); check("non-numeric code refused", st == 400, r)
st, r = post("/api/v1/prefs", {"__proto__": True, "quiet_from": "25:99"}, csrf); check("settings need an unlock", st == 401, r)

# ---- v12: everything below needs data, so unlock first
def _code():
    time.sleep(31 - time.time() % 30); k = base64.b32decode(TOTP + "=" * (-len(TOTP) % 8))
    h = hmac.new(k, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest(); o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000)
st, r = post("/api/v1/unlock", {"code": _code()}, csrf)
for _ in range(30):
    if get("/api/v1/jobs/" + r["id"])[1].get("status") in ("done", "rejected", "failed"): break
    time.sleep(1)
check("unlocked for the input checks", get("/api/state")[0] == 200)
check("SQL-ish IP refused", get("/api/v1/ip/" + urllib.request.quote("1' OR '1'='1"))[0] == 400)
check("SQL-ish paging refused cleanly", get("/api/v1/audit?before=1%20OR%201=1")[0] == 400)
check("unknown log name refused (no Loki injection)", get("/api/v1/logs?app=" + urllib.request.quote('authelia"} |= "x'))[0] == 400)

# ---- spoofing
st, r = post("/api/v1/jobs", {"type": "scan_network", "params": {}}, csrf, {"Remote-User": "admin", "X-Forwarded-For": "1.2.3.4"})
time.sleep(1); a = get("/api/v1/audit")[1]["rows"][0]
check("Remote-User / X-Forwarded-For from a non-proxy are ignored", a.get("who") in (None, "") and a.get("src") != "1.2.3.4", a)
st, _, _ = raw("POST", "/api/runner/inventory", b"{}", {"X-Runner-Token": "guess", "Content-Type": "application/json", "Content-Length": "2"})
check("runner endpoint with a wrong token refused", st == 403, st)
st, _, _ = raw("GET", "/api/runner/poll", headers={"X-Runner-Token": ""}); check("runner poll without token refused", st == 403, st)
st, r = post("/api/v1/jobs", {"type": "scan_network", "params": {}}, csrf, {"Sec-Fetch-Site": "same-site"}); check("same-site (other subdomain) POST refused", st == 403, st)
st, r = post("/api/v1/jobs", {"type": "scan_network", "params": {}}, csrf, {"Sec-Fetch-Site": "", "Origin": "https://evil.example"})
check("foreign Origin refused", st == 403, st)

# ---- slow client
s = socket.create_connection((HOST, PORT)); s.send(b"GET / HTTP/1.1\r\nHost: x\r\n"); t0 = time.time()
try:
    s.settimeout(40); d = s.recv(100)
except Exception: d = b""
check("slow client is dropped (no hanging threads)", time.time() - t0 < 35, f"{time.time()-t0:.0f}s")

# ---- flooding
codes = [post("/api/v1/jobs", {"type": "health_now", "params": {}}, csrf)[0] for _ in range(35)]
check("job flood is rate-limited", 400 in codes, f"{codes.count(200)} accepted, then refused")
codes = [post("/api/v1/unlock", {"code": "000000"}, csrf)[0] for _ in range(8)]
check("unlock attempts per browser limited", 429 in codes, codes)
print(f"\n{sum(R)}/{len(R)} passed")

# ---- brute force: 5 wrong codes lock every action for 30 minutes (checked on the host) — run last, it locks the test runner
if "--lockout" in sys.argv:
    cj2 = http.cookiejar.CookieJar(); op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj2)); op.open(BASE + "/").read()
    csrf = get("/api/v1/me")[1]["csrf"]
    res = []
    for i in range(5):
        st, r = post("/api/v1/unlock", {"code": "%06d" % (111111 * (i + 1) % 1000000)}, csrf)
        for _ in range(30):
            j = get("/api/v1/jobs/" + r["id"])[1]
            if j.get("status") in ("done", "rejected", "failed"): break
            time.sleep(1)
        res.append(str(j.get("result", {}).get("error")))
    check("5 wrong codes lock all actions for 30 minutes", "LOCKED" in res[-1], res[-1])
    print(f"\n{sum(R)}/{len(R)} passed")

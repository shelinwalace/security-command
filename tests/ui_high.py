"""At threat level HIGH the passkey must still unlock (codes are refused once a passkey exists)."""
import base64, hashlib, hmac, socket, struct, sys, time
from playwright.sync_api import sync_playwright
BASE, TOTP = sys.argv[1], open(sys.argv[2]).read().strip()
def code():
    time.sleep(31 - time.time() % 30); k = base64.b32decode(TOTP + "=" * (-len(TOTP) % 8))
    h = hmac.new(k, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest(); o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000)
AUTH = {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}
with sync_playwright() as p:
    b = p.chromium.launch(); ctx = b.new_context(viewport={"width": 1440, "height": 900}); pg = ctx.new_page()
    errs = []; pg.on("console", lambda m: m.type == "error" and errs.append(m.text))
    net = []; pg.on("response", lambda r: "/api/v1/" in r.url and net.append(f"{r.status} {r.request.method} {r.url.split('/api/v1/')[1][:40]}"))
    cdp = ctx.new_cdp_session(pg); cdp.send("WebAuthn.enable"); cdp.send("WebAuthn.addVirtualAuthenticator", {"options": AUTH})
    pg.goto(BASE + "/"); pg.wait_for_timeout(2500)
    pg.click(".lockcard [data-act=sess]"); pg.wait_for_timeout(400)
    if pg.is_visible("#pkcode2"): pg.click("#pkcode2"); pg.wait_for_timeout(300)
    pg.locator("#modal .code input").first.type(code(), delay=50); pg.wait_for_timeout(6000)
    pg.evaluate("location.hash='prefs'"); pg.wait_for_timeout(2000)
    pg.click("[data-act=pk-add]"); pg.wait_for_timeout(400); pg.fill("#nv", "Mac"); pg.press("#nv", "Enter"); pg.wait_for_timeout(500)
    pg.locator("#modal .code input").first.type(code(), delay=50); pg.wait_for_timeout(12000)
    print("passkeys:", pg.evaluate("fetch('/api/v1/me').then(r=>r.json()).then(m=>m.passkeys)"))
    s = socket.create_connection(("127.0.0.1", 2222), 3); s.close()          # tripwire -> HIGH
    pg.evaluate("fetch('/api/v1/me').then(r=>r.json()).then(m=>fetch('/api/v1/lock',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF':m.csrf},body:'{}'}))")
    pg.wait_for_timeout(9000); pg.reload(); pg.wait_for_timeout(2500)
    print("level:", pg.evaluate("fetch('/api/v1/me').then(r=>r.json()).then(m=>m.threat)"))
    net.clear(); pg.click(".lockcard [data-act=sess]"); pg.wait_for_timeout(500)
    print("passkey button:", pg.is_visible("#pkgo"))
    pg.click("#pkgo"); pg.wait_for_timeout(9000)
    ok = not pg.is_visible(".lockcard")
    print("PASS" if ok else "FAIL", "unlock with passkey at HIGH ·", [t.inner_text() for t in pg.query_selector_all(".toast")], net[-6:], errs[-3:])
    b.close()

"""v12 browser checks: lock screen hides everything, code unlock, add a passkey (Chrome virtual authenticator),
unlock with the passkey, approve from a 'phone', screenshots of every new page, and the TV wall.
python3 ui_v12.py http://localhost:8090 TOTP_FILE OUTDIR"""
import base64, hashlib, hmac, json, struct, sys, time, urllib.request
from playwright.sync_api import sync_playwright
BASE, TOTP, OUT = sys.argv[1], open(sys.argv[2]).read().strip(), sys.argv[3]
R = []
def check(n, ok, info=""): R.append(ok); print(("PASS " if ok else "FAIL ") + n + (" · " + str(info)[:200] if info != "" else ""), flush=True)
def code():
    time.sleep(31 - time.time() % 30)                 # a fresh 30 s step each time (codes are one-use)
    key = base64.b32decode(TOTP + "=" * (-len(TOTP) % 8)); st = int(time.time() // 30)
    h = hmac.new(key, struct.pack(">Q", st), hashlib.sha1).digest(); o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000)
AUTH = {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}

with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 1440, "height": 900}); pg = ctx.new_page()
    errs = []; pg.on("pageerror", lambda e: errs.append(str(e))); pg.on("console", lambda m: m.type == "error" and errs.append(m.text))
    cdp = ctx.new_cdp_session(pg); cdp.send("WebAuthn.enable"); aid = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": AUTH})["authenticatorId"]
    pg.goto(BASE + "/"); pg.wait_for_timeout(2500)
    body = pg.inner_text("body")
    check("locked: lock card shown", pg.is_visible(".lockcard"))
    check("locked: sidebar is skeleton only", pg.locator("#nav .skel").count() > 5 and "Machines" not in pg.inner_text("#nav"))
    check("locked: no lab data in the page", not any(w in body for w in ("immich", "wikijs", "192.168.0", "Proxmox host")), body[:120])
    pg.screenshot(path=f"{OUT}/v12-01-locked.png")
    # code unlock (no passkey yet)
    pg.click(".lockcard [data-act=sess]"); pg.wait_for_timeout(500)
    pg.screenshot(path=f"{OUT}/v12-02-unlock-choice.png")
    if pg.is_visible("#pkcode2"): pg.click("#pkcode2"); pg.wait_for_timeout(400)
    check("code boxes appear only after choosing code", pg.is_visible("#modal.show .code"))
    pg.locator("#modal .code input").first.type(code(), delay=50); pg.wait_for_timeout(6000)
    check("unlocked with code", not pg.is_visible(".lockcard") and "Machines" in pg.inner_text("#nav"), pg.inner_text("#crumb"))
    # add passkey
    pg.evaluate("location.hash='prefs'"); pg.wait_for_timeout(2000)
    pg.click("[data-act=pk-add]"); pg.wait_for_timeout(400); pg.fill("#nv", "Test MacBook"); pg.press("#nv", "Enter"); pg.wait_for_timeout(500)
    pg.locator("#modal .code input").first.type(code(), delay=50)
    pg.wait_for_timeout(12000)
    toasts = " ".join(t.inner_text() for t in pg.query_selector_all(".toast"))
    me = pg.evaluate("fetch('/api/v1/me').then(r=>r.json())")
    check("passkey registered and verified on the host", me.get("passkeys", 0) >= 1, toasts)
    pg.screenshot(path=f"{OUT}/v12-03-passkey-added.png")
    txt_ = pg.evaluate("Promise.all([fetch('/api/v1/audit').then(r=>r.text()), fetch('/api/state').then(r=>r.text())]).then(a=>a.join(' '))")
    check("passkey shows as a short line, no registration data", "att=" not in txt_ and "challenge=" not in txt_ and 'passkey added' in txt_, "")
    # lock, then unlock with passkey
    pg.evaluate("fetch('/api/v1/me').then(r=>r.json()).then(m=>fetch('/api/v1/lock',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF':m.csrf},body:'{}'}))")
    pg.wait_for_timeout(7000); pg.reload(); pg.wait_for_timeout(2500)
    check("locked again", pg.is_visible(".lockcard"))
    pg.click(".lockcard [data-act=sess]"); pg.wait_for_timeout(500)
    check("passkey is the first choice, code is the small link", pg.is_visible("#pkgo") and pg.is_visible("#pkcode") and not pg.is_visible("#modal .code"))
    check("'Approve on my phone' offered", pg.is_visible("#pkphone"))
    pg.screenshot(path=f"{OUT}/v12-04-passkey-first.png")
    pg.click("#pkgo"); pg.wait_for_timeout(8000)
    check("unlocked with passkey", not pg.is_visible(".lockcard"), [t.inner_text() for t in pg.query_selector_all(".toast")] + errs[-3:])
    aud = pg.evaluate("fetch('/api/v1/audit').then(r=>r.json())")
    check("audit says passkey", any("passkey" in (x.get("approval") or "") for x in aud["rows"][:10]), [x.get("approval") for x in aud["rows"][:5]])
    # phone approval
    pg.evaluate("fetch('/api/v1/me').then(r=>r.json()).then(m=>fetch('/api/v1/lock',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF':m.csrf},body:'{}'}))")
    pg.wait_for_timeout(7000); pg.reload(); pg.wait_for_timeout(2500)
    pg.click(".lockcard [data-act=sess]"); pg.wait_for_timeout(500)
    with pg.expect_response(lambda r: "/api/v1/approve/start" in r.url) as rinfo: pg.click("#pkphone")
    tok = rinfo.value.json()["token"]; pg.wait_for_timeout(800)
    check("QR shown on the computer", pg.locator("#modal .qrbox svg").count() == 1)
    pg.screenshot(path=f"{OUT}/v12-05-phone-qr.png")
    creds = cdp.send("WebAuthn.getCredentials", {"authenticatorId": aid})["credentials"]
    phone = b.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True); pp = phone.new_page()
    pcdp = phone.new_cdp_session(pp); pcdp.send("WebAuthn.enable"); pid = pcdp.send("WebAuthn.addVirtualAuthenticator", {"options": AUTH})["authenticatorId"]
    for c in creds: pcdp.send("WebAuthn.addCredential", {"authenticatorId": pid, "credential": c})
    pp.goto(BASE + "/#approve-" + tok); pp.wait_for_timeout(2500)
    ptxt = pp.inner_text("body")
    check("phone page shows who is asking, no lab data", "Approve" in ptxt and "immich" not in ptxt, ptxt[:150])
    pp.screenshot(path=f"{OUT}/v12-06-phone-approve.png")
    pp.click("[data-act=approve-yes]"); pp.wait_for_timeout(9000)
    pp.screenshot(path=f"{OUT}/v12-07-phone-done.png")
    pg.wait_for_timeout(4000)
    check("computer unlocked by phone approval", not pg.is_visible(".lockcard"), pg.inner_text("#crumb"))
    pp.goto(BASE + "/#approve-" + tok); pp.wait_for_timeout(2000)
    check("approval link works once only", "approve-yes" not in pp.content() or "expired" in pp.inner_text("body").lower() or "already" in pp.inner_text("body").lower(), pp.inner_text("body")[:120])
    phone.close()
    # every new page
    for i, h in enumerate(["threat", "playbooks", "healing", "baselines", "flows", "lab3d", "replay", "deception", "compliance", "redteam", "wall", "machine-103", "prefs", "overview", "attacks"]):
        e0 = len(errs); pg.evaluate(f"location.hash='{h}'"); pg.wait_for_timeout(2500)
        v = pg.inner_text("#view")
        check(f"page {h} renders", len(v) > 40 and len(errs) == e0 and "undefined" not in v and "NaN" not in v, (errs[e0:] or [v[:80]])[0])
        pg.screenshot(path=f"{OUT}/v12-p{i:02d}-{h}.png", full_page=True)
    # wall
    pg.evaluate("location.hash='wall'"); pg.wait_for_timeout(1500); pg.click("[data-act=wall-new]"); pg.wait_for_timeout(300); pg.press("#nv", "Enter"); pg.wait_for_timeout(2500)
    link = pg.inner_text(".banner.ok .mono").strip()
    check("wall link + QR shown once", "/wall?k=" in link and pg.locator(".banner.ok .qrbox svg").count() == 1, link[:60])
    pg.screenshot(path=f"{OUT}/v12-08-wall-link.png")
    tv = b.new_context(viewport={"width": 1920, "height": 1080}, device_scale_factor=2); tp = tv.new_page()
    werr = []; tp.on("pageerror", lambda e: werr.append(str(e))); tp.on("console", lambda m: m.type == "error" and werr.append(m.text))
    tp.goto(link); tp.wait_for_timeout(5000)
    wt = tp.evaluate("document.getElementById('s').textContent")
    check("wall draws live data", "VM 100" in wt and "CLOUDFLARE" in wt, wt[:100])
    check("wall: no JS or CSP errors", not werr, werr[:3])
    tp.screenshot(path=f"{OUT}/v12-09-wall-4k.png")
    small = b.new_context(viewport={"width": 1366, "height": 768}).new_page(); small.goto(link); small.wait_for_timeout(3000)
    small.screenshot(path=f"{OUT}/v12-10-wall-small.png")
    print("page errors:", errs[:5])
    b.close()
print(f"\n{sum(R)}/{len(R)} passed")

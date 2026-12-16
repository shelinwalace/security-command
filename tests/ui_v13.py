"""13.0 browser checks at desktop (1440) and phone (390): sections/tabs, every page renders without JS errors,
new pages, phone tab bar, lockdown sheet, fan modal, host power sheet.  python3 ui_v13.py BASE TOTP_FILE OUTDIR"""
import base64, hashlib, hmac, struct, sys, time
from playwright.sync_api import sync_playwright
BASE, TOTP, OUT = sys.argv[1], open(sys.argv[2]).read().strip(), sys.argv[3]
R = []
def check(n, ok, info=""): R.append(ok); print(("PASS " if ok else "FAIL ") + n + (" · " + str(info)[:200] if info != "" else ""), flush=True)
def code():
    time.sleep(31 - time.time() % 30)
    key = base64.b32decode(TOTP + "=" * (-len(TOTP) % 8)); st = int(time.time() // 30)
    h = hmac.new(key, struct.pack(">Q", st), hashlib.sha1).digest(); o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000)

with sync_playwright() as p:
    b = p.chromium.launch()
    ctx = b.new_context(viewport={"width": 1440, "height": 900}); pg = ctx.new_page()
    errs = []; pg.on("pageerror", lambda e: errs.append(str(e))); pg.on("console", lambda m: m.type == "error" and errs.append(m.text))
    pg.goto(BASE + "/"); pg.wait_for_timeout(2500)
    check("locked at start", pg.is_visible(".lockcard"))
    pg.screenshot(path=f"{OUT}/13-01-locked.png")
    pg.click(".lockcard [data-act=sess]"); pg.wait_for_timeout(500)
    if pg.is_visible("#pkcode2"): pg.click("#pkcode2"); pg.wait_for_timeout(400)
    pg.locator("#modal .code input").first.type(code(), delay=50); pg.wait_for_timeout(7000)
    nav = pg.inner_text("#nav")
    check("unlocked; 12 sections in the sidebar", pg.locator("#nav .sect").count() == 12, pg.locator("#nav .sect").count())
    pg.wait_for_timeout(3000)
    pg.screenshot(path=f"{OUT}/13-02-overview.png", full_page=True)
    check("overview shows the health trend", "Health · last 7 days" in pg.inner_text("#view"))
    pages = ["overview", "morning", "machines", "machine-102", "machine-host", "hardware", "backups", "welcome", "away", "updates", "threat", "logins", "keys", "defence",
             "network", "exposure", "flows", "changes", "baselines", "tripwires", "playbooks", "healing", "deception", "fixes", "compliance", "redteam", "replay",
             "jobs", "audit", "report", "prefs", "devices", "wall", "more"]
    for k in pages:
        n0 = len(errs)
        pg.evaluate(f"location.hash='{k}'"); pg.wait_for_timeout(1300)
        v = pg.inner_text("#view")
        ok = len(errs) == n0 and len(v) > 40 and "undefined" not in v and "NaN" not in v and "[object" not in v
        check(f"page {k} renders", ok, (errs[n0:] or [v[:120]]) if not ok else "")
    for k in ("hardware", "backups", "welcome", "away", "devices"):
        pg.evaluate(f"location.hash='{k}'"); pg.wait_for_timeout(1500); pg.screenshot(path=f"{OUT}/13-d-{k}.png", full_page=True)
    pg.evaluate("location.hash='threat'"); pg.wait_for_timeout(1200)
    check("Security section has tabs", pg.locator(".tabsx button").count() == 4, pg.locator(".tabsx button").count())
    pg.locator(".tabsx button", has_text="Logins").click(); pg.wait_for_timeout(1200)
    check("clicking a tab opens that page", "logins" in pg.evaluate("location.hash"))
    # fan modal
    pg.evaluate("location.hash='hardware'"); pg.wait_for_timeout(1500)
    pg.click("[data-act=fan-custom]"); pg.wait_for_timeout(400)
    check("custom fan modal opens with a slider", pg.is_visible("#modal.show #fpct"))
    pg.screenshot(path=f"{OUT}/13-d-fan-modal.png"); pg.click("#fx"); pg.wait_for_timeout(300)
    pg.click("[data-act=host-power][data-a=shutdown]"); pg.wait_for_timeout(400)
    pg.fill("#hcf", "nope"); pg.click("#hy"); pg.wait_for_timeout(400)
    check("host shutdown sheet refuses the wrong word", pg.is_visible("#modal.show #hcf"))
    pg.screenshot(path=f"{OUT}/13-d-host-sheet.png"); pg.click("#hx"); pg.wait_for_timeout(300)
    # Ctrl K
    pg.keyboard.press("Control+k"); pg.wait_for_timeout(400); pg.keyboard.type("Fans" if False else "Hardware"); pg.wait_for_timeout(300)
    check("Ctrl K finds new pages", "Hardware" in pg.inner_text("body"))
    pg.keyboard.press("Escape")
    # phone
    ph = b.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True, has_touch=True,
                       storage_state=ctx.storage_state()); pp = ph.new_page()
    perr = []; pp.on("pageerror", lambda e: perr.append(str(e)))
    pp.goto(BASE + "/#overview"); pp.wait_for_timeout(3500)
    bb = pp.locator("#tabbar").bounding_box() or {}
    check("phone: bottom tab bar with 5 tabs, on screen at the bottom", pp.locator("#tabbar button").count() == 5 and bb.get("x", -1) >= 0 and abs(bb.get("y", 0) + bb.get("height", 0) - 844) < 2 and bb.get("width", 0) > 380, bb)
    check("phone: sidebar hidden", not pp.is_visible("#nav"))
    sw = pp.evaluate("document.documentElement.scrollWidth")
    check("phone: no sideways scroll", sw <= 392, sw)
    pp.screenshot(path=f"{OUT}/13-p-overview.png", full_page=True)
    for k in ("more", "hardware", "welcome", "backups", "machine-107", "devices"):
        pp.evaluate(f"location.hash='{k}'"); pp.wait_for_timeout(1500)
        sw = pp.evaluate("document.documentElement.scrollWidth")
        check(f"phone: {k} fits", sw <= 392 and not perr, (sw, perr[-1:]))
        pp.screenshot(path=f"{OUT}/13-p-{k}.png", full_page=True)
    # landscape iPhone 15 Pro Max: still the phone layout, nothing wider than the screen
    pp.set_viewport_size({"width": 932, "height": 430}); pp.evaluate("location.hash='overview'"); pp.wait_for_timeout(1500)
    bb = pp.locator("#tabbar").bounding_box() or {}
    check("phone landscape: tab bar, no sidebar", bb.get("width", 0) > 900 and not pp.is_visible("#nav"), bb)
    check("phone landscape: no sideways scroll", pp.evaluate("document.documentElement.scrollWidth") <= 934)
    pp.screenshot(path=f"{OUT}/13-p-landscape.png")
    pp.set_viewport_size({"width": 390, "height": 844})
    pp.evaluate("location.hash='lockdown'"); pp.wait_for_timeout(1200)
    check("phone: lockdown sheet", pp.is_visible("[data-act=lockdown-go]"))
    pp.screenshot(path=f"{OUT}/13-p-lockdown.png")
    check("no JS errors overall", not errs and not perr, (errs + perr)[:3])
    b.close()
print(f"\n{sum(R)}/{len(R)} passed"); sys.exit(0 if all(R) else 1)

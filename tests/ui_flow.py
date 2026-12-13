"""Click-through: unlock with a code in the UI, run an action, see it finish; dangerous action asks for a fresh code."""
import base64, hashlib, hmac, struct, sys, time
from playwright.sync_api import sync_playwright
BASE, TOTP, OUT = sys.argv[1], open(sys.argv[2]).read().strip(), sys.argv[3]
def code():
    key = base64.b32decode(TOTP + "=" * (-len(TOTP) % 8)); st = int(time.time() // 30)
    h = hmac.new(key, struct.pack(">Q", st), hashlib.sha1).digest(); o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000)
with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_page(viewport={"width": 1440, "height": 900})
    errs = []; pg.on("pageerror", lambda e: errs.append(str(e)))
    pg.goto(BASE + "/#machine-103"); pg.wait_for_timeout(2500)
    pg.click("text=Snapshot now"); pg.wait_for_timeout(600)
    print("asks for code when locked:", pg.is_visible("#modal.show .code"))
    pg.screenshot(path=f"{OUT}/flow-1-code.png")
    pg.locator("#modal .code input").first.type(code(), delay=60); pg.wait_for_timeout(5000)
    print("top bar:", pg.inner_text("#sess"))
    pg.screenshot(path=f"{OUT}/flow-2-undo.png")
    pg.wait_for_timeout(12000)
    print("toasts:", [t.inner_text() for t in pg.query_selector_all(".toast")])
    pg.screenshot(path=f"{OUT}/flow-3-done.png")
    pg.click("text=Reboot…"); pg.wait_for_timeout(500); pg.click("#cby"); pg.wait_for_timeout(500)
    print("dangerous action asks fresh code while unlocked:", pg.is_visible("#modal.show .code"), "·", pg.inner_text("#modal .ch"))
    pg.keyboard.press("Escape"); pg.wait_for_timeout(300)
    pg.evaluate("location.hash='jobs'"); pg.wait_for_timeout(2000); pg.screenshot(path=f"{OUT}/flow-4-jobs.png")
    print("jobs page:", pg.inner_text("#view")[:300].replace("\n", " | "))
    print("errors:", errs); b.close()

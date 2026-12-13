"""Browser test: hostile device names / URLs from the outside must show as text, never run."""
import sys
from playwright.sync_api import sync_playwright
import base64, hashlib, hmac, struct, time
BASE = sys.argv[1]
def code():
    T = open(sys.argv[2]).read().strip(); time.sleep(31 - time.time() % 30)
    k = base64.b32decode(T + "=" * (-len(T) % 8)); h = hmac.new(k, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest(); o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000)
with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_page(viewport={"width": 1440, "height": 900})
    dialogs = []; pg.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    pg.goto(BASE + "/"); pg.wait_for_timeout(2500)
    if len(sys.argv) > 2 and pg.is_visible(".lockcard"):            # v12: nothing loads until unlocked
        pg.click(".lockcard [data-act=sess]"); pg.wait_for_timeout(400)
        if pg.is_visible("#pkcode2"): pg.click("#pkcode2"); pg.wait_for_timeout(300)
        pg.locator("#modal .code input").first.type(code(), delay=50); pg.wait_for_timeout(6000)
        print("unlocked for the test:", not pg.is_visible(".lockcard"))
    res = []
    for h in ["network", "defence", "overview", "audit"]:
        pg.evaluate(f"location.hash='{h}'"); pg.wait_for_timeout(1500)
        x = pg.evaluate("window.__xss")
        bad = pg.evaluate("document.querySelectorAll('#view img, #view script').length")
        shown = pg.evaluate("document.body.innerText.includes('onerror')")
        res.append((h, x, bad, shown))
    pg.evaluate("location.hash='defence'"); pg.wait_for_timeout(1500)
    pg.click("button.ip:has-text('198.51.100.7')"); pg.wait_for_timeout(1500)
    dx = pg.evaluate("window.__xss"); dbad = pg.evaluate("document.querySelectorAll('#drawer img, #drawer script').length")
    cookie = pg.evaluate("document.cookie")
    ok = True
    for h, x, bad, shown in res:
        good = x is None and bad == 0
        ok &= good; print(("PASS " if good else "FAIL ") + f"no script ran on {h} (hostile text shown as text: {shown})")
    good = dx is None and dbad == 0; ok &= good; print(("PASS " if good else "FAIL ") + "IP drawer with hostile URL")
    good = cookie == ""; ok &= good; print(("PASS " if good else "FAIL ") + "session cookie invisible to JavaScript")
    good = not dialogs; ok &= good; print(("PASS " if good else "FAIL ") + "no alert/confirm dialogs")
    print("ALL PASS" if ok else "SOME FAILED"); b.close()

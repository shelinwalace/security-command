import sys, json
from playwright.sync_api import sync_playwright
BASE = sys.argv[1]; OUT = sys.argv[2]
pages = ["overview","morning","machines","machine-host","machine-105","machine-100","defence","exposure","network","logins","keys","updates","backups","changes","tripwires","fixes","jobs","audit","report","prefs"]
with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_page(viewport={"width": 1440, "height": 900})
    errs = []; pg.on("pageerror", lambda e: errs.append(str(e))); pg.on("console", lambda m: m.type == "error" and errs.append("console: " + m.text))
    pg.goto(BASE + "/"); pg.wait_for_timeout(2500)
    for n in pages:
        pg.evaluate(f"location.hash='{n}'"); pg.wait_for_timeout(1300)
        txt = pg.inner_text("#view")[:120].replace("\n", " | ")
        bad = "could not load" in pg.inner_text("#view")
        print(("FAIL " if bad else "ok   ") + n.ljust(12), txt)
        pg.screenshot(path=f"{OUT}/{n}.png", full_page=False)
    # interactions
    pg.evaluate("location.hash='defence'"); pg.wait_for_timeout(1200)
    pg.click("button.ip >> nth=0"); pg.wait_for_timeout(1500); pg.screenshot(path=f"{OUT}/ipdrawer.png")
    pg.keyboard.press("Escape"); pg.keyboard.press("Control+k"); pg.keyboard.type("patch"); pg.wait_for_timeout(300); pg.screenshot(path=f"{OUT}/palette.png")
    pg.keyboard.press("Escape"); pg.click("#sess"); pg.wait_for_timeout(500); pg.screenshot(path=f"{OUT}/unlock.png")
    pg.keyboard.press("Escape")
    pg.set_viewport_size({"width": 390, "height": 844}); pg.evaluate("location.hash='overview'"); pg.wait_for_timeout(1200); pg.screenshot(path=f"{OUT}/mobile.png")
    pg.click(".burger"); pg.wait_for_timeout(400); pg.screenshot(path=f"{OUT}/mobile-nav.png")
    print("ERRORS:", errs)
    b.close()

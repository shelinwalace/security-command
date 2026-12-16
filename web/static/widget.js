// Security Command 13 · Home Screen / Lock Screen / StandBy widget for the free Scriptable app (iPhone).
// Setup (once): in Security Command → Settings → Phones and devices, create a token with the "status" permission.
// Then run this script once inside Scriptable: it asks for the token and keeps it in the iPhone Keychain (never in this file).
// Works at home or with Tailscale on. Nothing here can change anything: the token only reads the summary.

const URL_STATUS = "https://security.lab.example.com/ext/v1/status";
const KEY = "strawhats.sc.token";

async function token() {
  if (Keychain.contains(KEY)) return Keychain.get(KEY);
  const a = new Alert();
  a.title = "Security Command token";
  a.message = "Paste the status token from Settings → Phones and devices.";
  a.addSecureTextField("sct_…", "");
  a.addAction("Save");
  a.addCancelAction("Cancel");
  if (await a.presentAlert() === -1) throw new Error("no token");
  const t = a.textFieldValue(0).trim();
  if (!/^sct_[A-Za-z0-9_-]{43}$/.test(t)) throw new Error("that does not look like a token");
  Keychain.set(KEY, t);
  return t;
}

async function status() {
  const r = new Request(URL_STATUS);
  r.headers = {"Authorization": "Bearer " + await token()};
  r.timeoutInterval = 10;
  return await r.loadJSON();
}

const GREEN = new Color("#3fb950"), AMBER = new Color("#d29922"), RED = new Color("#f85149");
const GREY = new Color("#9a9aa0"), WHITE = new Color("#f2f2f2");

function draw(s, err) {
  const w = new ListWidget();
  w.backgroundColor = new Color("#000000");
  w.url = "https://security.lab.example.com/#overview";
  const small = config.widgetFamily && config.widgetFamily.startsWith("accessory");
  const head = w.addText("STRAWHATS"); head.font = Font.mediumSystemFont(small ? 10 : 12); head.textColor = GREY;
  if (err || !s) {
    const t = w.addText(small ? "offline" : "Can't reach the lab"); t.textColor = AMBER; t.font = Font.mediumSystemFont(small ? 12 : 15);
    return w;
  }
  const n = w.addText(String(s.score ?? "–")); n.font = Font.boldMonospacedSystemFont(small ? 20 : 40); n.textColor = WHITE;
  const ok = s.state === "All normal";
  const st = w.addText(s.state); st.font = Font.mediumSystemFont(small ? 11 : 14); st.textColor = ok ? GREEN : s.alerts ? RED : AMBER;
  if (!small) {
    w.addSpacer();
    const b = w.addText(s.backup_ok ? `Backup ok · ${s.backup_age_h ?? "?"} h ago` : "Backup needs a look");
    b.font = Font.systemFont(11); b.textColor = s.backup_ok ? GREY : AMBER;
    if (s.ai === "on") { const a = w.addText("AI is on"); a.font = Font.systemFont(11); a.textColor = GREY; }
  }
  w.refreshAfterDate = new Date(Date.now() + 15 * 60 * 1000);
  return w;
}

let s = null, err = null;
try { s = await status(); } catch (e) { err = e; }
const w = draw(s, err);
if (config.runsInWidget) Script.setWidget(w); else await w.presentSmall();
Script.complete();

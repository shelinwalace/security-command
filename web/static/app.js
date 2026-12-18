/* Security Command 13 · one file, no libraries, no inline handlers (strict CSP).
   Everything from the server is treated as text: E() escapes it before it joins any HTML. */
'use strict';
(() => {
const $ = s => document.querySelector(s);
const E = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const now = () => Date.now() / 1000;
const ago = (t, n = now()) => { if (!t) return '—'; const s = n - t; if (s < 0) return 'in ' + dur(-s); if (s < 90) return Math.round(s) + 's ago'; if (s < 5400) return Math.round(s / 60) + ' min ago'; if (s < 129600) return Math.round(s / 3600) + ' h ago'; return Math.round(s / 86400) + ' d ago'; };
const dur = s => s < 5400 ? Math.round(s / 60) + ' min' : s < 172800 ? Math.round(s / 3600) + ' h' : Math.round(s / 86400) + ' days';
const hm = t => t ? new Date(t * 1000).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'}) : '—';
const dt = t => t ? new Date(t * 1000).toLocaleString([], {weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit'}) : '—';
let REGION; try { REGION = new Intl.DisplayNames(['en'], {type: 'region'}); } catch (e) { REGION = null; }
const country = cc => { if (!cc) return '—'; try { return REGION && /^[A-Z]{2}$/.test(cc) ? REGION.of(cc) : cc; } catch (e) { return cc; } };
const fmtBytes = n => n > 1e9 ? (n / 1e9).toFixed(1) + ' GB' : n > 1e6 ? (n / 1e6).toFixed(0) + ' MB' : (n || 0) + ' B';

/* ---------------------------------------------------------------- API */
let ME = {csrf: '', unlocked_until: 0, maint_until: 0, prefs: {}, links: {}};
let M = null, INV = null, JOBS = [], VERIFY = [], STATE_AGE = null, ERR = null;
const CACHE = {};
async function get(p) {
  let r;
  try { r = await fetch(p, {credentials: 'same-origin', cache: 'no-store', redirect: 'error'}); }
  catch (e) { throw new Error('No answer: the sign-in (Authelia) may have expired or you are offline. Tap Try again, or close and reopen the app.'); }
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || ('HTTP ' + r.status));
  return r.json();
}
async function post(p, body) {
  const r = await fetch(p, {method: 'POST', credentials: 'same-origin', cache: 'no-store',
    headers: {'Content-Type': 'application/json', 'X-CSRF': ME.csrf}, body: JSON.stringify(body || {})});
  const j = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(j.error || ('HTTP ' + r.status)); e.status = r.status; throw e; }
  return j;
}
async function loadMe() { ME = await get('/api/v1/me'); drawTop(); }
async function loadState() {
  try { const s = await get('/api/state'); M = s.model; ERR = s.error; STATE_AGE = s.age; VERIFY = s.verify || []; ME.maint_until = s.maint_until || 0; }
  catch (e) { ERR = e.message; }
}
async function loadInv() {
  try { const s = await get('/api/inventory'); INV = s.inventory || {}; JOBS = s.jobs || []; INV._age = s.age; } catch (e) { INV = INV || {}; }
}
let LASTREF = 0;
async function cached(key, path, maxAge = 20) {
  const c = CACHE[key];
  if (c && now() - c.t < maxAge) return c.v;
  const v = await get(path); CACHE[key] = {t: now(), v}; return v;
}

/* ---------------------------------------------------------------- icons */
const I = {
home:'<path d="M2 8l6-5 6 5v6H2z"/>',sun:'<circle cx="8" cy="8" r="3"/><path d="M8 1v2M8 13v2M1 8h2M13 8h2M3 3l1.5 1.5M11.5 11.5L13 13M3 13l1.5-1.5M11.5 4.5L13 3"/>',
srv:'<rect x="2" y="2" width="12" height="5" rx="1"/><rect x="2" y="9" width="12" height="5" rx="1"/>',sh:'<path d="M8 1.5l5 2v4c0 3.5-2.5 5.5-5 7-2.5-1.5-5-3.5-5-7v-4z"/>',
glo:'<circle cx="8" cy="8" r="6"/><path d="M2 8h12M8 2c2 2 2 10 0 12M8 2c-2 2-2 10 0 12"/>',net:'<circle cx="8" cy="8" r="2"/><circle cx="3" cy="3" r="1.5"/><circle cx="13" cy="3" r="1.5"/><circle cx="8" cy="14" r="1.5"/><path d="M4 4l3 3M12 4l-3 3M8 10v2.5"/>',
usr:'<circle cx="8" cy="5" r="3"/><path d="M2 15c0-3 3-5 6-5s6 2 6 5"/>',key:'<circle cx="5" cy="8" r="3"/><path d="M8 8h6M12 8v3"/>',
dl:'<path d="M8 2v8M4.5 6.5L8 10l3.5-3.5M3 13h10"/>',db:'<ellipse cx="8" cy="4" rx="5" ry="2"/><path d="M3 4v8c0 1.1 2.2 2 5 2s5-.9 5-2V4M3 8c0 1.1 2.2 2 5 2s5-.9 5-2"/>',
dif:'<path d="M3 2h7l3 3v9H3z"/><path d="M6 8h4M8 6v4"/>',trp:'<path d="M2 13l4-9 3 6 2-3 3 6z"/>',wr:'<path d="M10 2a3 3 0 0 0-3 4L2 11l3 3 5-5a3 3 0 0 0 4-3l-2 1-2-2z"/>',
job:'<path d="M2 8h3l2-5 2 10 2-5h3"/>',aud:'<rect x="3" y="2" width="10" height="12" rx="1"/><path d="M5.5 5.5h5M5.5 8h5M5.5 10.5h3"/>',rep:'<path d="M3 14V8M7 14V4M11 14V10"/>',
cog:'<circle cx="8" cy="8" r="2.5"/><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M3.4 12.6l1.4-1.4M11.2 4.8l1.4-1.4"/>'};
const ic = k => `<svg viewBox="0 0 16 16" aria-hidden="true">${I[k]}</svg>`;

/* ---------------------------------------------------------------- small UI helpers */
const pill = (t, c = '') => `<span class="pill ${c}">${E(t)}</span>`;
const card = (title, body, link, go, extra = '') => `<section class="card"><div class="ch">${title}${extra}${link ? (go && go.startsWith('http') ? `<a class="x" href="${E(go)}" target="_blank" rel="noopener noreferrer">${E(link)} ↗</a>` : `<button class="x" data-go="${E(go)}">${E(link)} ›</button>`) : ''}</div>${body}</section>`;
const ipb = ip => ip ? `<button class="ip" data-act="ip" data-ip="${E(ip)}">${E(ip)}</button>` : '—';
const head = (t, s, btns = '') => `<div class="hd"><div><h1>${t}</h1><div class="sub" data-s="margin:0">${s}</div></div><div class="sp">${btns}</div></div>`;
const JMOD = {update: 'updates', snapshot: 'snapshots', power: 'power', backup: 'backups', drill: 'drill', host_power: 'host', fan_mode: 'hardware', fan_custom: 'hardware', ai_power: 'ai', catchup: 'catchup'};
const jb = (label, type, params, cls = '', confirm = '') => { const dry = JMOD[type] && INV && mode(JMOD[type]) === 'dry' && !(type === 'host_power' && (params || {}).action === 'cancel');
  return `<button class="btn ${cls}${dry ? ' dry' : ''}" data-act="job" data-type="${E(type)}" data-params="${E(JSON.stringify(params || {}))}"${confirm ? ` data-confirm="${E(confirm)}"` : ''}${dry ? ` title="${E(JMOD[type])} module is in dry run: this only shows what would happen"` : ''}>${label}${dry ? ' <span class="drytag">dry run</span>' : ''}</button>`; };
const empty = t => `<div class="empty">${E(t)}</div>`;
const tog = (on, k) => `<button class="tog ${on ? 'on' : ''}" data-act="pref" data-k="${E(k)}" aria-pressed="${!!on}" aria-label="${E(k)}"></button>`;
const stateOf = g => !g.up ? ['stopped', ''] : g.acked ? ['acknowledged', ''] : g.state === 'ok' ? ['healthy', 'g'] : g.state === 'warn' ? ['attention', 'a'] : ['alert', 'r'];
const unlockedNow = () => ME.unlocked_until > now();
const guestName = id => id === 'host' ? 'Proxmox host' : ((M?.guests || []).find(g => g.id === id)?.title || id);
const mode = m => (INV?.modes || {})[m] || 'off';
const modeNote = m => mode(m) === 'live' ? '' : ` <span class="pill">${E(m)}: ${E(mode(m))}</span>`;

/* ---------------------------------------------------------------- todo list (what needs you) */
function todos() {
  const t = []; if (!M) return t;
  for (const g of M.guests) {
    if (!g.up) continue;
    if (!g.reviewed) t.push(['bad', `${g.title} is new and not reviewed`, 'Review', 'machine-' + g.id]);
    if (!g.fw) t.push(['bad', `${g.title}: firewall is off`, 'Fix', 'fixes']);
    if (g.unexpected.length && g.reviewed) t.push(['bad', `${g.title}: new open port ${g.unexpected.join(', ')}`, 'Look', 'machine-' + g.id]);
    if (g.sec && !g.acked) t.push(['warn', `${g.title}: ${g.sec} security updates`, 'Patch', 'machine-' + g.id]);
    for (const a of (g.apps || []).filter(a => !a.ok)) t.push(['bad', `${a.name} is down`, 'Fix', 'fixes']);
  }
  if (M.host.sec && !M.host_ack) t.push(['warn', `Proxmox host: ${M.host.sec} security updates`, 'Look', 'machine-host']);
  for (const d of M.lan_unknown || []) t.push(['bad', `Unknown device on your network: ${d.ip}`, 'Name it', 'network']);
  for (const c of (M.integrity || {}).changes || []) t.push(['warn', `Config ${c.what}: ${c.key}`, 'Review', 'changes']);
  for (const v of VERIFY) t.push(['warn', `New sign-in from ${v.ip}: was it you?`, 'Answer', 'logins']);
  for (const a of M.firing || []) t.push(['bad', `Alert firing: ${a.name}`, 'Grafana', 'overview']);
  const trips = ((M.tripwires || {}).hits || []).filter(h => M.now - h.t < 86400);
  if (trips.length) t.push(['bad', `${trips.length} tripwire hit(s) in the last 24 h`, 'Look', 'tripwires']);
  if (!M.backups.ok) t.push(['bad', 'Last nightly backup failed', 'Look', 'backups']);
  if (M.backups.verify_bad) t.push(['bad', 'A backup failed verification', 'Look', 'backups']);
  return t;
}

/* ---------------------------------------------------------------- world map (dotted, equirectangular, drawn once) */
const LAND=[[[-168,66],[-162,70],[-140,70],[-125,72],[-95,75],[-80,73],[-65,62],[-55,52],[-66,45],[-70,42],[-76,35],[-81,31],[-80,25],[-82,29],[-90,30],[-97,27],[-97,22],[-92,18],[-87,21],[-84,15],[-78,8],[-81,7],[-86,12],[-92,14],[-105,20],[-110,24],[-115,30],[-118,34],[-124,40],[-124,48],[-133,56],[-150,60],[-165,60]],
[[-55,60],[-45,60],[-20,70],[-18,80],[-40,83],[-65,80],[-58,75],[-52,68]],[[-80,8],[-72,12],[-60,10],[-50,0],[-35,-5],[-38,-13],[-48,-25],[-58,-35],[-65,-42],[-68,-55],[-74,-50],[-73,-40],[-71,-20],[-81,-5]],
[[-10,36],[-9,43],[-2,44],[-5,48],[2,51],[8,54],[10,58],[5,62],[14,68],[25,71],[40,68],[45,60],[40,45],[28,41],[26,38],[22,37],[18,40],[12,44],[8,44],[3,42],[-2,36]],
[[-6,50],[1.5,51],[2,53],[-2,57],[-5,59],[-7,56],[-5,54]],[[-10,52],[-6,52],[-6,55],[-10,54]],
[[-17,15],[-17,21],[-10,30],[-5,36],[10,37],[20,32],[32,31],[34,28],[43,12],[51,12],[42,-2],[40,-15],[35,-25],[20,-35],[17,-29],[12,-17],[9,-1],[9,4],[-5,5],[-13,8]],[[44,-13],[50,-15],[47,-25],[43,-20]],
[[26,41],[36,36],[35,30],[44,12],[56,22],[60,25],[67,24],[72,20],[77,8],[80,15],[88,22],[92,20],[98,15],[100,3],[104,1],[105,10],[109,13],[108,21],[117,24],[122,31],[121,40],[127,39],[130,43],[140,48],[143,58],[156,58],[162,62],[180,66],[180,72],[140,73],[110,77],[80,74],[68,70],[60,68],[45,67],[40,60],[45,42],[40,43]],
[[130,32],[134,34],[140,36],[142,40],[141,45],[139,38],[132,34]],[[95,5],[105,-6],[115,-8],[125,-9],[140,-5],[150,-6],[140,-1],[120,2],[110,2]],
[[114,-22],[122,-18],[130,-12],[137,-12],[142,-11],[146,-19],[153,-26],[151,-33],[145,-39],[138,-35],[132,-32],[115,-34]],[[172,-34],[178,-38],[174,-42],[167,-46],[171,-41]]];
const inP = (x, y, p) => { let c = false; for (let i = 0, j = p.length - 1; i < p.length; j = i++) { const [xi, yi] = p[i], [xj, yj] = p[j]; if ((yi > y) !== (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi) c = !c; } return c; };
let DOTS = null;
const dots = () => { if (DOTS) return DOTS; DOTS = ''; for (let lat = 80; lat > -58; lat -= 3) for (let lon = -178; lon < 180; lon += 3) if (LAND.some(p => inP(lon, lat, p))) DOTS += `<circle cx="${(lon + 180) * 2.5}" cy="${(85 - lat) * 2.5}" r="1.6"/>`; return DOTS; };
const P = (lon, lat) => [(lon + 180) * 2.5, (85 - lat) * 2.5];
function mapSvg(d, h) {
  const home = d.home || ME.home || {lat: 51.51, lon: -0.13}, [hx, hy] = P(home.lon, home.lat);
  const arc = (x, y, c, w, k) => { const mx = (x + hx) / 2, my = Math.min(y, hy) - Math.abs(x - hx) * .25 - 20;
    return `<path d="M${x} ${y} Q${mx} ${my} ${hx} ${hy}" fill="none" stroke="${c}" stroke-width="${w}" opacity=".7" stroke-dasharray="6 5"><animate attributeName="stroke-dashoffset" from="${k ? 22 : -22}" to="0" dur="1.2s" repeatCount="indefinite"/></path>`; };
  let s = `<svg viewBox="0 30 900 330" data-s="height:${h}px" role="img" aria-label="World map: red are blocked attacks, green are your sign-ins"><g fill="#484f58">${dots()}</g>`;
  for (const a of d.red || []) { const [x, y] = P(a.lon, a.lat); s += arc(x, y, '#ff7b72', 1.3, 1) + `<g class="hit" data-act="ip" data-ip="${E(a.ip)}"><circle cx="${x}" cy="${y}" r="${4 + Math.min(a.n, 14) / 2}" fill="#ff7b72" opacity=".25"/><circle cx="${x}" cy="${y}" r="3.5" fill="#ff7b72"/><title>${E(a.ip)} · ${E(country(a.country))} · ${a.n} blocked</title></g>`; }
  for (const f of d.green || []) { const [x, y] = P(f.lon, f.lat); if (Math.abs(x - hx) > 8) s += arc(x, y, '#3fb950', 1.5, 0); s += `<g class="hit" data-act="ip" data-ip="${E(f.ip)}"><circle cx="${x}" cy="${y}" r="3.5" fill="#3fb950"/><title>${E(f.user)} signed in from ${E(f.ip)}</title></g>`; }
  s += `<circle cx="${hx}" cy="${hy}" r="9" fill="none" stroke="#f0f6fc" opacity=".5"><animate attributeName="r" values="6;14;6" dur="2.4s" repeatCount="indefinite"/></circle><circle cx="${hx}" cy="${hy}" r="4.5" fill="#f0f6fc"/><text x="${hx + 10}" y="${hy - 8}" fill="#f0f6fc" font-size="11">home</text></svg>`;
  return s;
}

/* ---------------------------------------------------------------- pages */
const PG = {};
const layersHtml = (att, link = true) => {
  const k = M.counters, trips = ((M.tripwires || {}).hits || []).filter(h => M.now - h.t < 86400).length;
  const L = [['Cloudflare', 'edge', att], ['Firewall', 'guests + host', k.drops24 || 0], ['Authelia', 'failed logins', k.failed_24h || 0], ['Got in', 'tripwires', trips]];
  return `<div class="layers">${L.map(([n, s, v], i) => `<${link ? 'button data-go="defence"' : 'div'} class="ly"><div class="n ${i == 3 ? (v ? 'rd' : 'ok') : ''}">${E(v)}</div><div class="x">${n} · ${s}</div></${link ? 'button' : 'div'}>`).join('')}</div>`;
};

PG.overview = async () => {
  const [att, map, up] = await Promise.all([cached('att24', '/api/v1/attacks?hours=24'), cached('map24', '/api/v1/map?hours=24'), cached('up', '/api/v1/uptime', 300)]);
  const T = todos(), hr = new Date().getHours(), b = M.backups, exp = INV.exposure || {};
  const greet = hr < 12 ? 'Good morning' : hr < 18 ? 'Good afternoon' : 'Good evening';
  const up_ = M.guests.filter(g => g.up).length + 1, total = M.guests.length + 1;
  const ap = (INV.autopatch || {}).config || {};
  const banner = T.length ? `<div class="banner ${T.some(x => x[0] == 'bad') ? 'bad' : ''}"><div class="dot"></div><div class="t"><b>${T.length} thing${T.length > 1 ? 's' : ''} need${T.length > 1 ? '' : 's'} you</b><div class="d">${E(T[0][1])}${T.length > 1 ? ` · and ${T.length - 1} more` : ''}</div></div><button class="btn p" data-go="${E(T[0][3])}">${E(T[0][2])}</button>${T.length > 1 ? '<button class="btn" data-act="todo">See all</button>' : ''}</div>`
    : `<div class="banner ok"><div class="dot"></div><div class="t"><b>All clear.</b> <span class="d">Nothing needs you right now.</span></div></div>`;
  const coming = [['Next backup', ME.backup_time ? 'tonight ' + ME.backup_time : '—', 'backups'], ['Auto-patch', `daily ${ap.time || '05:30'} · ${(ap.guests || []).length} guests` + (mode('autopatch') !== 'live' ? ' · ' + mode('autopatch') : ''), 'updates'],
    ['Certificate renews', M.counters.cert_days != null ? 'in ' + Math.floor(M.counters.cert_days) + ' days' : '—', 'exposure']];
  const oldSecret = (M.secrets || []).filter(s => s.days > M.secret_max_days).length;
  if (oldSecret) coming.push(['Secrets older than ' + M.secret_max_days + ' days', oldSecret + ' to rotate', 'keys']);
  return `<h1>${greet}${ME.user && ME.user !== 'you' ? ', ' + E(ME.user) : ''}</h1><div class="sub">${E(new Date().toLocaleDateString([], {weekday: 'long', day: 'numeric', month: 'long'}))} · last check ${E(ago(M.now))}${ME.demo ? ' · <b>demo data</b>' : ''}</div>
  ${banner}
  <div class="grid g5" data-s="margin-bottom:14px">
   <button class="k" data-go="report"><div class="l">Security score</div><div class="v">${M.score}<small> /100</small></div><div class="s">${M.checklist.filter(c => !c.ok).length} checks open</div></button>
   <button class="k" data-go="defence"><div class="l">Attacks stopped · 24h</div><div class="v">${att.total}</div><div class="s ${((M.tripwires || {}).hits || []).filter(h => M.now - h.t < 86400).length ? 'rd' : 'ok'}">${((M.tripwires || {}).hits || []).filter(h => M.now - h.t < 86400).length ? 'tripwire touched' : 'nothing got in'}</div></button>
   <button class="k" data-go="machines"><div class="l">Machines</div><div class="v">${up_}<small> /${total} up</small></div><div class="s">${M.guests.filter(g => g.sec && g.up).length} need patches</div></button>
   <button class="k" data-go="backups"><div class="l">Oldest guest backup</div><div class="v">${(() => { const o = oldestGuestBackup(), t = o ? o.t : b.last_ts; return t ? E(ago(t).replace(' ago', '')) : '—'; })()}<small> ago</small></div><div class="s ${b.ok ? 'ok' : 'rd'}">${b.ok ? b.streak + '-night streak' : 'FAILED'}</div></button>
   <button class="k" data-go="exposure"><div class="l">Open to the internet</div><div class="v">${exp.ports ? exp.ports.length : '—'}<small> ports</small></div><div class="s ${exp.ports && !exp.ports.length ? 'ok' : exp.ports ? 'rd' : ''}">${exp.time ? 'checked ' + E(ago(exp.time)) : 'not checked yet'}</div></button>
  </div>
  <div class="grid g2"><div>
   ${card('Attacks and sign-ins · last 24 hours', `<div class="map" data-s="padding:6px 8px 0">${mapSvg(map, 230)}</div>${layersHtml(att.total)}`, 'Open Defence', 'defence')}
   ${card('Machines', `<div class="tw"><table><tr><th>Name</th><th>Status</th><th>Updates</th><th>Backup</th></tr>${machineRows().map(r => `<tr class="cl" data-go="machine-${E(r.id)}"><td>${E(r.title)}</td><td>${pill(...r.st)}</td><td class="${r.sec ? 'am' : 'mut'}">${r.sec ? r.sec + ' security' : 'up to date'}</td><td class="mut">${E(r.bk)}</td></tr>`).join('')}</table></div>`, 'All machines', 'machines')}
  </div><div>
   ${card('Coming up', coming.map(([a, b_, g]) => `<button class="row" data-go="${g}"><span class="t">${E(a)}</span><span class="d">${E(b_)}</span></button>`).join(''))}
   ${card('Recent activity', (M.events || []).slice(0, 7).map(e => `<div class="row"><span class="${{ok: 'ok', bad: 'rd', warn: 'am'}[e.level] || 'mut'}">●</span><div class="t">${E(e.msg)}<div class="d">${E(e.kind)}</div></div><span class="d">${E(hm(e.t))}</span></div>`).join('') || empty('Nothing yet'), 'Audit log', 'audit')}
   ${card('Services · last 30 days', (up.rows || []).map(r => `<div class="row"><span class="t">${E(r.name)}</span><span class="mono sm ${r.pct < 99.5 ? 'am' : ''}">${r.pct ?? '—'}%</span></div>`).join('') || empty('Collecting: uptime appears after the first day'), 'Open in Grafana', ME.links.grafana)}
  </div></div>`;
};

function machineRows() {
  const inv = INV.guests || {};
  const last = id => { const bk = (inv[id] || {}).backups || []; return bk.length ? ago(bk[bk.length - 1].time) : (id === 'host' ? 'rebuilt from docs' : '—'); };
  const h = M.host;
  const rows = [{id: 'host', title: 'Proxmox host', sub: 'strawhats', st: h.fw ? (h.sec && !M.host_ack ? ['attention', 'a'] : ['healthy', 'g']) : ['firewall OFF', 'r'], sec: h.sec, bk: last('host'), ip: h.ip || '', ports: ''}];
  for (const g of M.guests) rows.push({id: g.id, title: g.title, sub: g.sub, st: stateOf(g), sec: g.up ? g.sec : 0, bk: last(g.id), ip: g.ip, ports: (g.ports || []).join(' '), reasons: g.reasons});
  return rows;
}

PG.machines = async () => head('Machines', `${M.guests.length + 1} machines · new VMs and containers appear here by themselves`) +
  card('All machines', `<div class="tw"><table class="mt"><tr><th>Name</th><th>Address</th><th>Status</th><th>Updates</th><th>Open ports</th><th>Last backup</th></tr>${machineRows().map(r => `<tr class="cl" data-go="machine-${E(r.id)}"><td><b>${E(r.title)}</b><div class="mut sm">${E(r.sub)}</div><div class="mut sm mono ph">${E(r.ip)}${r.sec ? ` · <span class="am">${E(r.sec)} security</span>` : ''}</div></td><td class="mono mut">${E(r.ip)}</td><td>${pill(...r.st)}${r.reasons && r.reasons.length && r.st[1] !== 'g' && r.reasons.join(' · ') !== r.st[0] ? `<div class="mut sm">${E(r.reasons.join(' · '))}</div>` : ''}</td><td class="${r.sec ? 'am' : 'mut'}">${r.sec ? r.sec + ' security' : 'up to date'}</td><td class="mono mut">${E(r.ports)}</td><td class="mut">${E(r.bk)}</td></tr>`).join('')}</table></div>`);

PG.machine = async id => {
  const host = id === 'host', g = host ? null : M.guests.find(x => x.id === id);
  if (!host && !g) return head('Not found', 'That machine is not on the host any more.', '<button class="btn" data-go="machines">All machines</button>');
  const ig = (INV.guests || {})[id] || {}, reach = ((INV.reach || {}).machines || {})[id] || {};
  const title = host ? 'Proxmox host' : g.title, sub = host ? 'strawhats' : `${g.sub} · <span class="mono">${E(g.ip)}</span>`;
  const sec = host ? M.host.sec : g.sec, pkgs = host ? (INV.host_packages || []) : (ig.packages || []);
  const st = host ? (M.host.fw ? ['healthy', 'g'] : ['firewall OFF', 'r']) : stateOf(g);
  const pw = INV.power || {}, guided = ((INV.policy || {}).guided_updates || []).includes(id);
  let btns = `<a class="btn" href="${E(ME.links.grafana || '#')}" target="_blank" rel="noopener noreferrer">Open in Grafana ↗</a>`;
  if (!host) {
    btns += jb('Snapshot now', 'snapshot', {guest: id, action: 'create', name: 'sc-manual-' + new Date().toISOString().slice(0, 10)});
    if (sec && !guided) btns += jb('Patch now', 'update', {guests: [id], scope: 'security'}, 'p');
    btns += jb('Reboot…', 'power', {guest: id, action: 'reboot'}, 'd', `Reboot ${title}? Its services go down for a minute.`);
  }
  const reviewBox = !host && !g.reviewed ? `<div class="banner bad"><div class="dot"></div><div class="t"><b>New machine, not reviewed yet</b><div class="d">Check its open ports below look right (${E((g.ports || []).join(', ') || 'none')}). Reviewing makes them the expected list: any new port later raises an alert.</div></div><button class="btn p" data-act="review" data-guest="${E(id)}">Mark as reviewed</button></div>` : '';
  const ackBox = !host && g.ack_key && sec ? `<button class="btn" data-act="ack" data-key="${E(g.ack_key)}" data-on="${g.acked ? 0 : 1}">${g.acked ? 'Un-acknowledge' : 'Acknowledge (patch later)'}</button>` : '';
  const kpis = [['Status', pill(...st)], ['Security updates', `<span class="${sec ? 'am' : ''}">${sec}</span>`], ['Firewall', (host ? M.host.fw : g.fw) ? '<span class="ok">on</span>' : '<span class="rd">OFF</span>'],
    ['Open ports', `<span class="mono" data-s="font-size:15px">${E((host ? [] : g.ports).join(' ') || (host ? 'see rules' : 'none'))}</span>`]];
  if (host) kpis.push(['Power now', pw.watts != null ? `${pw.watts}<small> W</small>` : `<small>${E(pw.error || 'not read yet')}</small>`, pw.month_gbp != null ? `≈ £${pw.month_gbp} a month at ${pw.price_pence}p/kWh` : '']);
  const imgs = ((INV.trivy || {}).images || []).filter(i => i.guest === id);
  return `${head(E(title), sub, btns + ackBox)}${reviewBox}
  ${!host && guided ? '<div class="banner"><div class="dot"></div><div class="t"><b>Updates here are done by hand.</b><div class="d">PBS uses the guided update procedure in the wiki (snapshot, full-upgrade, reboot), so it is never patched in one click.</div></div></div>' : ''}
  <div class="grid g5" data-s="margin-bottom:14px">${kpis.map(([l, v, s]) => `<div class="k"><div class="l">${l}</div><div class="v" data-s="font-size:20px">${v}</div>${s ? `<div class="s">${E(s)}</div>` : ''}</div>`).join('')}</div>
  <div class="grid g2e">
   ${card('Who can reach it', reach.error ? empty(reach.error) : (reach.rules || []).length ? `<div class="tw"><table><tr><th>Port</th><th>Allowed from</th></tr>${reach.rules.map(r => `<tr><td class="mono">${E(r.ports.join(', '))}${r.proto ? ' <span class="mut">/' + E(r.proto) + '</span>' : ''}</td><td>${E(r.from.join(', '))}</td></tr>`).join('')}<tr><td class="mono mut">anything else</td><td class="${/drop|reject/i.test(reach.policy || '') ? 'ok' : 'rd'}">${/drop|reject/i.test(reach.policy || '') ? 'blocked' : 'allowed (policy ' + E(reach.policy) + ')'}</td></tr></table></div>` : empty('Firewall rules not read yet'), 'Network', 'network')}
   ${card('Pending updates' + modeNote('updates'), pkgs.length ? `<div class="scrollbox">${pkgs.slice(0, 200).map(p => `<div class="row"><span class="t mono sm">${E(p.name)} <span class="mut">${E(p.old)} → ${E(p.new)}</span></span>${p.security ? pill('security', 'a') : ''}</div>`).join('')}</div>` : `<div class="cb ok">Up to date ✓</div>`, 'Updates', 'updates')}
   ${card('Snapshots' + modeNote('snapshots'), (ig.snapshots || []).length ? ig.snapshots.slice().reverse().map((s, i) => `<div class="row"><span class="t mono sm">${E(s.name)}<div class="d">${E(dt(s.time))}${s.via === 'zfs' ? ' · ZFS' : ''}</div></span>${i === 0 && /^sc-/.test(s.name) && !host ? jb('Roll back…', 'snapshot', {guest: id, action: 'rollback', name: s.name}, 's d', `Roll ${title} back to ${s.name}? Everything since then on this machine is lost.`) : ''}</div>`).join('') : empty(host ? 'The host is rebuilt from the docs, not snapshotted.' : 'No snapshots'))}
   ${card('Backups' + modeNote('backups'), host ? empty('The host is rebuilt from the docs, not backed up.') : (ig.backups || []).length ? ig.backups.slice().reverse().slice(0, 6).map(b => `<div class="row"><span class="t">${E(dt(b.time))}</span><span class="d">${E(fmtBytes(b.size))}</span></div>`).join('') + `<div class="cb" data-s="display:flex;gap:8px">${jb('Back up now', 'backup', {guest: id})}${jb('Restore drill', 'drill', {guest: id})}</div>` : empty(((INV.policy || {}).no_backup || []).includes(id) ? 'This is the backup server; it is not backed up by itself.' : 'No backups found'), 'Backups', 'backups')}
   ${imgs.length ? card('Container vulnerabilities · Trivy', imgs.map(i => `<div class="row"><span class="t mono sm">${E(i.image)}</span><span class="${i.critical ? 'rd' : 'mut'}">${i.critical || 0} critical</span><span class="${i.high ? 'am' : 'mut'}">${i.high || 0} high</span></div>`).join(''), 'Updates', 'updates') : ''}
   ${!host && (g.apps || []).length ? card('App checks', g.apps.map(a => `<div class="row"><span class="${a.ok ? 'ok' : 'rd'}">●</span><span class="t">${E(a.name)}</span><span class="d">HTTP ${E(a.code)} · ${E(a.ms)} ms</span></div>`).join('')) : ''}
  </div>`;
};

PG.morning = async () => {
  const s = await get('/api/v1/morning');
  const lbl = {ok: ['ok', '✓'], info: ['mut', '·'], warn: ['am', '!'], bad: ['rd', '✕']};
  return `${head('While you were asleep', `${E(dt(s.from))} → ${E(hm(s.to))} · read in 30 seconds`)}
  <div class="banner ${s.state === 'ok' ? 'ok' : s.state === 'bad' ? 'bad' : ''}"><div class="dot"></div><div class="t"><b>${s.state === 'ok' ? 'Quiet night.' : s.state === 'bad' ? 'Something needs you.' : 'Mostly quiet.'}</b> <span class="d">${s.state === 'ok' ? 'Everything ran, nothing got in, nothing needs you.' : 'Details below.'}</span></div></div>
  ${card('Overnight', s.rows.map(([c, a, b]) => `<div class="row"><span class="${lbl[c][0]}">${lbl[c][1]}</span><div class="t"><b>${E(a)}</b><div class="d">${E(b)}</div></div></div>`).join(''))}
  <div data-s="display:flex;gap:8px;flex-wrap:wrap">${s.read ? '<span class="mut">Read ✓</span>' : '<button class="btn" data-act="morning-read">Mark as read</button>'}<button class="btn" data-go="prefs">Morning push settings</button></div>`;
};

PG.defence = async () => {
  const hrs = CACHE._dh || 24;
  const [att, map] = await Promise.all([cached('att' + hrs, '/api/v1/attacks?hours=' + hrs), cached('map' + hrs, '/api/v1/map?hours=' + hrs)]);
  const blocks = (INV.cf_blocks || {}).ips || [], maxH = Math.max(1, ...att.by_hour);
  const orgs = {}; for (const r of att.by_ip) { const o = (r.info && r.info.org) || country(r.country); orgs[o] = (orgs[o] || 0) + r.n; }
  const top = Object.entries(orgs).sort((a, b) => b[1] - a[1]).slice(0, 5), topMax = top.length ? top[0][1] : 1;
  return `${head('Defence', `Where attacks were stopped · last ${hrs === 24 ? '24 hours' : hrs / 24 + ' days'}`, `<button class="btn ${hrs === 24 ? 'p' : ''}" data-act="range" data-h="24">24 hours</button><button class="btn ${hrs === 168 ? 'p' : ''}" data-act="range" data-h="168">7 days</button><button class="btn ${hrs === 720 ? 'p' : ''}" data-act="range" data-h="720">30 days</button>`)}
  <section class="card">${layersHtml(att.total, false)}</section>
  ${card('Map · red = blocked, green = your sign-ins', `<div class="map" data-s="padding:8px">${mapSvg(map, 340)}</div>${map.local_logins ? `<div class="row d">+ ${map.local_logins} sign-in(s) from home or Tailscale (not on the map)</div>` : ''}`)}
  <div class="grid g2"><div>
   ${card(`Blocked · by source (${att.by_ip.length})`, att.by_ip.length ? `<div class="tw scrollbox"><table><tr><th>Source</th><th>Owner</th><th>Country</th><th>Tried</th><th>Hits</th><th>Last</th></tr>${att.by_ip.map(r => `<tr><td>${ipb(r.ip)}${r.blocked ? ' ' + pill('blocked', 'g') : ''}</td><td class="sm">${E((r.info && r.info.org) || '…')}</td><td>${E(country((r.info && r.info.cc) || r.country))}</td><td class="mono mut sm">${E(r.path)}</td><td>${r.n}</td><td class="mut sm">${E(ago(r.last))}</td></tr>`).join('')}</table></div>` : empty('Nothing blocked in this period'))}
   ${card(`Blocked forever at Cloudflare (${blocks.length})`, (INV.connections || {}).cloudflare_block ? (blocks.length ? blocks.map(ip => `<div class="row"><span class="t">${ipb(ip)}</span>${jb('Unblock', 'unblock_ip', {ip}, 's')}</div>`).join('') : empty('No permanent blocks yet. Open any IP to block it.')) : empty('Not connected: add the block-only Cloudflare token on the host to use Block forever.'))}
  </div><div>
   ${card('When they come · hour of day (30 days)', `<div class="cb"><div class="heat">${att.by_hour.map((v, h) => `<i title="${h}:00 · ${v}" data-s="background:rgba(255,123,114,${(0.08 + 0.92 * v / maxH).toFixed(2)})"></i>`).join('')}</div><div class="mut sm" data-s="display:flex;justify-content:space-between;margin-top:6px"><span>00</span><span>06</span><span>12</span><span>18</span><span>23</span></div></div>`)}
   ${card('Top sources', top.length ? top.map(([o, n]) => `<div class="row"><span class="t">${E(o)}</span><div class="bar" data-s="width:90px"><i data-s="width:${n / topMax * 100}%;background:var(--r)"></i></div><span class="d">${n}</span></div>`).join('') : empty('—'))}
   ${card('Cloudflare edge · 24 h', `<div class="row"><span class="t">Requests</span><b>${E(((INV.cloudflare || {}).requests || 0).toLocaleString())}</b></div><div class="row"><span class="t">Threats</span><b>${E((INV.cloudflare || {}).threats || 0)}</b></div>${(INV.cloudflare || {}).error ? `<div class="row rd sm">${E(INV.cloudflare.error)}</div>` : ''}`, 'Cloudflare', ME.links.cloudflare)}
  </div></div>`;
};

PG.exposure = async () => {
  const ex = INV.exposure || {}, dm = INV.domain || {}, hb = INV.hibp || {};
  const okc = {ok: ['ok', '✓'], warn: ['am', '!'], bad: ['rd', '✕']};
  const ports = ex.ports || [];
  return `${head('Exposure', 'What the outside world can see of you', jb('Check again now', 'exposure', {}))}
  ${ex.error ? `<div class="banner bad"><div class="dot"></div><div class="t"><b>Outside check failed</b><div class="d">${E(ex.error)}</div></div></div>` : !ex.time ? `<div class="banner"><div class="dot"></div><div class="t"><b>Not checked yet.</b> <span class="d">Press "Check again now".</span></div></div>` :
    `<div class="banner ${ports.length ? 'bad' : 'ok'}"><div class="dot"></div><div class="t"><b>The internet sees ${ports.length} open port${ports.length === 1 ? '' : 's'} on your home IP${ports.length ? ': ' + E(ports.join(', ')) : '.'}</b><div class="d">Checked from outside with Shodan InternetDB · ${E(ago(ex.time))} · ${(ex.vulns || []).length} known vulnerabilities · ${(ex.hostnames || []).length ? 'names: ' + E(ex.hostnames.join(', ')) : 'no hostnames'}</div></div></div>`}
  <div class="grid g2e">
   ${card(`Domain health · ${E(dm.domain || '—')}${dm.grade ? ' · grade ' + E(dm.grade) : ''}`, dm.error ? empty(dm.error) : (dm.checks || []).map(c => `<div class="row"><span class="${okc[c.ok][0]}">${okc[c.ok][1]}</span><div class="t">${E(c.name)}<div class="d">${E(c.detail)}</div>${c.fix ? `<div class="sm am">${E(c.fix)}</div>` : ''}</div></div>`).join('') || empty('Checked once a day'))}
   ${card('Breach check · Have I Been Pwned', hb.error ? empty(hb.error + '. Without it the domain check above still runs.') : (hb.accounts || []).map(a => `<div class="row"><span class="${a.breaches && a.breaches.length ? 'am' : 'ok'}">${a.breaches && a.breaches.length ? '!' : '✓'}</span><div class="t">${E(a.email)}<div class="d">${a.error ? E(a.error) : a.breaches.length ? 'in ' + a.breaches.length + ' breach(es): ' + E(a.breaches.map(b => b.name + ' ' + (b.date || '').slice(0, 4)).join(', ')) : 'not in any known breach'}</div></div></div>`).join('') || empty('Checked weekly'))}
  </div>`;
};

PG.network = async () => {
  const devs = ((INV.network || {}).devices) || [], f = CACHE._nf || 'all', qv = (CACHE._nq || '').toLowerCase();
  const list = devs.filter(d => (f === 'all' || (f === 'unknown') === !d.known) && (!qv || [d.ip, d.mac, d.label, d.vendor].join(' ').toLowerCase().includes(qv)));
  const ts = ((INV.ts_api || {}).devices) || [], reach = (INV.reach || {}).machines || {};
  const unknown = devs.filter(d => !d.known).length;
  return `${head('Network', 'Your home network, Tailscale and who can reach what', jb('Scan now', 'scan_network', {}))}
  ${card(`Home network · ${devs.length} devices · ${unknown ? `<span class="rd">${unknown} unknown</span>` : 'all known'}`, `<div class="filters"><input class="in" id="nq" placeholder="Search IP, name, maker…" value="${E(CACHE._nq || '')}" aria-label="Search devices"><select class="in" id="nf" aria-label="Filter"><option value="all"${f === 'all' ? ' selected' : ''}>All</option><option value="unknown"${f === 'unknown' ? ' selected' : ''}>Unknown only</option><option value="known"${f === 'known' ? ' selected' : ''}>Known only</option></select><span class="mut sm" data-s="align-self:center">scanned ${E(ago((INV.network || {}).time))}</span></div>
   <div class="scrollbox">${list.map(d => `<div class="row"><span class="mono mut sm" data-s="width:112px">${E(d.ip)}</span><span class="t">${d.known ? E(d.label || d.host || 'known') : `<span class="rd">${E(d.label || 'Unknown device')}</span>`}<div class="d mono">${E(d.mac || 'this host')} ${E(d.vendor)}</div></span>${d.mac ? `<button class="btn s" data-act="name-device" data-mac="${E(d.mac)}" data-label="${E(d.label || '')}">${d.known ? 'Rename' : 'Name it'}</button>` : ''}</div>`).join('') || empty('No devices match')}</div>`)}
  <div class="grid g2e">
   ${card('Tailscale', ts.length ? `<div class="scrollbox">${ts.map(d => `<div class="row"><span class="${d.online ? 'ok' : 'mut'}">●</span><span class="t">${E(d.name)}<div class="d">${E(d.os)} · ${E(d.ip)} · v${E(d.client_version)}${d.update ? ' · update available' : ''}</div></span><span class="d">${d.online ? 'online' : E(ago(d.last_seen))}</span></div>`).join('')}</div><div class="row d">Key expiry is off by choice · devices are managed in the Tailscale console</div>` : empty((INV.ts_api || {}).error || 'Not collected yet'), 'Tailscale', ME.links.tailscale)}
   ${card('Who can reach what', `<div class="tw scrollbox"><table><tr><th>Machine</th><th>Port</th><th>Allowed from</th></tr>${Object.entries(reach).flatMap(([m, r]) => r.error ? [`<tr><td>${E(guestName(m))}</td><td colspan="2" class="mut sm">${E(r.error)}</td></tr>`] : (r.rules || []).map(x => `<tr><td>${E(guestName(m))}</td><td class="mono">${E(x.ports.join(', '))}</td><td>${E(x.from.join(', '))}</td></tr>`)).join('')}</table></div><div class="row d">Everything not listed is blocked by each machine's firewall</div>`)}
  </div>`;
};

PG.logins = async () => {
  const d = await cached('logins', '/api/v1/logins', 15);
  const rows = d.rows || [], v = d.verify || [];
  return `${head('Logins', 'Every sign-in to your *.lab pages through Authelia', jb('End all sessions…', 'end_sessions', {}, 'd', 'Restart Authelia? Every signed-in browser, including this one, has to sign in again.'))}
  ${v.map(x => `<div class="banner"><div class="dot"></div><div class="t"><b>Was this you?</b><div class="d">${E(x.user)} signed in from ${E(x.ip)} · ${E(dt(x.t))}</div></div><button class="btn p" data-act="verify" data-ip="${E(x.ip)}">Yes, it was me</button><button class="btn d" data-act="not-me" data-ip="${E(x.ip)}">No, lock it</button></div>`).join('')}
  ${card(`Sign-in attempts · 30 days (${rows.length})`, rows.length ? `<div class="tw scrollbox"><table><tr><th>Time</th><th>User</th><th>From</th><th>Where</th><th>Step</th><th>Result</th></tr>${rows.map(r => `<tr><td class="mono mut sm">${E(dt(r.t))}</td><td>${E(r.user)}</td><td>${ipb(r.ip)}</td><td class="sm">${r.info ? E(country(r.info.cc) + (r.info.city ? ' · ' + r.info.city : '')) : '<span class="mut">home / Tailscale</span>'}</td><td class="mut">${E(r.step)}</td><td class="${r.failed ? 'rd' : 'ok'}">${r.failed ? 'failed' : 'ok'}</td></tr>`).join('')}</table></div>` : empty('No sign-ins recorded yet'))}`;
};

PG.keys = async () => {
  const ks = ((INV.keys || {}).keys) || [], byFp = {};
  for (const k of ks) (byFp[k.fp] = byFp[k.fp] || {fp: k.fp, type: k.type, comment: k.comment, known_as: k.known_as, where: []}).where.push(k.where);
  const list = Object.values(byFp).sort((a, b) => !!a.known_as - !!b.known_as);
  const secrets = (M.secrets || []).slice().sort((a, b) => b.days - a.days);
  return `${head('SSH keys and secrets', 'Which keys can log in where, and how old your secrets are')}
  ${card(`SSH keys (${list.length})${modeNote('access')}`, list.length ? `<div class="tw"><table><tr><th>Key</th><th>Can log in to</th><th>Status</th><th></th></tr>${list.map(k => `<tr><td><b>${E(k.known_as || k.comment || 'no comment')}</b><div class="mono mut sm">${E(k.type)} ${E(k.fp.slice(0, 22))}…</div></td><td>${E(k.where.map(guestName).join(', '))}</td><td>${k.known_as ? pill('known', 'g') : pill('not named', 'a')}</td><td>${k.known_as ? '' : `<button class="btn s p" data-act="name-key" data-fp="${E(k.fp)}" data-c="${E(k.comment)}">Name it</button> ${k.where.some(w => w !== 'host') ? `<button class="btn s d" data-act="rm-key" data-fp="${E(k.fp)}" data-w="${E(k.where.join(','))}">Remove…</button>` : ''}`}</td></tr>`).join('')}</table></div><div class="row d">Keys on the host itself are removed by hand (/etc/pve/priv/authorized_keys), never from here</div>` : empty('Not collected yet'))}
  ${card(`Secret files (${secrets.length})`, secrets.length ? `<div class="tw"><table><tr><th>File</th><th>Where</th><th>Age</th></tr>${secrets.map(s => `<tr><td class="mono sm">${E(s.file)}</td><td>${E(guestName(s.where))}</td><td class="${s.days > M.secret_max_days ? 'am' : 'mut'}">${s.days} days${s.days > M.secret_max_days ? ' · rotate' : ''}</td></tr>`).join('')}</table></div>` : empty('Not collected yet'))}`;
};

PG.updates = async () => {
  const ev = await cached('ev30', '/api/v1/events?hours=840', 120);
  const waiting = M.guests.filter(g => g.up && g.sec), guided = (INV.policy || {}).guided_updates || [];
  const one = waiting.filter(g => !guided.includes(g.id)).map(g => g.id);
  const imgs = ((INV.trivy || {}).images || []);
  const days = {}; for (const e of ev.rows.filter(e => e.kind === 'AUTOPATCH')) { const d = new Date(e.t * 1000); const k = d.toDateString(); days[k] = days[k] || (e.level === 'bad' ? 'bad' : /skipped/.test(e.msg) ? 'skip' : 'ok'); }
  const cal = []; const t0 = new Date(); t0.setHours(12); for (let i = 27; i >= 0; i--) { const d = new Date(t0 - i * 86400000); cal.push([d.getDate(), days[d.toDateString()] || '', i === 0]); }
  const col = {ok: '#3fb950', bad: '#ff7b72', skip: '#d29922', '': '#21262d'};
  const ap = (INV.autopatch || {}), last = ap.last || {};
  return `${head('Updates', 'Security updates and auto-patch', one.length ? jb(`Patch all waiting (${one.length})`, 'update', {guests: one, scope: 'security'}, 'p') : '')}
  <div class="grid g2"><div>
   ${card('Waiting' + modeNote('updates'), waiting.length || M.host.sec ? waiting.map(g => `<div class="row"><span class="t"><button class="ip" data-s="font-family:inherit" data-go="machine-${E(g.id)}">${E(g.title)}</button><div class="d">${guided.includes(g.id) ? 'guided procedure: never patched in one click' : (g.pkgs || []).slice(0, 4).join(', ')}</div></span>${pill(g.sec + ' security', 'a')}${guided.includes(g.id) ? '' : jb('Patch now', 'update', {guests: [g.id], scope: 'security'}, 's')}</div>`).join('') + (M.host.sec ? `<div class="row"><span class="t">Proxmox host<div class="d">host updates are done by hand, then reboot</div></span>${pill(M.host.sec + ' security', 'a')}</div>` : '') : `<div class="cb ok">Everything is up to date ✓</div>`)}
   ${card('Vulnerabilities in container images · Trivy', imgs.length ? `<div class="tw"><table><tr><th>Image</th><th>Machine</th><th>Critical</th><th>High</th><th>Fix ready</th></tr>${imgs.map(i => `<tr><td class="mono sm">${E(i.image)}</td><td class="mut">${E(i.guest)}</td><td class="${i.critical ? 'rd' : 'mut'}">${i.critical || 0}</td><td class="${i.high ? 'am' : 'mut'}">${i.high || 0}</td><td>${i.fixable ? `<span class="ok">✓ ${i.fixable}</span> <span class="mut sm">newer image fixes it</span>` : '<span class="mut">—</span>'}</td></tr>`).join('')}</table></div>` : empty((INV.trivy || {}).installed === false ? 'Trivy is not installed where the images run' : 'Scanned once a day'))}
  </div><div>
   ${card('Auto-patch · last 4 weeks' + modeNote('autopatch'), `<div class="cb"><div class="cal">${cal.map(([d, s, today]) => `<div data-s="background:${col[s]};color:${s ? '#0d1117' : '#7d8590'};${today ? 'outline:1px solid #f0f6fc' : ''}">${d}</div>`).join('')}</div><div class="mut sm" data-s="margin-top:10px">green = patched and healthy · amber = skipped · red = rolled back · grey = no run</div></div>`)}
   ${card('Last run', last.time ? `<div class="row"><span class="t">${E(dt(last.time))}${last.live ? '' : ' · dry run'}</span></div>${last.skipped ? `<div class="row am">${E(last.skipped)}</div>` : Object.entries(last.guests || {}).map(([g, r]) => `<div class="row"><span class="t">${E(guestName(g))}<div class="d">${r.requested ? `${E(r.installed ?? 0)} of ${E(r.requested)} updates installed` : 'nothing to install'}${r.health ? ' · health ' + E(r.health) : ''}${r.reboot_required ? ' · reboot needed' : ''}</div></span>${r.rolled_back ? pill('rolled back', 'r') : pill('ok', 'g')}</div>`).join('')}` : empty('No run yet') + '')}
   ${card('Rules', `<div class="row"><span class="t">Schedule<div class="d">daily ${E((ap.config || {}).time || '05:30')} · waits for backups (up to ${E((ap.config || {}).wait_for_backup_minutes || 60)} min)</div></span></div><div class="row"><span class="t">Order<div class="d">${E(((ap.config || {}).guests || []).join(' → '))}</div></span></div><div class="row"><span class="t">Safety<div class="d">snapshot first · health check · roll back if worse · keep 2 snapshots</div></span></div><div class="cb">${jb('Run auto-patch now', 'autopatch_now', {})}</div>`)}
  </div></div>`;
};

PG.backups = async () => {
  const b = M.backups, ig = INV.guests || {}, nob = (INV.policy || {}).no_backup || [];
  const ev = await cached('ev30', '/api/v1/events?hours=840', 120);
  const drills = ev.rows.filter(e => e.kind === 'ACTION' && /^drill/.test(e.msg));
  const lastDrill = drills[0], lastReal = drills.find(e => / → done$/.test(e.msg));          // a dry-run drill is not a real restore test
  const dd = lastReal ? Math.floor((now() - lastReal.t) / 86400) : null;
  const opts = M.guests.filter(g => !nob.includes(g.id) && g.up).map(g => `<option value="${E(g.id)}">${E(g.title)}</option>`).join('');
  return `${head('Backups', '3-2-1: PBS on site, encrypted copy in Backblaze B2, verified nightly')}
  <div class="grid g5" data-s="margin-bottom:14px">
   <div class="k"><div class="l">PBS nightly</div><div class="v ${b.ok ? 'ok' : 'rd'}" data-s="font-size:20px">${b.ok ? 'OK' : 'FAILED'}</div><div class="s">${(() => { const o = oldestGuestBackup(); return o ? (o.t ? 'oldest guest ' + E(ago(o.t)) : E(o.title) + ' has none') : E(ago(b.last_ts)); })()}</div></div>
   <div class="k"><div class="l">Backblaze B2 · encrypted</div><div class="v ${M.checklist[4] && M.checklist[4].ok ? 'ok' : 'am'}" data-s="font-size:20px">${M.checklist[4] && M.checklist[4].ok ? 'OK' : 'OLD'}</div><div class="s">${E(ago(b.offsite_ts))}</div></div>
   <div class="k"><div class="l">Verify</div><div class="v ${b.verify_bad ? 'rd' : ''}">${b.verify_bad ? 'FAILED' : E(b.snapshots ?? '—')}</div><div class="s">${b.verify_bad ? '' : 'snapshots verified OK'}</div></div>
   <div class="k"><div class="l">Streak</div><div class="v">${E(b.streak)}<small> nights</small></div></div></div>
  <div class="grid g2">
   ${card('Restore drill' + modeNote('drill'), `<div class="cb" data-s="display:flex;gap:24px;align-items:center;flex-wrap:wrap"><div><div data-s="font-size:40px;font-weight:700;line-height:1" class="${dd == null || dd > 30 ? 'am' : ''}">${dd == null ? '—' : dd}<small class="mut" data-s="font-size:14px"> days</small></div><div class="mut">since a real restore test</div></div><div data-s="flex:1;font-size:13px;min-width:200px">${lastDrill ? E(lastDrill.msg) + '<br>' : ''}<span class="mut">Restores the newest backup to a throwaway copy (ID 990 or 999), checks it boots, then deletes it. Your real machines are not touched.</span></div></div><div class="cb" data-s="display:flex;gap:8px;border-top:1px solid var(--line)"><select class="in" id="drillg" aria-label="Machine to test">${opts}</select><button class="btn p" data-act="drill">Run drill</button></div>`)}
   ${card('By machine', M.guests.map(g => { const bk = (ig[g.id] || {}).backups || []; const l = bk[bk.length - 1]; return `<div class="row"><span class="t">${E(g.title)}<div class="d">${nob.includes(g.id) ? 'the backup server itself' : l ? 'last ' + E(ago(l.time)) + ' · ' + E(fmtBytes(l.size)) + ' · ' + bk.length + ' kept' : 'no backups found'}</div></span>${nob.includes(g.id) ? '' : jb('Back up now', 'backup', {guest: g.id}, 's')}</div>`; }).join(''))}
  </div>`;
};

PG.changes = async () => {
  const ch = ((INV.integrity || {}).changes) || [], sel = ch.find(c => c.key === CACHE._ck) || ch[0];
  const where = k => { const [w, ...p] = k.split(':'); return [guestName(w), p.join(':')]; };
  let diff = '';
  if (sel) {
    const d = sel.diff || {};
    diff = d.lines ? `<div class="diff">${d.lines.map(l => `<div class="${l.startsWith('@@') ? 'h' : l.startsWith('+') ? 'p' : l.startsWith('-') ? 'm' : ''}">${E(l)}</div>`).join('') || '<div class="h">(only whitespace changed)</div>'}</div>` : empty(d.hidden || 'No line-by-line view for this file');
  }
  return `${head('Change detection', `${(INV.integrity || {}).count || 0} watched files · changes since you last approved`, ch.length > 1 ? jb('Approve all', 'accept_change', {key: 'ALL'}, '', 'Approve every change listed? Only do this if you made all of them.') : '')}
  ${!ch.length ? '<div class="banner ok"><div class="dot"></div><div class="t"><b>No unexpected changes.</b> <span class="d">Every watched file matches what you approved.</span></div></div>' : `<div class="grid g37">
   ${card(`Waiting for review · ${ch.length}`, ch.map(c => { const [w, p] = where(c.key); return `<button class="row ${sel && c.key === sel.key ? 'sel' : ''}" data-act="pick-change" data-k="${E(c.key)}"><span class="t mono sm" data-s="overflow-wrap:anywhere">${E(p)}<div class="d">${E(w)} · ${E(c.what)} · ${E(ago(c.since))}</div></span></button>`; }).join(''))}
   ${card(E(where(sel.key)[1].split('/').pop()) + (sel.diff && sel.diff.lines ? ` · <span class="ok">+${sel.diff.added}</span> <span class="rd">−${sel.diff.removed}</span>` : ''), diff + `<div class="cb" data-s="display:flex;gap:8px;border-top:1px solid var(--line);flex-wrap:wrap">${jb('Approve change', 'accept_change', {key: sel.key}, 'p')}<button class="btn d" data-go="fixes" data-fix="change">This wasn't me</button><span class="mut sm" data-s="margin-left:auto;align-self:center">Approving makes this the new normal</span></div>`)}
  </div>`}`;
};

PG.tripwires = async () => {
  const t = M.tripwires || {}, hits = t.hits || [], dep = (INV.tripwires || {});
  return `${head('Tripwires', 'Traps nothing legitimate ever touches', jb('Re-deploy decoys', 'tripwires', {}))}
  <div class="banner ${hits.length ? 'bad' : 'ok'}"><div class="dot"></div><div class="t"><b>${hits.length ? hits.length + ' trap(s) touched' : 'No traps touched.'}</b> <span class="d">${(t.listening || []).length} honeypot ports listening · 1 fake account · decoy files on ${Object.keys(dep.deployed || dep || {}).length || 'all'} machines</span></div></div>
  <div class="grid g2e">
   ${card('Traps', (t.listening || []).map(p => `<div class="row"><span class="ok">●</span><span class="t">Honeypot port ${E(p)}<div class="d">fake ${E({2222: 'SSH', 3389: 'Remote Desktop', 5900: 'VNC', 6379: 'Redis', 9200: 'Elasticsearch', 27017: 'MongoDB'}[p] || 'service')} on VM 100</div></span>${pill('listening', 'g')}</div>`).join('') + `<div class="row"><span class="ok">●</span><span class="t">Fake account ${E(t.honey_user)}<div class="d">any login attempt with it = alarm</div></span>${pill('armed', 'g')}</div><div class="row"><span class="ok">●</span><span class="t">Decoy file old-passwords.txt<div class="d">on the host and every guest</div></span>${pill('armed', 'g')}</div>`)}
   ${card('Hits', hits.length ? hits.map(h => `<div class="row"><span class="rd">●</span><span class="t">${E({port: 'Honeypot port', file: 'Decoy file', account: 'Fake account'}[h.kind] || h.kind)} ${E(h.port || h.host || '')}<div class="d">${E(dt(h.t))}</div></span>${ipb(h.ip)}</div>`).join('') : empty('None. If one fires you get a critical push and it shows here with the source.'))}
  </div>`;
};

/* guided fixes: each step is a real check or action (or a copyable command when it must be done by hand) */
const FIXES = [
  {id: 'authelia', t: 'Authelia (sign-in) is down', steps: [
    {k: 'check', t: 'Check Authelia answers', d: 'Runs the app health checks now', job: ['health_now', {}], show: 'Authelia'},
    {k: 'logs', t: 'Read its last log lines', d: 'From Loki, last 6 hours', app: 'authelia'},
    {k: 'manual', t: 'If the logs say the secrets folder is unreadable', d: 'Fix the owner only on the folder itself (never recursive)', cmd: 'pct exec 106 -- chown authelia:authelia /etc/authelia/secrets', where: 'Proxmox host'},
    {k: 'job', t: 'Restart Authelia', d: 'Restarts the service on edge (106) and waits for it', job: ['svc_restart', {svc: 'authelia'}]},
    {k: 'check', t: 'Check sign-in works again', d: 'Runs the app health checks', job: ['health_now', {}], show: 'Authelia'}]},
  {id: 'traefik', t: 'Pages do not load (Traefik)', steps: [
    {k: 'check', t: 'Check the gate answers', d: 'Runs the app health checks', job: ['health_now', {}], show: 'Traefik gate'},
    {k: 'logs', t: 'Read Traefik log lines', d: 'From Loki', app: 'traefik'},
    {k: 'job', t: 'Restart Traefik', d: 'On edge (106)', job: ['svc_restart', {svc: 'traefik'}]},
    {k: 'check', t: 'Check again', d: '', job: ['health_now', {}], show: 'Traefik gate'}]},
  {id: 'firewall', t: 'A guest firewall is off', steps: [
    {k: 'go', t: 'See which machine', d: 'Machines with the firewall off are red', go: 'machines'},
    {k: 'job', t: 'VM 100: restart its firewall', d: 'Reloads vm100-firewall', job: ['svc_restart', {svc: 'vm100-firewall'}]},
    {k: 'manual', t: 'Any other guest: redeploy from the host', d: 'test → check you can still reach it → keep (auto-reverts if you don\'t)', cmd: '/root/fw-deploy.sh test', where: 'Proxmox host'}]},
  {id: 'dmarc', t: 'Domain: email spoofing protection', steps: [
    {k: 'go', t: 'See the current grade', d: 'Exposure → Domain health', go: 'exposure'},
    {k: 'manual', t: 'Add or change the DMARC record in Cloudflare DNS', d: 'Name _dmarc · type TXT', cmd: 'v=DMARC1; p=reject;', where: 'Cloudflare → DNS'},
    {k: 'manual', t: 'If no server sends mail as your domain, add a strict SPF record', d: 'Name @ · type TXT', cmd: 'v=spf1 -all', where: 'Cloudflare → DNS'},
    {k: 'job', t: 'Check again', d: 'Re-runs the outside checks', job: ['exposure', {}]}]},
  {id: 'backup', t: 'A backup failed', steps: [
    {k: 'logs', t: 'Read the backup log', d: 'vzdump lines from the host', app: 'backup'},
    {k: 'go', t: 'Run a backup of that machine now', d: 'Backups → Back up now', go: 'backups'},
    {k: 'manual', t: 'Check the PBS datastore has space', d: '', cmd: 'proxmox-backup-manager datastore list', where: 'VM 105 (PBS)'}]},
  {id: 'runner', t: 'Runner not connected', steps: [
    {k: 'manual', t: 'Check the runner on the host', d: '', cmd: 'systemctl is-active strawhats-runner; journalctl -u strawhats-runner -n 20 --no-pager', where: 'Proxmox host'},
    {k: 'manual', t: 'Restart it', d: '', cmd: 'systemctl restart strawhats-runner', where: 'Proxmox host'},
    {k: 'logs', t: 'Read runner log lines', d: 'From Loki', app: 'runner'}]},
  {id: 'change', t: 'A config change I did not make', steps: [
    {k: 'go', t: 'Look at exactly what changed', d: 'Change detection shows the lines', go: 'changes'},
    {k: 'go', t: 'Check who signed in recently', d: 'Logins page', go: 'logins'},
    {k: 'go', t: 'Check the audit log for actions', d: '', go: 'audit'},
    {k: 'manual', t: 'If it was not you: roll that machine back to its last good snapshot', d: 'Machine page → Snapshots → Roll back (needs a fresh code)', cmd: '', where: ''},
    {k: 'job', t: 'End every sign-in session', d: 'Restarts Authelia: everyone signs in again', job: ['end_sessions', {}]}]},
];
const FIXSTATE = {};
PG.fixes = async () => {
  const sel = FIXES.find(f => f.id === CACHE._fix) || FIXES[0], st = FIXSTATE[sel.id] || {};
  const step = (s, i) => {
    const r = st[i];
    let act = '';
    if (s.k === 'check' || s.k === 'job') act = `<button class="btn s ${s.k === 'job' ? 'p' : ''}" data-act="fixstep" data-fix="${sel.id}" data-i="${i}">${s.k === 'check' ? 'Check' : 'Run'}</button>`;
    if (s.k === 'logs') act = `<button class="btn s" data-act="fixstep" data-fix="${sel.id}" data-i="${i}">Show</button>`;
    if (s.k === 'go') act = `<button class="btn s" data-go="${s.go}">Open</button>`;
    if (s.k === 'manual' && s.cmd) act = `<button class="btn s" data-act="copy" data-text="${E(s.cmd)}">Copy</button> <button class="btn s" data-act="fixdone" data-fix="${sel.id}" data-i="${i}">Done</button>`;
    return `<div class="row" data-s="align-items:flex-start"><span class="num ${r ? (r.ok ? 'done' : 'bad') : ''}">${r ? (r.ok ? '✓' : '✕') : i + 1}</span><div class="t"><b>${E(s.t)}</b><div class="d">${E(s.d)}</div>${s.k === 'manual' && s.cmd ? `<div class="mono sm" data-s="margin-top:4px">${s.where ? '<span class="mut">' + E(s.where) + ':</span> ' : ''}${E(s.cmd)}</div>` : ''}${r && r.msg ? `<div class="sm ${r.ok ? 'ok' : 'rd'}" data-s="margin-top:4px;white-space:pre-wrap">${E(r.msg)}</div>` : ''}</div>${act}</div>`;
  };
  return `${head('Guided fixes', 'Step by step, with a button per step. Each step checks it worked.')}
  <div class="grid g37">${card('Problems', FIXES.map(f => `<button class="row ${f.id === sel.id ? 'sel' : ''}" data-act="pick-fix" data-id="${f.id}"><span class="t">${E(f.t)}</span><span class="mut">›</span></button>`).join(''))}
  ${card(E(sel.t), sel.steps.map(step).join(''))}</div>`;
};

PG.jobs = async () => {
  const running = JOBS.filter(j => ['queued', 'sent', 'running'].includes(j.status));
  const done = JOBS.filter(j => !['queued', 'sent', 'running'].includes(j.status));
  const row = j => `<tr class="cl" data-act="job-log" data-id="${E(j.id)}"><td class="mono mut sm">${E(hm(j.created))}</td><td>${E(jobLabel(j))}${j.dry ? ' ' + pill('dry run') : ''}</td><td class="${{done: 'ok', failed: 'rd', rejected: 'rd'}[j.status] || 'am'}">${E(j.status)}${j.result && j.result.error ? `<div class="sm rd">${E(j.result.error)}</div>` : ''}</td><td class="mut sm">${E((j.result || {}).approval || '')}</td></tr>`;
  return `${head('Jobs', 'Everything you asked the server to do · click one for its log')}
  ${card(`Running (${running.length})`, running.length ? `<div class="tw"><table>${running.map(row).join('')}</table></div>` : empty('Nothing running'))}
  ${card(`Finished (${done.length})`, done.length ? `<div class="tw"><table><tr><th>Time</th><th>Job</th><th>Result</th><th>Approved by</th></tr>${done.map(row).join('')}</table></div>` : empty('No jobs since the page started'))}`;
};

PG.audit = async () => {
  const d = CACHE._audit || await get('/api/v1/audit'); CACHE._audit = d;
  const qv = (CACHE._aq || '').toLowerCase(), rows = d.rows.filter(r => !qv || JSON.stringify(r).toLowerCase().includes(qv));
  return `${head('Audit log', 'Every action, who asked, from where and how it was approved', '<button class="btn" data-act="copy-csv">Copy as CSV</button>')}
  ${card(`Log (${rows.length})`, `<div class="filters"><input class="in" id="aq" placeholder="Filter…" value="${E(CACHE._aq || '')}" aria-label="Filter the audit log"></div><div class="tw"><table><tr><th>Time</th><th>What</th><th>Approval</th><th>Who · from</th></tr>${rows.map(r => `<tr><td class="mono mut sm">${E(dt(r.t))}</td><td><b>${E(r.kind)}</b> ${E(r.msg)}</td><td class="${/DENIED|REJECTED/.test(r.kind) ? 'rd' : ''}">${E(r.approval || '')}</td><td class="mut sm">${E([r.who, r.src].filter(Boolean).join(' · '))}</td></tr>`).join('')}</table></div>${d.rows.length >= 100 ? '<div class="cb"><button class="btn" data-act="audit-more">Older entries</button></div>' : ''}`)}`;
};

PG.report = async () => {
  const r = await get('/api/v1/report'), wk = r.weeks.map(v => v ?? 0), mx = Math.max(100, ...wk);
  return `${head('Reports', 'This week at a glance', '<a class="btn" href="/report" target="_blank" rel="noopener">Printable report ↗</a>')}
  ${card('Last 7 days', `<div class="cb"><div class="grid g5">${[['Score now', M.score], ['Attacks stopped', r.attacks], ['Failed sign-ins', r.failed], ['Actions completed', r.actions], ['Backups', M.backups.streak >= 7 ? '7/7' : M.backups.streak + '/7']].map(([l, v]) => `<div><div class="mut sm">${l}</div><div data-s="font-size:28px;font-weight:700">${E(v)}</div></div>`).join('')}</div></div>`)}
  <div class="grid g2">${card('Score · last 8 weeks', `<div class="cb" data-s="display:flex;align-items:flex-end;gap:10px;height:170px">${wk.map((v, i) => `<div data-s="flex:1;text-align:center"><div class="mut sm">${r.weeks[i] ?? '—'}</div><div data-s="height:${v / mx * 130}px;background:${i === 7 ? '#f0f6fc' : '#30363d'};border-radius:3px"></div></div>`).join('')}</div>`)}
  ${card('Checklist', M.checklist.map(c => `<div class="row"><span class="${c.ok ? 'ok' : 'mut'}">${c.ok ? '✓' : '○'}</span><div class="t">${E(c.name)}<div class="d">${E(c.ok ? c.why : c.how)}</div></div><span class="d">${c.ok ? '+' : '0/'}${c.points}</span></div>`).join(''))}</div>
  ${card('Worth knowing this week', r.events.length ? r.events.map(e => `<div class="row"><span class="${e.level === 'bad' ? 'rd' : 'am'}">●</span><span class="t">${E(e.msg)}</span><span class="d">${E(dt(e.t))}</span></div>`).join('') : empty('Nothing bad happened ✓'))}`;
};

PG.prefs = async () => {
  const p = ME.prefs || {}, c = INV.connections || {};
  const cats = [['attacks', 'Attack bursts (10+ in a check)'], ['logins', 'New sign-in address · was this you?'], ['tripwires', 'Tripwire touched (always on)'], ['backups', 'Backup problems'], ['autopatch', 'Auto-patch results'], ['changes', 'Config changes'], ['devices', 'New devices (LAN and Tailscale)'], ['health', 'An app went down'], ['actions', 'Results of your actions'], ['morning', 'Morning summary at 07:30'], ['weekly', 'Weekly report (Monday)']];
  const lock = unlockedNow() ? '' : '<div class="row d">Unlock to change these</div>';
  return `${head('Settings', 'How Security Command behaves')}
  <div class="grid g2e">
   ${card('Unlock', `<div class="row"><span class="t">Stay unlocked for<div class="d">one code, then no codes until it runs out · held by the host, not the browser</div></span>${pill(ME.unlock_minutes + ' min')}</div><div class="row"><span class="t">Always ask for a fresh code<div class="d">reboot or shut down, roll back or delete snapshots, remove SSH keys, end all sessions</div></span>${pill('always', 'g')}</div><div class="row"><span class="t">Wrong codes<div class="d">5 wrong codes lock every action for 30 minutes and push to your phone</div></span></div><div class="row"><span class="t">Ends when<div class="d">the time runs out, you press Lock, the runner restarts, or the browser closes</div></span></div>`)}
   ${card('Notifications · ntfy', lock + cats.map(([k, n]) => `<div class="row"><span class="t">${E(n)}</span>${k === 'tripwires' ? pill('always', 'g') : tog(p[k], k)}</div>`).join('') + `<div class="row"><span class="t">Quiet hours<div class="d">${E(p.quiet_from)}–${E(p.quiet_to)} · critical alerts still come through</div></span>${tog(p.quiet, 'quiet')}</div><div class="row"><span class="t">Maintenance mode<div class="d">mutes alerts and pushes (not tripwires), turns itself off</div></span>${ME.maint_until > now() ? jb('Turn off', 'maint', {minutes: 0}, 's') : jb('1 hour', 'maint', {minutes: 60}, 's')}</div>`)}
   ${card('Connections', [['Cloudflare (read-only)', c.cloudflare], ['Cloudflare block-only token', c.cloudflare_block, 'Block forever'], ['Tailscale (read-only)', c.tailscale], ['AbuseIPDB', c.abuseipdb, 'abuse scores'], ['Have I Been Pwned', c.hibp, 'breach check (paid)'], ['IPMI power reading', c.ipmi, 'power and cost']].map(([n, on, what]) => `<div class="row"><span class="${on ? 'ok' : 'mut'}">●</span><span class="t">${E(n)}<div class="d">${on ? 'connected' : 'not set' + (what ? ' · needed for ' + E(what) : '')}</div></span></div>`).join('') + '<div class="row d">Keys live on the host only (/etc/strawhats-runner, mode 600) and never reach this page</div>')}
   ${card('Modules', Object.entries(INV.modes || {}).map(([k, v]) => `<div class="row"><span class="t mono">${E(k)}</span>${pill(v, v === 'live' ? 'g' : '')}</div>`).join('') + '<div class="row d">Modes change on the host only, by design (/etc/strawhats-runner/config.json)</div>')}
   ${card('About', `<div class="row"><span class="t">Version</span><span class="mono">${E(ME.version)} · runner ${E(INV.version || '—')}</span></div><div class="row"><span class="t">Signed in as</span><span>${E(ME.user)}</span></div><div class="row"><span class="t">Data</span><span class="d">history kept 90 days · SQLite on VM 100</span></div>`)}
  </div>`;
};

/* ---------------------------------------------------------------- navigation */
const NAV = [['overview', 'Overview', 'home'], ['morning', 'While you were asleep', 'sun'], ['Monitor'], ['machines', 'Machines', 'srv'], ['defence', 'Defence', 'sh'], ['exposure', 'Exposure', 'glo'], ['network', 'Network', 'net'], ['logins', 'Logins', 'usr'], ['keys', 'SSH keys', 'key'],
  ['Maintain'], ['updates', 'Updates', 'dl'], ['backups', 'Backups', 'db'], ['changes', 'Change detection', 'dif'], ['tripwires', 'Tripwires', 'trp'], ['fixes', 'Guided fixes', 'wr'], ['Activity'], ['jobs', 'Jobs', 'job'], ['audit', 'Audit log', 'aud'], ['report', 'Reports', 'rep'], ['prefs', 'Settings', 'cog']];
const TITLE = {}; NAV.forEach(n => n[1] && (TITLE[n[0]] = n[1]));
function badges() {
  if (!M) return {};
  const b = {};
  const bad = M.guests.filter(g => g.up && (!g.reviewed || g.state === 'bad')).length; if (bad) b.machines = ['r', bad];
  const sec = M.guests.filter(g => g.up && g.sec).reduce((a, g) => a + g.sec, 0); if (sec) b.updates = ['', sec];
  const ch = ((M.integrity || {}).changes || []).length; if (ch) b.changes = ['', ch];
  if (VERIFY.length) b.logins = ['', VERIFY.length];
  const unk = (M.lan_unknown || []).length; if (unk) b.network = ['r', unk];
  const trips = ((M.tripwires || {}).hits || []).filter(h => M.now - h.t < 86400).length; if (trips) b.tripwires = ['r', trips];
  const ex = (INV && INV.exposure && INV.exposure.ports || []).length; if (ex) b.exposure = ['r', ex];
  const unnamed = new Set((((INV || {}).keys || {}).keys || []).filter(k => !k.known_as).map(k => k.fp)).size; if (unnamed) b.keys = ['', unnamed];
  const run = JOBS.filter(j => ['queued', 'sent', 'running'].includes(j.status)).length; if (run) b.jobs = ['', run];
  return b;
}
function drawNav(cur) {
  const b = badges(), age = M ? M.runner_age : null;
  $('#nav').innerHTML = `<div class="brand"><div class="logo">${ic('sh')}</div>STRAWHATS<span class="mut" data-s="font-weight:400;font-size:12px;margin-left:auto">v${E((ME.version || '').split('.')[0])}</span></div>` +
    NAV.map(n => n.length === 1 ? `<div class="grp">${n[0]}</div>` : `<button class="it ${cur === n[0] ? 'on' : ''}" data-go="${n[0]}"${cur === n[0] ? ' aria-current="page"' : ''}>${ic(n[2])}${n[1]}${b[n[0]] ? `<span class="bd ${b[n[0]][0]}">${E(b[n[0]][1])}</span>` : ''}</button>`).join('') +
    `<div class="foot">runner <span class="${age != null && age < 180 ? 'ok' : 'rd'}">● ${age == null ? 'not connected' : Math.round(age) + 's'}</span> · checks every 5 min</div>`;
  document.title = (TITLE[cur] || 'Security Command') + ' · STRAWHATS';
}
function drawTop() {
  const lv = $('#lvl'), T = ME.threat || {level: 0, name: 'CALM'};
  if (lv) { lv.className = 'lvl l' + T.level; lv.innerHTML = '●<span class="wide"> ' + E((T.name || 'CALM').charAt(0) + (T.name || 'CALM').slice(1).toLowerCase()) + '</span>'; lv.setAttribute('aria-label', 'Threat level ' + (T.name || 'CALM').toLowerCase()); lv.title = (T.reasons || []).join(' · ') || 'nothing unusual'; }
  if (!unlockedNow() && !document.body.classList.contains('locked') && !(location.hash || '').startsWith('#approve-')) { M = null; INV = null; lockScreen(); }
  const b = $('#sess'), left = ME.unlocked_until - now();
  if (left > 0) { b.className = 'sess on'; b.innerHTML = `🔓<span class="wide"> Unlocked ·</span> ${Math.ceil(left / 60)} min <span class="mut">Lock</span>`; }
  else { b.className = 'sess'; b.innerHTML = '🔒<span class="wide"> Locked ·</span> unlock'; }
  const mm = $('#mm'), ml = ME.maint_until - now();
  mm.className = 'mm' + (ml > 0 ? ' on' : ''); mm.textContent = ml > 0 ? `Maintenance · ${Math.ceil(ml / 60)} min` : 'Maintenance off';
  updLabel();
}
function updLabel() { const up = $('#upd'); if (up) up.textContent = LASTREF ? '· updated ' + (now() - LASTREF < 10 ? 'just now' : ago(LASTREF)) : ''; }
let CUR = null, RENDERING = false;
async function route(keepScroll) {
  const h = (location.hash || '#overview').slice(1);
  let key = h, arg;
  if (h.startsWith('machine-')) { key = 'machine'; arg = h.slice(8); }
  if (!PG[key]) key = 'overview';
  CUR = h;
  $('#nav').classList.remove('show');
  if (h.startsWith('approve-')) { document.body.classList.remove('locked'); $('#nav').innerHTML = ''; $('#crumb').innerHTML = '<b>Approve unlock</b>'; $('#view').innerHTML = await approvePage(h.slice(8)); return; }
  if (key === 'lockdown') { document.body.classList.remove('locked'); $('#crumb').innerHTML = '<b>Lockdown</b>'; $('#view').innerHTML = await PG.lockdown(); return; }
  if (!unlockedNow()) { lockScreen(); return; }
  document.body.classList.remove('locked');
  if (!M || !INV) { $('#view').innerHTML = `<div class="loading">${ERR ? 'Waiting for data: ' + E(ERR) : 'Loading…'}</div>`; drawNav(key); return; }
  const title = key === 'machine' ? (arg === 'host' ? 'Proxmox host' : guestName(arg)) : TITLE[key];
  $('#crumb').innerHTML = (key === 'machine' ? `<button data-go="machines">Machines</button> / <b>${E(title)}</b>` : `<b>${E(title)}</b>`) + ' <span class="mut sm" id="upd"></span>'; updLabel();
  drawNav(key === 'machine' ? 'machines' : key);
  const v = $('#view'), st = v.scrollTop, focusId = document.activeElement && document.activeElement.id, caret = focusId && document.activeElement.selectionStart;
  if (RENDERING) return; RENDERING = true;
  try { v.innerHTML = await PG[key](arg); }
  catch (e) { v.innerHTML = `<div class="banner bad"><div class="dot"></div><div class="t"><b>This page could not load</b><div class="d">${E(key)}: ${E(e && (e.message || e.name) || 'unknown error')}</div></div><button class="btn" data-act="reload-page">Try again</button><button class="btn" data-act="hard-reload">Reload app</button></div>`; }
  finally { RENDERING = false; }
  if (keepScroll) v.scrollTop = st; else v.scrollTop = 0;
  if (focusId && $('#' + focusId)) { const el = $('#' + focusId); el.focus(); try { el.setSelectionRange(caret, caret); } catch (e) {} }
}
addEventListener('hashchange', () => route(false));

/* ---------------------------------------------------------------- jobs, codes, unlock */
const DANGER = (t, p) => ['power', 'key_remove', 'end_sessions', 'quarantine', 'passkey_remove', 'playbook_set', 'ext_token'].includes(t) || (t === 'snapshot' && ['rollback', 'delete'].includes(p.action)) || (t === 'lockdown' && !p.on) || (t === 'host_power' && ['shutdown', 'reboot'].includes(p.action));
const READONLY = ['scan_network', 'lynis', 'health_now', 'exposure', 'ip_lookup', 'lock', 'redteam', 'compliance_now', 'hw_refresh'];
const LABEL = {update: 'Install updates', snapshot: 'Snapshot', power: 'Power', backup: 'Back up now', drill: 'Restore drill', scan_network: 'Scan network', known_device: 'Name device', silence: 'Silence alerts', tripwires: 'Deploy decoys', accept_change: 'Approve change', autopatch_now: 'Run auto-patch', health_now: 'Run health checks', maint: 'Maintenance mode', exposure: 'Outside check', ip_lookup: 'Look up IP', block_ip: 'Block IP at Cloudflare', unblock_ip: 'Unblock IP', svc_restart: 'Restart service', end_sessions: 'End all sessions', key_known: 'Name SSH key', key_remove: 'Remove SSH key', unlock: 'Unlock', lock: 'Lock', lynis: 'Lynis scan', passkey_register: 'Add passkey', passkey_remove: 'Remove passkey', lockdown: 'Lockdown', quarantine: 'Quarantine', heal_set: 'Self-healing', baseline_ok: 'Mark as normal', harden: 'Hardening', ssh_keep: 'Keep SSH change', redteam: 'Attack simulation', compliance_now: 'Compliance check', playbook_set: 'Playbook mode', playbook: 'Playbook',
  fan_mode: 'Fan mode', fan_custom: 'Custom fan speed', hw_refresh: 'Read sensors', host_power: 'Host power', ai_power: 'AI VM', ai_auto: 'AI auto-stop',
  ai_explain: 'Explain alert', catchup: 'Catch up backups', mon_up: 'Start monitoring containers', hc: 'Outside watchdog', ext_token: 'Widget/Siri token'};
function jobLabel(j) { const p = j.params || {}; let s = LABEL[j.type] || j.type; if (p.guest) s += ' · ' + guestName(String(p.guest)); if (p.guests) s += ' · ' + p.guests.map(guestName).join(', '); if (p.action) s += ' · ' + p.action; if (p.ip) s += ' · ' + p.ip; if (p.svc) s += ' · ' + p.svc; if (p.key) s += ' · ' + p.key; if (p.minutes != null) s += ' · ' + (p.minutes ? p.minutes + ' min' : 'off'); if (p.on != null) s += p.on ? ' · on' : ' · off'; if (p.name && j.type !== 'snapshot') s += ' · ' + p.name; return s; }
async function waitJob(id, onDone) {
  for (let i = 0; i < 900; i++) {
    await new Promise(r => setTimeout(r, i < 10 ? 1000 : 2500));
    let j; try { j = await get('/api/v1/jobs/' + id); } catch (e) { continue; }
    if (['done', 'failed', 'rejected'].includes(j.status)) { onDone && onDone(j); return j; }
  }
}
function askCode(title, why) {
  return new Promise(resolve => {
    $('#modal').innerHTML = `<div class="ch">${E(title)}</div><div class="cb"><div class="mut sm">${E(why)}</div><form id="cf" autocomplete="off"><div class="code">${Array.from({length: 6}, (_, i) => `<input inputmode="numeric" pattern="[0-9]*" maxlength="1" aria-label="digit ${i + 1}"${i === 0 ? ' autocomplete="one-time-code"' : ''}>`).join('')}</div><div data-s="display:flex;gap:8px;justify-content:flex-end"><button type="button" class="btn" id="cfx">Cancel</button><button class="btn p">Continue</button></div></form><div class="mut sm" data-s="margin-top:10px">From "STRAWHATS control" in your authenticator · checked on the host · each code works once</div></div>`;
    openLayer('#modal');
    const ins = [...document.querySelectorAll('#cf input')]; ins[0].focus();
    ins.forEach((x, i) => {
      x.addEventListener('input', () => { const v = x.value.replace(/\D/g, ''); if (v.length > 1) { v.split('').slice(0, 6 - i).forEach((c, k) => ins[i + k].value = c); ins[Math.min(5, i + v.length - 1)].focus(); } else { x.value = v; if (v && ins[i + 1]) ins[i + 1].focus(); } if (ins.every(y => y.value)) $('#cf').requestSubmit(); });
      x.addEventListener('keydown', e => { if (e.key === 'Backspace' && !x.value && ins[i - 1]) ins[i - 1].focus(); });
    });
    const done = v => { closeLayers(); resolve(v); };
    $('#cfx').addEventListener('click', () => done(null));
    $('#cf').addEventListener('submit', e => { e.preventDefault(); const c = ins.map(x => x.value).join(''); if (!/^\d{6}$/.test(c)) return toast('Enter all 6 digits', 'bad'); done(c); });
    ESC = () => done(null);
  });
}
async function unlock(useCode) {
  let pr = null;
  // 13.0.1: Face ID / Touch ID straight away; the code (and phone approval) stay one tap away if you cancel
  if (!useCode && (ME.passkeys || 0) > 0 && hasWebAuthn()) { try { pr = {passkey: await passkeyAssert()}; } catch (e) { pr = null; } }
  if (!pr) pr = await askProof('Unlock for ' + ((ME.threat || {}).level >= 1 ? 15 : (ME.unlock_minutes || 60)) + ' minutes', 'Checked on the host · dangerous actions still ask every time', {unlock: true});
  if (!pr) return false;
  if (pr.phone) { await loadMe(); await refresh(true); toast('Unlocked from your phone', 'ok'); return true; }
  try {
    const r = await post('/api/v1/unlock', pr);
    toast(pr.passkey ? 'Checking your passkey on the host…' : 'Checking your code on the host…');
    const j = await waitJob(r.id);
    if (j && j.status === 'done') { await loadMe(); await refresh(true); toast(`Unlocked for ${r.minutes || ME.unlock_minutes} minutes`, 'ok'); return true; }
    toast('Not unlocked: ' + ((j && j.result && j.result.error) || 'no answer from the runner'), 'bad'); if (!unlockedNow()) lockScreen(); return false;
  } catch (e) { toast(e.message, 'bad'); return false; }
}
async function lock() { try { await post('/api/v1/lock', {}); } catch (e) {} ME.unlocked_until = 0; drawTop(); toast('Locked'); route(true); }
function confirmBox(text) {
  return new Promise(resolve => {
    $('#modal').innerHTML = `<div class="ch">Are you sure?</div><div class="cb"><div>${E(text)}</div><div data-s="display:flex;gap:8px;justify-content:flex-end;margin-top:16px"><button class="btn" id="cbn">Cancel</button><button class="btn p" id="cby">Yes, go ahead</button></div></div>`;
    openLayer('#modal'); $('#cby').focus();
    const done = v => { closeLayers(); resolve(v); };
    $('#cbn').addEventListener('click', () => done(false)); $('#cby').addEventListener('click', () => done(true)); ESC = () => done(false);
  });
}
async function runJob(type, params, opts = {}) {
  if (opts.confirm && !(await confirmBox(opts.confirm))) return;
  let code, proof = null;
  const high = (ME.threat || {}).level >= 2 && !READONLY.includes(type) && type !== 'lockdown';
  if (DANGER(type, params) || high || opts.fresh) { proof = await askProof(high && !DANGER(type, params) ? 'Threat level HIGH: confirm it is you' : 'Confirm it is you', 'This action always needs a fresh passkey or code.'); if (!proof) return; code = proof.code || 'passkey'; }
  else if (!READONLY.includes(type) && !unlockedNow() && type !== 'lockdown') { if (!(await unlock())) return; }
  const label = jobLabel({type, params});
  if (!READONLY.includes(type) && !proof && !opts.noUndo) {
    const go = await undoWindow(label); if (!go) { toast('Cancelled: ' + label); return; }
  }
  try {
    const r = await post('/api/v1/jobs', {type, params, ...(proof || {})});
    if (!opts.quiet) toast('Started: ' + label);
    loadInv().then(() => CUR === 'jobs' && route(true));
    return await waitJob(r.id, j => {
      const err = j.result && j.result.error;
      if (!opts.quiet || j.status !== 'done') toast(j.status === 'done' ? `Done: ${label}${j.result && j.result.live === false ? ' (dry run: the module is not live)' : ''}` : `${j.status === 'rejected' ? 'Refused' : 'Failed'}: ${label}${err ? ' · ' + err : ''}`, j.status === 'done' ? 'ok' : 'bad', j.id);
      if (err && /locked/.test(err)) { ME.unlocked_until = 0; drawTop(); }
      Object.keys(CACHE).forEach(k => k.startsWith('_') || delete CACHE[k]);
      refresh(true); setTimeout(() => refresh(false), 5000); setTimeout(() => refresh(false), 12000);   // 12.0.2: pick up the runner's quick report
    });
  } catch (e) { toast(e.message, 'bad'); if (e.status === 401) { ME.unlocked_until = 0; drawTop(); } }
}
function undoWindow(label) {
  return new Promise(resolve => {
    const t = document.createElement('div'); t.className = 'toast';
    let n = 5; t.innerHTML = `<span data-s="flex:1">${E(label)} · starting in <b id="un">5</b>s</span><button class="btn s">Undo</button>`;
    $('#toasts').append(t);
    const iv = setInterval(() => { n--; const el = t.querySelector('#un'); if (el) el.textContent = n; if (n <= 0) { clearInterval(iv); t.remove(); resolve(true); } }, 1000);
    t.querySelector('button').addEventListener('click', () => { clearInterval(iv); t.remove(); resolve(false); });
  });
}
async function pageAction(path, body, msg) {
  if (!unlockedNow() && !(await unlock())) return;
  try { await post(path, body); if (msg) toast(msg, 'ok'); await refresh(true); }
  catch (e) { toast(e.message, 'bad'); if (e.status === 401) { ME.unlocked_until = 0; drawTop(); } }
}

/* ---------------------------------------------------------------- layers: drawer, modal, toasts, palette */
let ESC = null;
function openLayer(s) { $('#ov').classList.add('show'); $(s).classList.add('show'); }
function closeLayers() { ['#ov', '#drawer', '#modal'].forEach(s => $(s).classList.remove('show')); $('#nav').classList.remove('show'); ESC = null; }
function toast(msg, cls = '', jobId) {
  const t = document.createElement('div'); t.className = 'toast ' + cls; t.setAttribute('role', 'status');
  t.innerHTML = `<span data-s="flex:1">${E(msg)}</span>${jobId ? `<button class="btn s" data-act="job-log" data-id="${E(jobId)}">Log</button>` : ''}`;
  $('#toasts').append(t); setTimeout(() => t.remove(), cls === 'bad' ? 9000 : 5000);
}
async function ipDrawer(ip) {
  $('#drawer').innerHTML = `<div class="ch"><span class="mono">${E(ip)}</span><button class="x" data-act="close" aria-label="Close">✕</button></div><div class="db"><div class="empty">Loading…</div></div>`;
  openLayer('#drawer');
  let d = await get('/api/v1/ip/' + encodeURIComponent(ip)).catch(e => ({error: e.message}));
  const paint = d => {
    if (d.error) { $('#drawer .db').innerHTML = empty(d.error); return; }
    const i = d.info || {}, ab = i.abuse;
    $('#drawer .db').innerHTML = `<div class="cb"><div data-s="font-size:18px;font-weight:700">${E(d.private ? 'Your own network' : (i.org || 'Looking up…'))}</div><div class="mut">${E(d.private ? 'home LAN or Tailscale' : [i.city, country(i.cc)].filter(Boolean).join(' · '))}</div>
      ${d.private ? '' : ab == null ? `<div class="mut sm" data-s="margin-top:12px">${(INV.connections || {}).abuseipdb ? 'Abuse score: looking up…' : 'No abuse score: add a free AbuseIPDB key on the host'}</div>` : `<div data-s="margin:16px 0 6px;display:flex;justify-content:space-between"><span>Abuse score</span><b class="${ab > 50 ? 'rd' : ab ? 'am' : 'ok'}">${E(ab)} / 100</b></div><div class="bar"><i data-s="width:${Math.min(100, ab)}%;background:${ab > 50 ? 'var(--r)' : 'var(--g)'}"></i></div><div class="mut sm" data-s="margin-top:4px">${ab > 50 ? `Reported ${E(i.reports || 'many')} times by others as an attacker` : 'Not known as an attacker'}${i.tor ? ' · Tor exit node' : ''}</div>`}</div>
      <div class="row"><span class="t">Blocked by Cloudflare</span><b>${d.attacks.length} time${d.attacks.length === 1 ? '' : 's'}</b></div>
      <div class="row"><span class="t">Sign-ins from here</span><b>${d.logins.length}</b></div>
      ${d.attacks.slice(0, 8).map(a => `<div class="row"><span class="mono mut sm">${E(dt(a.t))}</span><span class="t mono sm">${E(a.host)}${E(a.path)}</span><span class="d">${E(a.action)}</span></div>`).join('')}
      ${d.logins.slice(0, 5).map(a => `<div class="row"><span class="mono mut sm">${E(dt(a.t))}</span><span class="t">${E(a.user)} · ${E(a.step)}</span><span class="${a.failed ? 'rd' : 'ok'}">${a.failed ? 'failed' : 'ok'}</span></div>`).join('')}
      <div class="cb" data-s="display:flex;gap:8px;border-top:1px solid var(--line);flex-wrap:wrap">${d.private ? '' : d.blocked ? `<span class="ok">Blocked forever ✓</span>${jb('Unblock', 'unblock_ip', {ip: d.ip}, 's')}` : jb('Block forever at Cloudflare', 'block_ip', {ip: d.ip}, 'p', `Block ${d.ip} at Cloudflare for good? It can't reach any of your public pages after this.`)}${d.safe ? '<span class="mut">marked safe</span>' : `<button class="btn" data-act="safe-ip" data-ip="${E(d.ip)}">Mark as safe</button>`}</div>`;
  };
  paint(d);
  if (!d.error && !d.private && (!d.info || d.info.abuse == null && (INV.connections || {}).abuseipdb)) {
    runJob('ip_lookup', {ip}, {quiet: true}).then(async () => { if ($('#drawer').classList.contains('show')) paint(await get('/api/v1/ip/' + encodeURIComponent(ip))); });
  }
}
async function jobDrawer(id) {
  const j = await get('/api/v1/jobs/' + id).catch(() => null); if (!j) return;
  $('#drawer').innerHTML = `<div class="ch">${E(jobLabel(j))}<button class="x" data-act="close" aria-label="Close">✕</button></div><div class="db"><div class="row"><span class="t">Status</span><b class="${j.status === 'done' ? 'ok' : ['failed', 'rejected'].includes(j.status) ? 'rd' : 'am'}">${E(j.status)}</b></div><div class="row"><span class="t">Approved by</span><span>${E((j.result || {}).approval || '—')}</span></div><pre class="log">${E((j.log || []).join('\n') || 'No log yet')}</pre></div>`;
  openLayer('#drawer');
}
function nameBox(title, label, value) {
  return new Promise(resolve => {
    $('#modal').innerHTML = `<div class="ch">${E(title)}</div><form class="cb" id="nf_"><label class="mut sm" for="nv">${E(label)}</label><input class="in" id="nv" maxlength="40" data-s="width:100%;margin:8px 0 16px" value="${E(value || '')}"><div data-s="display:flex;gap:8px;justify-content:flex-end"><button type="button" class="btn" id="nvx">Cancel</button><button class="btn p">Save</button></div></form>`;
    openLayer('#modal'); $('#nv').focus(); $('#nv').select();
    const done = v => { closeLayers(); resolve(v); };
    $('#nvx').addEventListener('click', () => done(null)); $('#nf_').addEventListener('submit', e => { e.preventDefault(); const v = $('#nv').value.trim().replace(/[^A-Za-z0-9 ._'-]/g, '').slice(0, 40); if (v) done(v); }); ESC = () => done(null);
  });
}
function cmds() {
  const c = Object.keys(TITLE).filter(k => PG[k] && k !== 'lockdown').map(k => ['Go to ' + TITLE[k] + (SECOF[k] && SECOF[k] !== k ? ' · ' + (SECTIONS.find(s => s[0] === SECOF[k]) || [, ''])[1] : ''), 'go:' + k]);
  if (M) for (const g of [{id: 'host', title: 'Proxmox host'}, ...M.guests]) c.push(['Open ' + g.title, 'go:machine-' + g.id]);
  if (M) for (const g of M.guests.filter(g => g.up && g.sec)) c.push([`Patch ${g.title} (${g.sec} security)`, 'job:update:' + JSON.stringify({guests: [g.id], scope: 'security'})]);
  if (M) for (const g of M.guests.filter(g => g.up)) c.push(['Back up ' + g.title + ' now', 'job:backup:' + JSON.stringify({guest: g.id})], ['Snapshot ' + g.title, 'job:snapshot:' + JSON.stringify({guest: g.id, action: 'create', name: 'sc-manual-' + new Date().toISOString().slice(0, 10)})]);
  c.push(['Scan network', 'job:scan_network:{}'], ['Check exposure from outside', 'job:exposure:{}'], ['Run health checks', 'job:health_now:{}'], ['Maintenance mode for 1 hour', 'job:maint:{"minutes":60}'], ['Maintenance mode off', 'job:maint:{"minutes":0}'], ['Start the AI VM', 'job:ai_power:{"action":"start"}'], ['Catch up backups (backup + off-site copy)', 'job:catchup:{"what":"both"}'], ['Lockdown', 'go:lockdown'],
    [unlockedNow() ? 'Lock now' : 'Unlock', unlockedNow() ? 'act:lock' : 'act:unlock'], ['Unknown devices', 'go:network'], ['Printable weekly report', 'act:report']);
  return c;
}
function palette() {
  $('#modal').innerHTML = `<div class="pal"><input id="pq" placeholder="Type a page, machine or action…" aria-label="Command" autocomplete="off"><div id="pl" data-s="max-height:380px;overflow-y:auto"></div></div>`;
  openLayer('#modal');
  const all = cmds(); let sel = 0, list = all;
  const draw = () => { $('#pl').innerHTML = list.slice(0, 10).map((c, i) => `<button class="row ${i === sel ? 'sel' : ''}" data-cmd="${E(c[1])}"><span class="t">${E(c[0])}</span><span class="d">${c[1].startsWith('go') ? 'page' : 'action'}</span></button>`).join('') || empty('No match'); };
  draw(); const q = $('#pq'); q.focus();
  q.addEventListener('input', () => { const w = q.value.toLowerCase().split(/\s+/).filter(Boolean); list = all.filter(c => w.every(x => c[0].toLowerCase().includes(x))); sel = 0; draw(); });
  q.addEventListener('keydown', e => { if (e.key === 'ArrowDown') { sel = Math.min(sel + 1, Math.min(list.length, 10) - 1); draw(); e.preventDefault(); } if (e.key === 'ArrowUp') { sel = Math.max(sel - 1, 0); draw(); e.preventDefault(); } if (e.key === 'Enter' && list[sel]) doCmd(list[sel][1]); });
}
function doCmd(c) {
  closeLayers();
  const [k, a, ...r] = c.split(':');
  if (k === 'go') location.hash = a;
  if (k === 'job') { try { runJob(a, JSON.parse(r.join(':'))); } catch (e) {} }
  if (k === 'act') { if (a === 'lock') lock(); if (a === 'unlock') unlock(); if (a === 'report') window.open('/report', '_blank', 'noopener'); }
}

/* ---------------------------------------------------------------- one event handler for the whole app */
document.addEventListener('click', async e => {
  const g = e.target.closest('[data-go]');
  if (g) { if (g.dataset.fix) CACHE._fix = g.dataset.fix; closeLayers(); if (location.hash === '#' + g.dataset.go) route(false); else location.hash = g.dataset.go; return; }
  const c = e.target.closest('[data-cmd]'); if (c) return doCmd(c.dataset.cmd);
  const a = e.target.closest('[data-act]'); if (!a) return;
  const k = a.dataset.act, d = a.dataset;
  if (k === 'close') closeLayers();
  else if (k === 'nav') { $('#nav').classList.toggle('show'); }
  else if (k === 'palette') palette();
  else if (k === 'sess') unlockedNow() ? lock() : unlock();
  else if (k === 'sess-code') unlock(true);
  else if (k === 'maint') runJob('maint', {minutes: ME.maint_until > now() ? 0 : 60});
  else if (k === 'ip') ipDrawer(d.ip);
  else if (k === 'job') { let p = {}; try { p = JSON.parse(d.params || '{}'); } catch (er) {} runJob(d.type, p, {confirm: d.confirm}); }
  else if (k === 'job-log') jobDrawer(d.id);
  else if (k === 'todo') { $('#drawer').innerHTML = `<div class="ch">Needs you<button class="x" data-act="close" aria-label="Close">✕</button></div><div class="db">${todos().map(t => `<button class="row" data-go="${E(t[3])}"><span class="${t[0] === 'bad' ? 'rd' : 'am'}">●</span><span class="t">${E(t[1])}</span><span class="btn s">${E(t[2])}</span></button>`).join('')}</div>`; openLayer('#drawer'); }
  else if (k === 'review') pageAction('/api/v1/review', {guest: d.guest}, 'Reviewed: its ports are now the expected list');
  else if (k === 'ack') pageAction('/api/v1/ack', {key: d.key, ack: d.on === '1'}, d.on === '1' ? 'Acknowledged' : 'Un-acknowledged');
  else if (k === 'verify') pageAction('/api/v1/verify', {ip: d.ip}, 'Thanks: marked as you');
  else if (k === 'not-me') { if (await confirmBox(`Block ${d.ip} at Cloudflare and end every sign-in session? You will need to sign in again.`)) { await runJob('block_ip', {ip: d.ip}, {noUndo: true}); await runJob('end_sessions', {}, {noUndo: true}); } }
  else if (k === 'safe-ip') pageAction('/api/v1/safe-ip', {ip: d.ip}, 'Marked as safe');
  else if (k === 'pref') { const v = !a.classList.contains('on'); await pageAction('/api/v1/prefs', {[d.k]: v}, 'Saved'); await loadMe(); route(true); }
  else if (k === 'morning-read') { await post('/api/v1/morning/read', {}).catch(() => {}); route(true); }
  else if (k === 'range') { CACHE._dh = +d.h; route(true); }
  else if (k === 'pick-change') { CACHE._ck = d.k; route(true); }
  else if (k === 'pick-fix') { CACHE._fix = d.id; route(true); }
  else if (k === 'name-device') { const n = await nameBox('Name this device', 'A name you will recognise (it is pinned to this MAC address)', d.label); if (n) runJob('known_device', {mac: d.mac, name: n}); }
  else if (k === 'name-key') { const n = await nameBox('Name this SSH key', 'Who or what uses it, e.g. admin@desktop', d.c); if (n) runJob('key_known', {fp: d.fp, name: n}); }
  else if (k === 'rm-key') { const ws = d.w.split(',').filter(w => w !== 'host'); $('#drawer').innerHTML = `<div class="ch">Remove SSH key<button class="x" data-act="close" aria-label="Close">✕</button></div><div class="db"><div class="cb mut sm">Only remove a key you don't recognise. If it's yours, use <b>Name it</b> instead. Removing needs a fresh code, and the old file is kept as authorized_keys.sc-bak on that machine.</div><div class="cb mono sm">${E(d.fp)}</div>${ws.map(w => `<div class="row"><span class="t">${E(guestName(w))}</span>${jb('Remove from here', 'key_remove', {fp: d.fp, guest: w}, 's d', `Remove this key from ${guestName(w)}? Anyone using it can no longer log in there.`)}</div>`).join('')}${d.w.includes('host') ? '<div class="row d">On the Proxmox host: remove it by hand from /etc/pve/priv/authorized_keys</div>' : ''}</div>`; openLayer('#drawer'); }
  else if (k === 'drill') runJob('drill', {guest: $('#drillg').value}, {confirm: 'Restore the newest backup of this machine to a throwaway copy, check it boots, then delete it?'});
  else if (k === 'copy') { try { await navigator.clipboard.writeText(d.text); toast('Copied', 'ok'); } catch (er) { toast('Copy failed: select and copy it by hand', 'bad'); } }
  else if (k === 'fixdone') { const st = FIXSTATE[d.fix] = FIXSTATE[d.fix] || {}; st[d.i] = {ok: true, msg: 'marked done'}; route(true); }
  else if (k === 'fixstep') fixStep(d.fix, +d.i);
  else if (k === 'audit-more') { const rows = CACHE._audit.rows; const more = await get('/api/v1/audit?before=' + rows[rows.length - 1].t); CACHE._audit = {rows: rows.concat(more.rows)}; route(true); }
  else if (k === 'copy-csv') { const rows = (CACHE._audit || {rows: []}).rows; const csv = 'time,kind,message,approval,who,from\n' + rows.map(r => [new Date(r.t * 1000).toISOString(), r.kind, r.msg, r.approval, r.who, r.src].map(x => '"' + String(x ?? '').replace(/"/g, '""') + '"').join(',')).join('\n'); try { await navigator.clipboard.writeText(csv); toast('Copied ' + rows.length + ' rows as CSV', 'ok'); } catch (er) { toast('Copy failed', 'bad'); } }
});
async function fixStep(id, i) {
  const f = FIXES.find(x => x.id === id), s = f.steps[i], st = FIXSTATE[id] = FIXSTATE[id] || {};
  if (s.k === 'logs') {
    try { const r = await get('/api/v1/logs?app=' + encodeURIComponent(s.app)); st[i] = {ok: true, msg: r.lines.slice(0, 12).map(([t, l]) => hm(t) + '  ' + l).join('\n') || 'no lines in the last 6 hours'}; }
    catch (e) { st[i] = {ok: false, msg: e.message}; }
    return route(true);
  }
  const j = await runJob(s.job[0], s.job[1], {noUndo: s.k === 'check', quiet: s.k === 'check'});
  if (!j) return;
  if (s.show && j.status === 'done') { const c = ((j.result || {}).checks || []).find(x => x.name === s.show); st[i] = {ok: !!(c && c.ok), msg: c ? `${c.name}: HTTP ${c.code} · ${c.ok ? 'answering' : 'NOT answering'}` : 'check not found'}; }
  else st[i] = {ok: j.status === 'done', msg: j.status === 'done' ? ((j.result || {}).state ? 'now ' + j.result.state : 'done') : ((j.result || {}).error || j.status)};
  route(true);
}
document.addEventListener('input', e => {
  if (e.target.id === 'nq') { CACHE._nq = e.target.value; route(true); }
  if (e.target.id === 'aq') { CACHE._aq = e.target.value; route(true); }
});
document.addEventListener('change', e => { if (e.target.id === 'nf') { CACHE._nf = e.target.value; route(true); } });
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); palette(); }
  if (e.key === 'Escape') { if (ESC) ESC(); else closeLayers(); }
});

/* ================================================================ v12 · passkeys, lock screen, phone approval, self-defence pages */
const b64uToBuf = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); const b = atob(s + '='.repeat((4 - s.length % 4) % 4)); return Uint8Array.from(b, c => c.charCodeAt(0)).buffer; };
const bufToB64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const hasWebAuthn = () => !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext);

async function passkeyAssert() {
  const o = await get('/api/v1/passkey/options');
  const cred = await navigator.credentials.get({publicKey: {challenge: b64uToBuf(o.challenge), rpId: o.rp_id || location.hostname, timeout: 60000, userVerification: 'required',
    allowCredentials: (o.ids || []).map(id => ({type: 'public-key', id: b64uToBuf(id)}))}});
  if (!cred) throw new Error('cancelled');
  const r = cred.response;
  return {id: bufToB64u(cred.rawId), ad: bufToB64u(r.authenticatorData), cd: bufToB64u(r.clientDataJSON), sig: bufToB64u(r.signature), challenge: o.challenge};
}
async function passkeyRegister(name) {
  const o = await get('/api/v1/passkey/options');
  const userId = new Uint8Array(16); crypto.getRandomValues(userId);
  const cred = await navigator.credentials.create({publicKey: {challenge: b64uToBuf(o.challenge), rp: {id: o.rp_id || location.hostname, name: 'STRAWHATS Security Command'},
    user: {id: userId, name: o.user || 'admin', displayName: 'STRAWHATS ' + (o.user || 'admin')}, pubKeyCredParams: [{type: 'public-key', alg: -7}, {type: 'public-key', alg: -257}],
    authenticatorSelection: {residentKey: 'preferred', userVerification: 'required'}, attestation: 'none', timeout: 90000,
    excludeCredentials: (o.ids || []).map(id => ({type: 'public-key', id: b64uToBuf(id)}))}});
  return {name, att: bufToB64u(cred.response.attestationObject), cd: bufToB64u(cred.response.clientDataJSON), challenge: o.challenge};
}

/* ask for proof: passkey first (if you have one), "Use code instead", and for unlocking "Approve on my phone" */
function askProof(title, why, opts = {}) {
  return new Promise(resolve => {
    let done_ = false;
    const done = v => { if (done_) return; done_ = true; clearInterval(PHONE_IV); closeLayers(); if (!unlockedNow() && !v && opts.unlock) lockScreen(); resolve(v); };
    const pk = (ME.passkeys || 0) > 0 && hasWebAuthn();
    const showCode = async () => { const c = await askCode(title, 'Code from "STRAWHATS control" in your authenticator'); done_ = false; done(c ? {code: c} : null); };
    if (!pk && !opts.unlock) return showCode();
    $('#modal').innerHTML = `<div class="ch">${E(title)}</div><div class="cb" data-s="text-align:center">
      ${pk ? `<div class="fid">◉</div><div data-s="font-weight:600;font-size:16px;margin-top:10px">Use your passkey</div><div class="mut sm" data-s="margin:6px 0 16px">Touch ID on a Mac · on Windows your computer shows a code to scan with your iPhone</div><button class="btn p big" id="pkgo">Unlock with passkey</button>` :
      `<div class="mut sm" data-s="margin-bottom:12px">No passkey yet: add one in Settings after unlocking.</div><button class="btn p big" id="pkcode2">Enter code</button>`}
      <div data-s="margin-top:14px;display:flex;gap:16px;justify-content:center;flex-wrap:wrap">${pk ? '<button class="lnk" id="pkcode">Use code instead</button>' : ''}${opts.unlock && (ME.passkeys || 0) > 0 ? '<button class="lnk" id="pkphone">Approve on my phone</button>' : ''}</div>
      <div class="mut sm" data-s="margin-top:16px;border-top:1px solid var(--line);padding-top:12px">${E(why)}</div></div>`;
    openLayer('#modal');
    ESC = () => done(null);
    const go = $('#pkgo');
    if (go) go.addEventListener('click', async () => { go.disabled = true; go.textContent = 'Waiting for your passkey…';
      try { done({passkey: await passkeyAssert()}); } catch (e) { go.disabled = false; go.textContent = 'Unlock with passkey'; toast(/cancel|abort|NotAllowed/i.test(e.name + e.message) ? 'Passkey cancelled' : e.message, 'bad'); } });
    ($('#pkcode') || $('#pkcode2')) && ($('#pkcode') || $('#pkcode2')).addEventListener('click', () => { done_ = true; closeLayers(); showCode(); });
    $('#pkphone') && $('#pkphone').addEventListener('click', () => phoneFlow(done));
  });
}
let PHONE_IV = null;
async function phoneFlow(done) {
  let r; try { r = await post('/api/v1/approve/start', {}); } catch (e) { return toast(e.message, 'bad'); }
  const url = location.origin + location.pathname + '#approve-' + r.token;
  $('#modal').innerHTML = `<div class="ch">Approve on my phone</div><div class="cb" data-s="text-align:center"><div class="qrbox">${window.QRSVG ? window.QRSVG(url, 200) : ''}</div>
    <div data-s="font-weight:600;margin-top:12px">Scan with your iPhone camera</div><div class="mut sm" data-s="margin-top:4px">Opens Security Command on your phone (over Tailscale) · works for 2 minutes · one use</div>
    <div class="mut sm" id="phst" data-s="margin-top:14px">Waiting for your phone…</div><div data-s="margin-top:12px"><button class="btn" id="phx">Cancel</button></div></div>`;
  $('#phx').addEventListener('click', () => done(null));
  const t0 = Date.now();
  PHONE_IV = setInterval(async () => {
    if (Date.now() - t0 > 125000) { clearInterval(PHONE_IV); $('#phst').textContent = 'Expired: try again'; return; }
    try { const s = await get('/api/v1/approve/' + r.token + '/status');
      if (s.state === 'approved') { clearInterval(PHONE_IV); done({phone: true}); }
      if (s.state === 'denied' || s.state === 'failed') { clearInterval(PHONE_IV); $('#phst').textContent = s.state === 'denied' ? 'Denied on your phone' : 'Passkey refused on the host'; }
    } catch (e) {}
  }, 1500);
}
async function approvePage(tok) {
  let a; try { a = await get('/api/v1/approve/' + encodeURIComponent(tok)); } catch (e) { return `<div class="phonecard"><h1>Request not found</h1><div class="sub">${E(e.message)}</div></div>`; }
  if (a.expired || a.state !== 'pending') return `<div class="phonecard"><h1>${a.state === 'approved' ? 'Approved ✓' : 'This request has expired'}</h1><div class="sub">You can close this page.</div></div>`;
  return `<div class="phonecard"><div class="mut sm">Security Command</div><h1 data-s="margin-top:14px">Unlock this computer?</h1><div class="sub">${E(a.ua.replace(/Mozilla\/5.0 /, '').slice(0, 80))}<br>${E(a.ip)} · asked ${E(ago(a.t))}</div>
    <div class="fid" data-s="margin:26px auto">◉</div><button class="btn p big" data-s="width:100%" data-act="approve-yes" data-tok="${E(tok)}">Approve with Face ID</button>
    <button class="btn" data-s="width:100%;margin-top:8px" data-act="approve-no" data-tok="${E(tok)}">Not me: deny</button><div class="mut sm" data-s="margin-top:14px;text-align:center">If you didn't ask for this, press Not me and you get a push.</div></div>`;
}

/* lock screen: nothing readable behind it, and the server sends no data while locked */
function lockScreen() {
  document.body.classList.add('locked'); M = null; INV = null;
  $('#nav').innerHTML = '<div class="brand"><div class="logo">' + ic('sh') + '</div>STRAWHATS</div>' + Array.from({length: 14}, () => '<div class="skel"></div>').join('');
  $('#crumb').innerHTML = '<b>Locked</b>';
  $('#view').innerHTML = `<div class="skelpage">${Array.from({length: 9}, (_, i) => `<div class="skel b${i % 3}"></div>`).join('')}</div>
    <div class="lockcard"><div class="logo big">${ic('sh')}</div><h1>Security Command is locked</h1><div class="sub">${ME.lockdown ? '<b class="rd">LOCKDOWN is on.</b> ' : ''}Threat level <b class="${['ok', 'am', 'rd', 'rd'][(ME.threat || {}).level || 0]}">${E((ME.threat || {}).name || 'CALM')}</b></div>
    <button class="btn p big" data-act="sess">${(ME.passkeys || 0) > 0 && hasWebAuthn() ? 'Unlock with passkey' : 'Unlock'}</button>
    ${(ME.passkeys || 0) > 0 && hasWebAuthn() ? '<div data-s="margin-top:10px"><button class="lnk" data-act="sess-code">Use a code instead</button></div>' : ''}
    <div class="mut sm" data-s="margin-top:14px">Nothing is shown or sent to this browser until you unlock.</div></div>`;
}

/* ---------------------------------------------------------------- empty map: say it's quiet */
const _mapSvg = mapSvg;
mapSvg = function (d, h) { const s = _mapSvg(d, h); return (d && !(d.red || []).length && !(d.green || []).length) ? `<div class="mapq">${s}<div class="quiet">Quiet: nothing blocked in this period</div></div>` : s; };

/* ---------------------------------------------------------------- new pages */
const V = () => (INV && INV.v12) || {};
const LVLC = ['ok', 'am', 'rd', 'rd'];
PG.threat = async () => {
  const T = ME.threat || {level: 0, name: 'CALM', reasons: []};
  const props = (await cached('props', '/api/v1/proposals', 10)).rows || [];
  return `${head('Threat level', 'Rises by itself when something bad is seen, drops back after 2 quiet hours', ME.lockdown ? jb('Turn lockdown off…', 'lockdown', {on: false}, 'p') : jb('LOCKDOWN', 'lockdown', {on: true}, 'd', 'Lock everything down? Every unlocked browser is locked and every action is refused until you turn it off with your passkey or code.'))}
  <div class="threat"><div class="tl">${['CALM', 'ELEVATED', 'HIGH', 'LOCKDOWN'].map((l, i) => `<div class="tseg ${i === T.level ? 'on t' + i : ''}">${l}</div>`).join('')}</div>
  <div class="tinfo"><b class="${LVLC[T.level]}">${E(T.name)}.</b> <span class="mut">${E((T.reasons || []).join(' · ') || 'nothing unusual right now')}</span></div></div>
  <div class="grid g2" data-s="margin-top:14px">${card('What each level does', [['g', 'Calm', 'Normal. One unlock lasts 60 minutes.'], ['a', 'Elevated', '10+ attacks in an hour, a wrong unlock code or never-seen behaviour. Unlock lasts 15 minutes. Push to phone.'], ['r', 'High', 'A tripwire or the decoy was touched, or 5+ failed sign-ins in an hour. Every change needs a fresh passkey or code; unlocking needs the passkey; playbooks run.'], ['r', 'Lockdown', 'You pressed it. Every browser locked, every action refused until you turn it off with your passkey or code.']].map(([c, n, t]) => `<div class="row"><span class="pill ${c}">${n}</span><span class="t">${t}</span></div>`).join(''))}
  ${card('Playbook proposals', props.length ? props.slice(0, 8).map(propRow).join('') : empty('Nothing proposed'), 'Playbooks', 'playbooks')}</div>`;
};
function propRow(p) {
  const st = {ask: ['a', 'waiting for you'], countdown: ['r', 'acting in ' + Math.max(0, Math.round((p.deadline || 0) - now())) + ' s'], acted: ['g', 'done'], dismissed: ['', 'dismissed'], undone: ['', 'undone']}[p.state] || ['', p.state];
  const acts = p.actions.map(a => a.action + (a.guest ? ' ' + guestName(a.guest) : '') + (a.ip ? ' ' + a.ip : '')).join(' → ');
  let btn = '';
  if (p.state === 'countdown') btn = `<button class="btn s d" data-act="prop" data-id="${E(p.id)}" data-a="undo">Undo</button>`;
  if (p.state === 'ask') btn = `<button class="btn s p" data-act="prop-go" data-id="${E(p.id)}">Do it…</button> <button class="btn s" data-act="prop" data-id="${E(p.id)}" data-a="dismiss">Dismiss</button>`;
  return `<div class="row"><span class="pill ${st[0]}">${E(st[1])}</span><div class="t"><b>${E(p.name)}</b>: ${E(p.why)}<div class="d">${E(acts)} · ${E(ago(p.t))}</div></div>${btn}</div>`;
}
PG.playbooks = async () => {
  const auto = V().playbook_auto || {}, props = (await cached('props', '/api/v1/proposals', 10)).rows || [];
  const PB = [['tripwire', 'A tripwire is touched', 'snapshot the machine it came from → quarantine it → block its IP at Cloudflare if public → threat HIGH → push'], ['decoy', 'The decoy machine is touched', 'quarantine the source if it is one of yours → block it if public → threat HIGH → push'], ['burst', 'Attack burst (50+ in an hour)', 'block the top 5 sources at Cloudflare → threat ELEVATED']];
  return `${head('Playbooks', 'What happens when something bad is seen')}
  ${card('Rules', `<div class="tw"><table><tr><th>When</th><th>Then</th><th>Mode</th></tr>${PB.map(([k, w, t]) => `<tr><td><b>${w}</b></td><td class="sm">${t}</td><td><span class="seg"><button class="${auto[k] ? 'on' : ''}" data-act="pb-mode" data-k="${k}" data-auto="1">Act + 60 s undo</button><button class="${auto[k] ? '' : 'on'}" data-act="pb-mode" data-k="${k}" data-auto="0">Ask first</button></span></td></tr>`).join('')}</table></div><div class="row d">VM 100 and edge (106) are never quarantined. At most 3 automatic actions an hour. Changing a mode needs a fresh passkey or code.</div>`)}
  ${card('Proposals and actions', props.length ? props.map(propRow).join('') : empty('Nothing has happened'))}`;
};
PG.healing = async () => {
  const h = V().heal || {config: {}, log: []};
  return `${head('Self-healing', 'Known failures fix themselves, then tell you what they did')}
  ${card('Services', `<div class="tw"><table><tr><th>Health check</th><th>Restarts</th><th>Rule</th><th>On</th></tr>${Object.entries(h.config).map(([n, [svc, on]]) => `<tr><td><b>${E(n)}</b></td><td class="mono sm">${E(svc)}</td><td class="sm mut">fails 2× in a row → restart → check · max 2 an hour</td><td><button class="tog ${on ? 'on' : ''}" data-act="heal" data-k="${E(n)}" data-on="${on ? 0 : 1}" aria-label="${E(n)}"></button></td></tr>`).join('')}</table></div><div class="row d">Only restarts, never changes settings. Off during maintenance mode and lockdown. After 2 tries it stops and pushes "still down: needs you".</div>`)}
  ${card('What it did', (h.log || []).length ? h.log.slice().reverse().map(x => `<div class="row"><span class="${x.gave_up ? 'rd' : x.ok ? 'ok' : 'am'}">●</span><span class="t">${E(x.check)}<div class="d">${E(x.result)}</div></span><span class="d">${E(dt(x.t))}</span></div>`).join('') : empty('Nothing needed yet'))}`;
};
PG.baselines = async () => {
  const b = V().baselines || {};
  const news = Object.entries(b).flatMap(([g, x]) => (x.new || []).map(n => [g, n]));
  return `${head('Baselines', 'What is normal for each machine, and anything that has never happened before')}
  ${news.map(([g, n]) => `<div class="banner"><div class="dot"></div><div class="t"><b>${E(guestName(g))}: new ${n.k.startsWith('P:') ? 'listening port' : 'program'} <span class="mono">${E(n.k.slice(2))}</span></b><div class="d">first seen ${E(ago(n.t))} · never seen in its learning period</div></div>${jb('This is fine', 'baseline_ok', {guest: g, item: n.k})}${g !== 'host' && !(V().no_quarantine || []).includes(g) ? jb('Quarantine…', 'quarantine', {guest: g, on: true}, 'd', 'Cut ' + guestName(g) + ' off the network?') : ''}</div>`).join('')}
  ${card('Machines', Object.keys(b).length ? `<div class="tw"><table><tr><th>Machine</th><th>Learned</th><th>Ports</th><th>Programs</th><th>New</th></tr>${Object.entries(b).map(([g, x]) => `<tr><td>${E(guestName(g))}</td><td class="${x.learned ? 'ok' : 'am'}">${x.learned ? '14 days ✓' : 'learning · ' + Math.floor((now() - x.since) / 86400) + ' of 14 days'}</td><td>${x.ports}</td><td>${x.procs}</td><td class="${(x.new || []).length ? 'am' : 'mut'}">${(x.new || []).length}</td></tr>`).join('')}</table></div>` : empty('Learning starts with the first sweep'))}`;
};
PG.flows = async () => {
  const f = V().flows || {};
  if (f.error) return head('Network flows', 'Who talks to whom') + `<div class="banner"><div class="dot"></div><div class="t"><b>Not available</b><div class="d">${E(f.error)}</div></div></div>`;
  const pairs = f.pairs || [], ext = f.external || [];
  return `${head('Network flows', 'Who talks to whom inside the lab, and to the outside · now')}
  <section class="card"><div class="cb"><svg viewBox="0 0 900 340" class="flows">${flowSvg(pairs)}</svg></div><div class="row d">${E(f.note || '')}</div></section>
  <div class="grid g2">${card('Inside the lab', pairs.length ? `<div class="tw scrollbox"><table><tr><th>From</th><th>To</th><th>Port</th><th>Conns</th></tr>${pairs.slice(0, 60).map(p => `<tr><td>${E(p.src_name)}</td><td>${E(p.dst_name)}</td><td class="mono">${p.dport}</td><td>${p.n}</td></tr>`).join('')}</table></div>` : empty('No connections seen'))}
  ${card('To the outside', ext.length ? `<div class="tw scrollbox"><table><tr><th>From</th><th>To</th><th>Conns</th></tr>${ext.map(p => `<tr><td>${E(p.src_name)}</td><td>${ipb(p.dst)}</td><td>${p.n}</td></tr>`).join('')}</table></div>` : empty('None right now'))}</div>`;
};
function flowSvg(pairs) {
  const nodes = {}, add = (ip, nm) => { if (!nodes[ip]) nodes[ip] = {nm, n: Object.keys(nodes).length}; };
  pairs.slice(0, 40).forEach(p => { add(p.src, p.src_name); if (p.dst.startsWith('192.168.')) add(p.dst, p.dst_name); else add('ext', 'Internet'); });
  const list = Object.entries(nodes), N = list.length || 1, pos = {};
  list.forEach(([ip, v], i) => { const a = i / N * 6.283 - 1.57; pos[ip] = [450 + Math.cos(a) * 300, 170 + Math.sin(a) * 130]; });
  let s = '';
  pairs.slice(0, 40).forEach(p => { const a = pos[p.src], b = pos[p.dst.startsWith('192.168.') ? p.dst : 'ext']; if (!a || !b) return;
    s += `<path d="M${a[0]} ${a[1]} Q450 170 ${b[0]} ${b[1]}" fill="none" stroke="#3fb950" stroke-opacity=".4" stroke-width="${Math.min(5, 1 + Math.log2(p.n))}"/>`; });
  list.forEach(([ip, v]) => { const [x, y] = pos[ip]; s += `<circle cx="${x}" cy="${y}" r="18" fill="#161b22" stroke="#30363d"/><text x="${x}" y="${y + 34}" fill="#e6edf3" font-size="12" text-anchor="middle">${E(v.nm.slice(0, 22))}</text>`; });
  return s;
}
PG.lab3d = async () => `${head('Lab map', 'Drag to spin · traffic shown as light · red ripples are blocked attacks')}<section class="card"><div class="cb" data-s="padding:0"><canvas id="c3d" width="1200" height="560" data-s="width:100%;display:block;cursor:grab"></canvas></div></section>`;
PG.replay = async () => {
  const to = CACHE._rpTo || now(), from = to - (CACHE._rpSpan || 3600);
  const d = await cached('rp' + Math.round(from), `/api/v1/replay?from=${from}&to=${to}`, 30);
  const items = [...d.events.map(e => ({t: e.t, c: {bad: '#ff7b72', warn: '#d29922', ok: '#3fb950'}[e.level] || '#7d8590', txt: e.msg, k: e.kind})),
    ...d.attacks.map(a => ({t: a.t, c: '#ff7b72', txt: `${a.ip} (${country(a.country)}) ${a.path} → ${a.action} at Cloudflare`, k: 'EDGE', ip: a.ip})),
    ...d.logins.map(l => ({t: l.t, c: l.failed ? '#ff7b72' : '#3fb950', txt: `${l.user} ${l.step} from ${l.ip} ${l.failed ? 'FAILED' : 'ok'}`, k: 'LOGIN'}))].sort((a, b) => a.t - b.t);
  const pos = CACHE._rpPos == null ? 1 : CACHE._rpPos, cut = from + (to - from) * pos;
  const shown = items.filter(i => i.t <= cut), cur = shown.slice(-1)[0];
  const red = Object.entries(d.geo).filter(([ip, g]) => g[0] != null && shown.some(i => i.ip === ip)).map(([ip, g]) => ({ip, lat: g[0], lon: g[1], n: shown.filter(i => i.ip === ip).length}));
  return `${head('Attack replay', `Scrub back through what happened · ${E(dt(from))} → ${E(hm(to))}`, ['1 h', '6 h', '24 h', '7 d'].map((l, i) => `<button class="btn ${[3600, 21600, 86400, 604800][i] === (CACHE._rpSpan || 3600) ? 'p' : ''}" data-act="rp-span" data-v="${[3600, 21600, 86400, 604800][i]}">${l}</button>`).join('') + '<button class="btn" data-act="rp-play">▶ Play</button>')}
  <section class="card"><div class="cb"><input type="range" id="rpr" min="0" max="1000" value="${Math.round(pos * 1000)}" data-s="width:100%" aria-label="Time"><div class="scrubticks">${items.map(i => `<i data-s="left:${((i.t - from) / (to - from) * 100).toFixed(2)}%;background:${i.c}"></i>`).join('')}</div>
  <div class="mut sm" data-s="display:flex;justify-content:space-between;margin-top:4px"><span>${E(hm(from))}</span><b class="mono">${E(dt(cut))}</b><span>${E(hm(to))}</span></div></div></section>
  <div class="grid g2">${card('At this moment', `<div class="map" data-s="padding:6px">${mapSvg({red, green: []}, 260)}</div>`)}
  ${card(`Step by step (${shown.length} of ${items.length})`, `<div class="scrollbox">${shown.slice(-40).reverse().map(i => `<div class="row ${i === cur ? 'sel' : ''}"><span class="mono sm mut">${E(new Date(i.t * 1000).toLocaleTimeString())}</span><span class="t" data-s="color:${i.c}">${E(i.txt)}</span><span class="d">${E(i.k)}</span></div>`).join('') || empty('Nothing happened in this window')}</div>`)}</div>`;
};
PG.deception = async () => {
  const dc = V().decoy || {}, cn = (V().canaries || {}).tokens || [], t = M.tripwires || {};
  return `${head('Deception', 'Things that look valuable, so anyone touching them gives themselves away')}
  <div class="banner ${(dc.hits || []).length || (t.hits || []).length ? 'bad' : 'ok'}"><div class="dot"></div><div class="t"><b>${(dc.hits || []).length ? 'The decoy was touched' : 'Nothing touched.'}</b> <span class="d">${dc.installed ? '1 decoy machine' : 'no decoy yet'} · ${cn.length} canary tokens · ${(t.listening || []).length} honeypot ports · tarpit on port 2222</span></div></div>
  <div class="grid g2e">
  ${card('Decoy machine', dc.installed ? `<div class="row"><span class="t">LXC ${E(dc.id)} "${E(dc.name || 'backup-server-old')}"<div class="d">fake SSH (tarpit), SMB, FTP and a web login · no real data · records every touch</div></span><span class="pill ${dc.running ? 'g' : 'a'}">${dc.running ? 'running' : 'stopped'}</span></div>${(dc.hits || []).slice().reverse().slice(0, 12).map(h => `<div class="row"><span class="rd">●</span><span class="t">${E(h.kind)} on port ${E(h.port)}<div class="d">${E(h.t)} ${E(h.extra)}</div></span>${ipb(h.ip)}</div>`).join('') || '<div class="row d">Never touched</div>'}` : `<div class="cb">Not created yet. On the Proxmox host run <span class="mono">strawhats-sc decoy create</span> (asks before it does anything: about 128 MB RAM, 2 GB disk).</div>`)}
  ${card('Canary tokens', cn.length ? `<div class="tw"><table><tr><th>Token</th><th>Planted at</th><th>Status</th></tr>${cn.map(c => `<tr><td>${E(c.name)}</td><td class="mono sm">${E(guestName(c.where))} ${E(c.path)}</td><td>${pill(c.state, c.state === 'armed' ? 'g' : 'a')}</td></tr>`).join('')}</table></div><div class="row d">When one is used anywhere in the world, canarytokens.org pushes to your phone</div>` : `<div class="cb">None yet. The guide (GUIDE.md, part 6) shows how to make them at canarytokens.org and list them on the host.</div>`)}
  ${card('Honeypots and tarpit', (t.listening || []).map(p => `<div class="row"><span class="ok">●</span><span class="t">Port ${E(p)} on VM 100${p === 2222 ? ' · tarpit: drips a fake SSH banner one line every 10 s' : ''}</span>${pill('listening', 'g')}</div>`).join('') + `<div class="row"><span class="t">Touches</span><b class="${(t.hits || []).length ? 'rd' : 'ok'}">${(t.hits || []).length}</b></div>`, 'Tripwires', 'tripwires')}
  </div>`;
};
PG.compliance = async () => {
  const c = V().compliance || {}, mm = c.machines || {}, pend = c.ssh_pending || {};
  const order = Object.keys(mm).sort((a, b) => a === 'host' ? -1 : b === 'host' ? 1 : a.localeCompare(b));
  return `${head('Compliance', `CIS-style checks with Lynis on every machine · weekly · last ${E(ago(c.time))}`, jb('Run now', 'compliance_now', {}))}
  ${Object.entries(pend).map(([g, p]) => `<div class="banner bad"><div class="dot"></div><div class="t"><b>SSH change on ${E(guestName(g))} waiting: ${E(p.key)}</b><div class="d">Log in to it now in another window. If it works press Keep; if you do nothing it reverts by itself ${E(ago(p.until).replace('in ', 'in '))}.</div></div>${jb('Keep', 'ssh_keep', {guest: g}, 'p')}</div>`).join('')}
  <div class="grid g5" data-s="margin-bottom:14px">${order.map(g => { const x = mm[g]; return `<div class="k"><div class="l">${E(guestName(g))}</div><div class="v">${x.index ?? '—'}<small>${x.index != null ? ' %' : ''}</small></div><div class="s">${x.error ? E(x.error).slice(0, 40) : x.installed === false ? 'Lynis not installed' : (x.warnings || []).length + ' warnings'}</div></div>`; }).join('') || empty('First check runs with the next sweep')}</div>
  ${order.map(g => { const x = mm[g]; if (!x || x.error || !(x.fixes || []).length && !(x.warnings || []).length) return '';
    return card(E(guestName(g)) + ` · ${(x.fixes || []).length} fixable`, (x.fixes || []).map(f => `<div class="row"><span class="am">!</span><span class="t">${f.kind === 'ssh' ? 'SSH' : 'Kernel'}: <span class="mono">${E(f.key)}</span> is ${E(f.have || 'unset')} → ${E(f.want)}<div class="d">${f.kind === 'ssh' ? 'applied with auto-revert: reverts by itself unless you press Keep' : 'safe setting, applied in /etc/sysctl.d'}</div></span>${f.kind === 'ssh' ? jb('Apply with auto-revert…', 'harden', {guest: g, kind: 'ssh', key: f.key}, '', `Change ${f.key} on ${guestName(g)}? Keep a session open; it reverts by itself unless you press Keep.`) : jb('Fix', 'harden', {guest: g, kind: 'sysctl', key: f.key}, 'p')}</div>`).join('') +
      (x.warnings || []).map(w => `<div class="row"><span class="mut">i</span><span class="t">${E(w[1] || w[0])}<div class="d mono">${E(w[0])}</div></span></div>`).join('') + (g === 'host' ? '<div class="row d">The host is never changed from here: fix these by hand</div>' : '')); }).join('')}`;
};
PG.redteam = async () => {
  const r = V().redteam || {}, f = r.findings || [];
  const exp = (M.guests || []).reduce((a, g) => (a[g.ip] = g.expected || g.ports, a), {});
  const extra = Object.entries(r.open || {}).map(([ip, ports]) => [ip, ports.filter(p => exp[ip] && !exp[ip].includes(p))]).filter(([, p]) => p.length);
  return `${head('Attack simulation', 'A safe robot attacks your own lab every week and reports what would have worked', jb('Run now', 'redteam', {}, 'p'))}
  <div class="grid g5" data-s="margin-bottom:14px"><div class="k"><div class="l">Last run</div><div class="v" data-s="font-size:18px">${E(ago(r.time))}</div></div><div class="k"><div class="l">Checks</div><div class="v">${E(r.checks || 0)}</div></div><div class="k"><div class="l">Unexpected open ports</div><div class="v ${extra.length ? 'rd' : 'ok'}">${extra.reduce((a, [, p]) => a + p.length, 0)}</div></div><div class="k"><div class="l">Warnings</div><div class="v ${f.length ? 'am' : 'ok'}">${f.length}</div></div></div>
  ${card('Findings', (extra.map(([ip, p]) => `<div class="row"><span class="rd">!</span><span class="t">Unexpected open port ${E(p.join(', '))} on ${E(ip)}</span></div>`).join('') + f.map(x => `<div class="row"><span class="am">!</span><span class="t">${E(x.what)}<div class="d mono">${E(x.where)}</div></span></div>`).join('')) || '<div class="cb ok">Nothing would have worked ✓</div>')}
  ${card('What it does', `<div class="row"><span class="t">Port scan of every machine from the host (nmap ${r.nmap ? '✓' : 'not installed'})</span></div><div class="row"><span class="t">Old TLS versions, directory listings on every web page</span></div><div class="row"><span class="t">Outside view: Exposure page (Shodan InternetDB)</span></div><div class="row d">${E(r.never || 'never tries passwords, never sends exploits, never changes anything')}</div>`)}`;
};
PG.wall = async () => {
  const links = (await cached('wl', '/api/v1/wall-links', 10)).rows || [];
  return `${head('Wall display', 'The reactor screen for your TV and the side panel: read-only, home network only')}
  ${CACHE._wallNew ? `<div class="banner ok"><div class="dot"></div><div class="t"><b>New link: open it on the TV once, then add it to the TV's home screen.</b><div class="d mono" data-s="word-break:break-all">${E(CACHE._wallNew)}</div><div class="d">Shown only now. It works from your home network only.</div></div><div class="qrbox">${window.QRSVG ? window.QRSVG(CACHE._wallNew, 150) : ''}</div><button class="btn" data-act="copy" data-text="${E(CACHE._wallNew)}">Copy</button></div>` : ''}
  ${card('Links', (links.map(l => `<div class="row"><span class="t">${E(l.name)}<div class="d">made ${E(ago(l.t))} · last used ${E(ago(l.last))}</div></span><button class="btn s d" data-act="wall-revoke" data-id="${E(l.id)}">Revoke</button></div>`).join('') || empty('No links yet')) + `<div class="cb"><button class="btn p" data-act="wall-new">New wall link</button></div>`)}
  ${card('On the Samsung TV', `<div class="row"><span class="num">1</span><span class="t">Make a link here and open it in the TV's Internet app (type it, or open it from your phone and cast)</span></div><div class="row"><span class="num">2</span><span class="t">Add it to the TV home screen · it fills the 4K screen by itself</span></div><div class="row"><span class="num">3</span><span class="t">Side panel on your PC: open the same link in the panel's browser window</span></div><div class="row d">The edge needs one Authelia rule so the TV skips the login for /wall only: see GUIDE.md part 7</div>`)}`;
};

/* machine page: quarantine banner and button */
const _machine = PG.machine;
PG.machine = async id => {
  let h = await _machine(id);
  if (id === 'host') return h;
  const q = (V().quarantine || {})[id], noq = (V().no_quarantine || ['100', '106']).includes(id);
  const banner = q ? `<div class="banner bad"><div class="dot"></div><div class="t"><b>Quarantined ${E(ago(q.t))}</b><div class="d">Every connection in and out is dropped by the Proxmox firewall; it keeps running so you can investigate from the Proxmox console. ${q.snapshot ? 'Snapshot ' + E(q.snapshot) + ' taken first. ' : ''}${E(q.why || '')}</div></div>${jb('Release…', 'quarantine', {guest: id, on: false}, 'p', 'Release it? Its previous firewall settings come back.')}</div>` : '';
  const btn = q || noq ? '' : jb('Quarantine…', 'quarantine', {guest: id, on: true}, 'd', `Cut ${guestName(id)} off the network? It keeps running; only the Proxmox console can reach it until you release it.`);
  return h.replace('<div class="sp">', '<div class="sp">' + btn).replace('</div></div>', '</div></div>' + banner);
};

/* settings: passkeys, lockdown, wall */
const _prefs = PG.prefs;
PG.prefs = async () => {
  const pk = V().passkeys || [];
  const extra = card('Passkeys', (pk.map(k => `<div class="row"><span class="ok">●</span><span class="t">${E(k.name)}<div class="d">${E(k.alg)} · added ${E(ago(k.added))} · last used ${E(ago(k.last_used))}</div></span>${jb('Remove…', 'passkey_remove', {id: k.id}, 's d', 'Remove this passkey? It can no longer unlock Security Command.')}</div>`).join('') || '<div class="row d">None yet. Add your iPhone (Face ID) and your Mac (Touch ID).</div>') +
    `<div class="cb"><button class="btn p" data-act="pk-add" ${hasWebAuthn() ? '' : 'disabled'}>Add a passkey</button>${hasWebAuthn() ? '' : ' <span class="mut sm">Passkeys need HTTPS (security.lab)</span>'}</div><div class="row d">Adding one needs your code once. Your code keeps working as the backup.</div>`);
  return (await _prefs()).replace('<div class="grid g2e">', '<div class="grid g2e">' + extra);
};

/* navigation */
NAV.splice(NAV.findIndex(n => n[0] === 'Maintain'), 0, ['baselines', 'Baselines', 'job'], ['flows', 'Network flows', 'net'], ['lab3d', '3D lab map', 'glo'], ['replay', 'Attack replay', 'rep']);
NAV.splice(1, 0, ['threat', 'Threat level', 'sh']);
NAV.splice(NAV.findIndex(n => n[0] === 'Activity'), 0, ['Defend'], ['playbooks', 'Playbooks', 'wr'], ['healing', 'Self-healing', 'wr'], ['deception', 'Deception', 'trp'], ['compliance', 'Compliance', 'aud'], ['redteam', 'Attack simulation', 'sh']);
NAV.splice(NAV.findIndex(n => n[0] === 'prefs'), 0, ['wall', 'Wall display', 'srv']);
NAV.forEach(n => n[1] && (TITLE[n[0]] = n[1]));

/* events for the v12 pages */
document.addEventListener('click', async e => {
  const a = e.target.closest('[data-act]'); if (!a) return;
  const k = a.dataset.act, d = a.dataset;
  if (k === 'approve-yes') { a.disabled = true; try { const pk = await passkeyAssert(); const r = await post('/api/v1/approve/' + encodeURIComponent(d.tok), {passkey: pk}); $('#view').innerHTML = '<div class="phonecard"><h1>Checking on the host…</h1></div>';
      for (let i = 0; i < 30; i++) { await new Promise(r_ => setTimeout(r_, 1500)); const s = await get('/api/v1/approve/' + encodeURIComponent(d.tok)).catch(() => ({})); if (s.state && s.state !== 'pending') { $('#view').innerHTML = `<div class="phonecard"><h1>${s.state === 'approved' ? 'Approved ✓' : 'Refused'}</h1><div class="sub">${s.state === 'approved' ? 'The computer is unlocked. You can close this page.' : 'The host did not accept the passkey.'}</div></div>`; return; } } }
    catch (er) { a.disabled = false; toast(er.message, 'bad'); } }
  if (k === 'approve-no') { await post('/api/v1/approve/' + encodeURIComponent(d.tok), {deny: true}).catch(() => {}); $('#view').innerHTML = '<div class="phonecard"><h1>Denied</h1><div class="sub">Nothing was unlocked. You got a push about it.</div></div>'; }
  if (k === 'prop') { try { await post('/api/v1/proposals/' + d.id, {act: d.a}); delete CACHE.props; route(true); } catch (er) { toast(er.message, 'bad'); } }
  if (k === 'prop-go') { const p = ((await get('/api/v1/proposals')).rows || []).find(x => x.id === d.id); if (!p) return;
    for (const x of p.actions) { if (x.action === 'snapshot') await runJob('snapshot', {guest: x.guest, action: 'create', name: 'sc-playbook-' + Date.now().toString(36)}, {noUndo: true}); if (x.action === 'quarantine') await runJob('quarantine', {guest: x.guest, on: true}); if (x.action === 'block_ip') await runJob('block_ip', {ip: x.ip}, {noUndo: true}); }
    await post('/api/v1/proposals/' + d.id, {act: 'dismiss'}).catch(() => {}); delete CACHE.props; route(true); }
  if (k === 'pb-mode') runJob('playbook_set', {name: d.k, auto: d.auto === '1'});
  if (k === 'heal') runJob('heal_set', {name: d.k, on: d.on === '1'}, {noUndo: true});
  if (k === 'pk-add') { const n = await nameBox('Name this passkey', 'e.g. iPhone, MacBook', 'iPhone'); if (!n) return;
    const c = await askCode('Your code, once', 'Adding a passkey needs your code from "STRAWHATS control"'); if (!c) return;
    try { const params = await passkeyRegister(n); const r = await post('/api/v1/jobs', {type: 'passkey_register', params, code: c}); toast('Checking on the host…');
      const j = await waitJob(r.id); toast(j.status === 'done' ? `Passkey "${n}" added ✓` : 'Not added: ' + ((j.result || {}).error || j.status), j.status === 'done' ? 'ok' : 'bad'); await loadMe(); refresh(true); }
    catch (er) { toast(/NotAllowed|abort/i.test(er.name) ? 'Cancelled' : er.message, 'bad'); } }
  if (k === 'wall-new') { const n = await nameBox('Name this wall link', 'e.g. Living room TV, Side panel', 'Living room TV'); if (!n) return;
    try { const r = await post('/api/v1/wall-links', {name: n}); CACHE._wallNew = location.origin + '/wall?k=' + r.token; delete CACHE.wl; route(true); } catch (er) { toast(er.message, 'bad'); } }
  if (k === 'wall-revoke') { try { await post('/api/v1/wall-links', {revoke: d.id}); delete CACHE.wl; route(true); toast('Revoked'); } catch (er) { toast(er.message, 'bad'); } }
  if (k === 'rp-span') { CACHE._rpSpan = +d.v; CACHE._rpPos = 1; route(true); }
  if (k === 'rp-play') { CACHE._rpPos = 0; route(true); const iv = setInterval(() => { CACHE._rpPos = Math.min(1, (CACHE._rpPos || 0) + 0.02); if (CUR !== 'replay' || CACHE._rpPos >= 1) clearInterval(iv); route(true); }, 400); }
});
document.addEventListener('input', e => { if (e.target.id === 'rpr') { CACHE._rpPos = e.target.value / 1000; clearTimeout(window.__rpT); window.__rpT = setTimeout(() => route(true), 60); } });
/* 3D lab map: start when the page is shown */
new MutationObserver(() => { const c = document.getElementById('c3d'); if (c && !c.dataset.on && window.LAB3D) { c.dataset.on = 1; window.LAB3D(c, M, INV); } }).observe(document.getElementById('view'), {childList: true});

/* ================================================================ 13.0: sections with tabs, phone tab bar, new pages.
   Same rules as everything above: server text goes through E(), no inline handlers, layout via data-s. */
Object.assign(I, {
  hw: '<rect x="4" y="4" width="8" height="8" rx="1"/><path d="M6 1.5v2.5M10 1.5v2.5M6 12v2.5M10 12v2.5M1.5 6H4M1.5 10H4M12 6h2.5M12 10h2.5"/>',
  ai: '<path d="M8 2l1.5 3.5L13 7l-3.5 1.5L8 12l-1.5-3.5L3 7l3.5-1.5z"/>',
  more: '<circle cx="3.5" cy="8" r="1"/><circle cx="8" cy="8" r="1"/><circle cx="12.5" cy="8" r="1"/>',
  pw: '<path d="M8 2v6"/><path d="M4.5 4.5a5 5 0 1 0 7 0"/>',
  flask: '<path d="M6 2h4M7 2v4l-4 7a1 1 0 0 0 1 1.5h8a1 1 0 0 0 1-1.5l-4-7V2"/>'});
const SECTIONS = [
  ['overview', 'Overview', 'home', ['overview', 'morning']],
  ['machines', 'Machines', 'srv', ['machines']],
  ['hardware', 'Hardware', 'hw', ['hardware']],
  ['backups', 'Backups', 'db', ['backups', 'welcome', 'away']],
  ['updates', 'Updates', 'dl', ['updates']],
  ['security', 'Security', 'sh', ['threat', 'logins', 'keys', 'defence']],
  ['network', 'Network', 'net', ['network', 'exposure', 'flows', 'lab3d']],
  ['integrity', 'Integrity', 'dif', ['changes', 'baselines', 'tripwires']],
  ['defend', 'Defence', 'wr', ['playbooks', 'healing', 'deception', 'fixes']],
  ['testing', 'Testing', 'flask', ['compliance', 'redteam', 'replay']],
  ['activity', 'Activity', 'job', ['jobs', 'audit', 'report']],
  ['settings', 'Settings', 'cog', ['prefs', 'devices', 'wall']]];
Object.assign(TITLE, {hardware: 'Hardware', welcome: 'Welcome back', away: 'Going away', devices: 'Phones and devices', more: 'More',
  defence: 'Firewall and blocks', prefs: 'Settings', morning: 'While you were asleep', lockdown: 'Lockdown'});
const SECOF = {}; SECTIONS.forEach(s => s[3].forEach(p => { SECOF[p] = s[0]; })); SECOF.machine = 'machines'; SECOF.more = 'more'; SECOF.lockdown = 'security';
const TABS = [['overview', 'Overview', 'home'], ['machines', 'Guests', 'srv'], ['backups', 'Backups', 'db'], ['threat', 'Security', 'sh'], ['more', 'More', 'more']];
const V13 = () => (INV && INV.v13) || {};
// 13.0.3: "backed up" means every guest has a recent backup. The newest backup of anything (e.g. the host's
// own config backup that runs right after boot) said nothing about the guests.
function oldestGuestBackup() {
  const ig = (INV && INV.guests) || {}, nob = ((INV && INV.policy) || {}).no_backup || [];
  let worst = null;
  for (const g of (M && M.guests) || []) {
    if (nob.includes(g.id)) continue;
    const bk = (ig[g.id] || {}).backups || [], l = bk[bk.length - 1];
    const t = l ? l.time : 0;
    if (!worst || t < worst.t) worst = {t, id: g.id, title: g.title};
  }
  return worst;
}
const FANLBL = {standard: 'Standard', optimal: 'Optimal', heavyio: 'Heavy IO', full: 'Full'};
const fanText = hw => hw.custom ? `fans custom ${hw.custom.pct} % until ${hm(hw.custom.until)}` : hw.fan_mode ? `fans ${FANLBL[hw.fan_mode] || hw.fan_mode}` : '';
const afterHead = (h, extra) => { const i = h.indexOf('<div class="sp">'); const j = i < 0 ? -1 : h.indexOf('</div></div>', i); return j < 0 ? extra + h : h.slice(0, j + 12) + extra + h.slice(j + 12); };
const tabStrip = page => { const s = SECTIONS.find(x => x[3].includes(page)); if (!s || s[3].length < 2) return '';
  return `<div class="tabsx" role="tablist">${s[3].map(p => `<button role="tab" data-go="${p}" class="${p === page ? 'on' : ''}" aria-selected="${p === page}">${E(TITLE[p] || p)}</button>`).join('')}</div>`; };
const sevC = s => s === 'critical' ? 'rd' : 'am';
const slow = t => t ? ago(t) : '—';

/* navigation: 12 sections instead of 30 items; badges add up per section */
drawNav = function (cur) {
  const b = badges(), age = M ? M.runner_age : null, sec = SECOF[cur] || cur;
  const sb = {}; SECTIONS.forEach(s => { let n = 0, r = false; s[3].forEach(p => { if (b[p]) { n += +b[p][1] || 0; r = r || b[p][0] === 'r'; } }); if (n) sb[s[0]] = [r ? 'r' : '', n]; });
  $('#nav').innerHTML = `<div class="brand"><div class="logo">${ic('sh')}</div>STRAWHATS<span class="mut" data-s="font-weight:400;font-size:12px;margin-left:auto">v${E((ME.version || '').split('.')[0])}</span></div>` +
    SECTIONS.map(s => `<button class="sect ${sec === s[0] ? 'on' : ''}" data-go="${s[3][0]}"${sec === s[0] ? ' aria-current="page"' : ''}>${ic(s[2])}${E(s[1])}${sb[s[0]] ? `<span class="bd ${sb[s[0]][0]}">${E(sb[s[0]][1])}</span>` : ''}</button>`).join('') +
    `<div class="foot">runner <span class="${age != null && age < 180 ? 'ok' : 'rd'}">● ${age == null ? 'not connected' : Math.round(age) + 's'}</span> · checks every 5 min</div>`;
  const tb = $('#tabbar');
  if (tb) { const on = cur === 'more' ? 'more' : TABS.find(t => SECOF[t[0]] === sec) ? TABS.find(t => SECOF[t[0]] === sec)[0] : 'more';
    tb.innerHTML = TABS.map(t => `<button data-go="${t[0]}" class="${t[0] === on ? 'on' : ''}"${t[0] === on ? ' aria-current="page"' : ''}>${ic(t[2])}${E(t[1])}</button>`).join(''); }
  document.title = (TITLE[cur] || 'Security Command') + ' · STRAWHATS';
};
const withTabs = k => { const f = PG[k]; if (!f || f.__tabs) return; PG[k] = async (...a) => { const h = await f(...a); return afterHead(h, tabStrip(k)); }; PG[k].__tabs = 1; };

/* ---- More (phone) */
PG.more = async () => `${head('More', 'Everything that is not on the tab bar')}
  <div class="grid g2" data-s="margin-bottom:14px"><button class="btn big" data-go="welcome">Welcome back</button><button class="btn big" data-go="away">Going away</button></div>
  <section class="card">${SECTIONS.filter(s => !['overview', 'machines', 'backups', 'security'].includes(s[0])).map(s => `<button class="row sect" data-go="${s[3][0]}">${ic(s[2])}<span class="t">${E(s[1])}<div class="d">${E(moreSub(s))}</div></span><span class="mut">›</span></button>`).join('')}</section>`;
function moreSub(s) {
  const v = V13(), hw = v.hw || {};
  if (s[0] === 'hardware') return [hw.nvme_c != null ? `NVMe ${hw.nvme_c} °C` : '', fanText(hw)].filter(Boolean).join(' · ') || 'Sensors, fans, host power';
  if (s[0] === 'updates') { const n = M.guests.reduce((t, g) => t + (g.up ? g.sec || 0 : 0), M.host.sec || 0); return n ? `${n} security update${n > 1 ? 's' : ''} waiting` : 'Everything up to date'; }
  return s[3].map(p => TITLE[p] || p).join(', ');
}

/* ---- Overview: health score, catch-up nudge, AI and host power tiles on top of the v12 overview */
const _ov13 = PG.overview;
PG.overview = async () => {
  const h = await _ov13(), v = V13(), ai = v.ai || {}, hw = v.hw || {}, boot = v.boot || {};
  const sh = (M.score_history || []).slice(-168), pts = sh.map((p, i) => `${(i / Math.max(1, sh.length - 1) * 120).toFixed(1)},${(38 - (p[1] || 0) / 100 * 34).toFixed(1)}`).join(' ');
  const welcome = boot.booted && now() - boot.booted < 86400 && (ME.welcome_dismissed || 0) !== boot.booted;
  const hp = v.host_pending;
  const strip = `${welcome ? `<div class="banner"><div class="dot"></div><div class="t"><b>Welcome back: STRAWHATS started ${E(ago(boot.booted))}</b><div class="d">Check the services, resume the watchdog and catch up the backups.</div></div><button class="btn p" data-go="welcome">Open checklist</button><button class="btn" data-act="welcome-dismiss">Not now</button></div>` : ''}
  ${hp && hp.at > now() ? `<div class="banner bad"><div class="dot"></div><div class="t"><b>The host will ${E(hp.action === 'reboot' ? 'restart' : 'shut down')} in ${E(Math.round(hp.at - now()))} s</b></div>${jb('Cancel', 'host_power', {action: 'cancel'}, 'p')}</div>` : ''}
  <div class="grid g3" data-s="margin-bottom:14px">
    <section class="card"><div class="cb"><div class="mut sm">Health · last 7 days</div><div data-s="display:flex;align-items:center;gap:12px"><b class="mono" data-s="font-size:20px;font-weight:500">${sh.length ? E(Math.min(...sh.map(p => p[1] || 0))) + '–' + E(Math.max(...sh.map(p => p[1] || 0))) : '—'}</b>
      ${sh.length > 2 ? `<svg viewBox="0 0 122 40" data-s="width:120px;height:40px;margin-left:auto" role="img" aria-label="Health over the last week"><polyline points="${pts}" fill="none" stroke="#6e6e76" stroke-width="1.6"/></svg>` : ''}</div></div></section>
    <section class="card"><div class="cb"><div class="mut sm">AI VM</div><b data-s="font-size:20px;font-weight:500">${ai.running ? (ai.ready ? 'On' : 'Starting…') : 'Off'}</b><div data-s="margin-top:6px">${ai.running ? `<button class="btn s" data-act="open-ai">Open chat ↗</button> ${jb('Stop', 'ai_power', {action: 'stop'}, 's')}` : jb('Start', 'ai_power', {action: 'start'}, 's')}</div></div></section>
    <section class="card"><div class="cb"><div class="mut sm">Hardware</div><b class="mono" data-s="font-size:20px;font-weight:500">${hw.nvme_c != null ? E(hw.nvme_c) + ' °C' : '—'}</b><div class="mut sm">NVMe · ${E(fanText(hw) || 'fans —')}</div></div></section>
  </div>`;
  return afterHead(h, strip);
};

/* ---- machine page: active alerts with plain English + Explain */
const _mach13 = PG.machine;
PG.machine = async id => {
  const h = await _mach13(id);
  const g = id === 'host' ? {alert_rows: M.host_alerts || []} : (M.guests.find(x => x.id === id) || {});
  const rows = g.alert_rows || [], ai = V13().ai || {};
  let extra = '';
  if (ai.vm && String(ai.vm) === String(id)) {
    extra = card('Local AI', `<div class="row"><span class="${ai.running ? (ai.ready ? 'ok' : 'am') : 'mut'}">●</span><span class="t">${ai.running ? (ai.ready ? 'On: model loaded' : 'Starting…') : 'Off'}<div class="d">${E(ai.model || '')}${ai.running && ai.since ? ' · on for ' + E(dur(now() - ai.since)) : ''}</div></span>
      ${ai.running ? `<button class="btn s" data-act="open-ai">Open chat ↗</button> ${jb('Stop', 'ai_power', {action: 'stop'}, 's')}` : jb('Start', 'ai_power', {action: 'start'}, 's p')}</div>
      <div class="row"><span class="t">Switch off when idle<div class="d">After ${E(ai.idle_minutes || 60)} min with no chat or explain</div></span><button class="tog ${ai.auto_stop ? 'on' : ''}" aria-pressed="${!!ai.auto_stop}" aria-label="Switch off when idle" data-act="job" data-type="ai_auto" data-params="${E(JSON.stringify({on: !ai.auto_stop}))}"></button></div>`);
  }
  if (!rows.length) return extra ? afterHead(h, extra) : h;
  return afterHead(h, extra + card('Active alerts', rows.map(a => `<div class="row"><span class="${sevC(a.sev)}">●</span><span class="t"><b>${E(a.name)}</b><div class="d">${E(a.summary || 'No description for this alert yet.')}${a.since ? ' · since ' + E(ago(a.since)) : ''}</div></span>${explainBtn(a)}</div>`).join('')));
};
const explainBtn = a => { const ai = V13().ai || {};
  return `<button class="btn s" data-act="explain" data-name="${E(a.name)}" data-text="${E((a.summary || '') + (a.count ? ` (${a.count} series)` : ''))}">${ai.running ? 'Explain' : 'Start AI and explain'}</button>`; };

/* ---- backups: backup-wide alerts, PBS health, catch-up */
const _bk13 = PG.backups;
PG.backups = async () => {
  const h = await _bk13(), v = V13(), p = v.pbs || {}, c = v.catchup || {};
  const al = M.backup_alerts || [];
  const top = `${al.length ? card('Backup alerts', al.map(a => `<div class="row"><span class="${sevC(a.sev)}">●</span><span class="t"><b>${E(a.name)}</b><div class="d">${E(a.summary)}${a.count > 1 ? ` · reported for ${E(a.count)} guests, one problem` : ''}</div></span>${explainBtn(a)}</div>`).join('')) : ''}
  <div class="grid g2" data-s="margin-bottom:14px">${card('Catch up', `<div class="row"><span class="t">Back up every guest now<div class="d">Same guests and storage as the nightly job</div></span>${jb('Back up', 'catchup', {what: 'backup'}, 's')}</div>
    <div class="row"><span class="t">Copy to the off-site store<div class="d">Waits until the new backups are verified, then runs the sync job</div></span>${jb('Copy', 'catchup', {what: 'sync'}, 's')}</div>
    <div class="row"><span class="t">Both, in order</span>${jb('Do both', 'catchup', {what: 'both'}, 's p')}</div>
    ${c.state && c.state !== 'idle' ? `<div class="row"><span class="${c.state === 'done' ? 'ok' : c.state === 'failed' ? 'rd' : 'am'}">●</span><span class="t">${E(c.state === 'running' ? (c.detail || 'working') : c.state === 'done' ? 'Finished ' + slow(c.ended) : 'Failed: ' + (c.detail || ''))}<div class="d mono">${E((c.log || []).slice(-3).join(' · '))}</div></span></div>` : `<div class="row d">${mode('catchup') === 'live' ? 'Nothing running. Press a button above: its progress shows here and updates every 20 seconds.' : 'The catch-up module is in dry run: the buttons only show what they would do.'}</div>`}`)}
  ${card('Backup server checks', p.error ? `<div class="row"><span class="am">●</span><span class="t">Could not read PBS<div class="d">${E(p.error)}</div></span></div>` :
    `<div class="row"><span class="${p.verify_new ? 'ok' : 'am'}">●</span><span class="t">New backups verified straight away<div class="d">${p.verify_new ? 'on' : 'off: turn on Verify New Snapshots'}</div></span></div>
     ${(p.verify_jobs || []).map(j => `<div class="row"><span class="${j.ignore_verified ? 'ok' : 'am'}">●</span><span class="t">Verify job ${E(j.id)}<div class="d">${j.ignore_verified ? 'skips verified backups' : 're-checks everything every night'} · ${E(j.schedule)}</div></span></div>`).join('')}
     ${(p.sync_jobs || []).map(j => `<div class="row"><span class="${j.verified_only && j.encrypted_only ? 'ok' : 'am'}">●</span><span class="t">Off-site copy to ${E(j.target)}<div class="d">${j.verified_only ? 'verified only' : 'copies unverified too'} · ${j.encrypted_only ? 'encrypted only' : 'unencrypted allowed'} · ${E(j.schedule)}</div></span></div>`).join('') || '<div class="row"><span class="am">●</span><span class="t">No off-site sync job found</span></div>'}
     <div class="row d">Checked ${E(slow(p.time))}</div>`)}</div>`;
  return afterHead(h, top);
};

/* ---- hardware */
PG.hardware = async () => {
  const hw = V13().hw || {}, pwr = INV.power || {}, lim = hw.limits || {}, fc = hw.custom;
  const fans = hw.fans || [], temps = hw.temps || [];
  const tc = t => t >= 70 ? 'rd' : t >= 60 ? 'am' : '';
  const off = hw.bmc_clock_off_s;
  const clock = off != null && Math.abs(off) > 600 ? `<div class="banner"><div class="dot"></div><div class="t"><b>The BMC clock is wrong by ${E(dur(Math.abs(off)))}</b><div class="d">New hardware events get the wrong date. Set the time on the BMC page (Configuration → Date and Time → NTP).</div></div></div>` : '';
  return `${head('Hardware', 'Read through the board itself (in-band IPMI) · no network path to the BMC needed', jb('Refresh', 'hw_refresh', {}, ''))}
  ${hw.error ? `<div class="banner bad"><div class="dot"></div><div class="t"><b>Sensors not readable</b><div class="d">${E(hw.error)}</div></div></div>` : ''}${clock}
  <div class="kv" data-s="margin-bottom:14px">
    <div><small>NVMe (hottest drive)</small><b class="${tc(hw.nvme_c)}">${hw.nvme_c != null ? E(hw.nvme_c) + ' °C' : '—'}</b></div>
    <div><small>CPU</small><b class="${tc(hw.cpu_c)}">${hw.cpu_c != null ? E(hw.cpu_c) + ' °C' : '—'}</b></div>
    <div><small>Power</small><b>${pwr.watts != null ? E(pwr.watts) + ' W' : '—'}</b></div>
    <div><small>Cost / month</small><b>${pwr.month_gbp != null ? '£' + E(pwr.month_gbp) : '—'}</b></div></div>
  <div class="grid g2">
  ${card('Fans', `<div class="row"><span class="t">Fan mode<div class="d">${fc ? `Custom ${E(fc.pct)} % until ${E(hm(fc.until))} · the watchdog puts it back if the NVMe reaches ${E(lim.nvme_max_c)} °C or the CPU ${E(lim.cpu_max_c)} °C` : `${E(FANLBL[hw.fan_mode] || 'Unknown')}: the board sets the speed from the temperatures`}</div></span></div>
    ${hw.fan_mode_supported === false ? '<div class="row d">This board did not answer the fan-mode command: change it on the BMC page instead.</div>' :
      `<div class="cb"><div class="seg" role="group" aria-label="Fan mode">${[['standard', 'Standard'], ['optimal', 'Optimal'], ['heavyio', 'Heavy IO'], ['full', 'Full']].map(([k, l]) => `<button data-act="fan-mode" data-mode="${k}" class="${!fc && hw.fan_mode === k ? 'on' : ''}" aria-pressed="${!fc && hw.fan_mode === k}">${l}</button>`).join('')}</div></div>
      <div class="row"><span class="t">Custom speed<div class="d">${E(lim.min_pct || 35)}–100 %, for 5 minutes to 24 hours, with the temperature watchdog</div></span><button class="btn s" data-act="fan-custom">Set…</button></div>`}
    ${fans.map(f => `<div class="row"><span class="t">${E(f.name)}</span><b class="mono">${E(f.value)} RPM</b></div>`).join('')}`)}
  ${card('Temperatures', temps.map(t => `<div class="row"><span class="t">${E(t.name)}</span><b class="mono ${tc(t.value)}">${E(t.value)} °C</b></div>`).join('') || empty('No readings'))}
  ${card('Hardware events', (hw.events || []).slice().reverse().slice(0, 10).map(e => `<div class="row"><span class="t">${E(e.sensor)}<div class="d">${E(e.event)}</div></span><span class="mut sm">${E(e.date)} ${E(e.time)}</span></div>`).join('') || empty('None'))}
  ${card('Host power', `<div class="row"><span class="t">Restart or shut down the Proxmox host<div class="d">Every guest stops first. Power-on afterwards only from the BMC page (via the EdgeRouter): this app is off while the host is off.</div></span></div>
    <div class="cb" data-s="display:flex;gap:8px">${v13HostBtn('reboot', 'Restart…', '')}${v13HostBtn('shutdown', 'Shut down…', 'd')}</div>
    <div class="row d">Module: ${E(mode('host'))}${mode('host') !== 'live' ? ' (DRY RUN: turn it to live on the host to allow this)' : ''}${V13().cold_restart ? ' · restarts are cold power cycles through the BMC' : ''}</div>`)}
  </div>`;
};
const v13HostBtn = (act, label, cls) => `<button class="btn ${cls}" data-act="host-power" data-a="${act}">${label}</button>`;

/* ---- Welcome back / Going away: buttons, one per step, plus "all in order" */
const stepRow = (n, cls, title, sub, btn) => `<li><span class="n ${cls}">${cls === 'ok' ? '✓' : n}</span><span class="t">${E(title)}<small class="${cls === 'ok' ? 'ok' : cls === 'am' ? 'am' : cls === 'rd' ? 'rd' : 'mut'}">${E(sub)}</small></span>${btn}</li>`;
function welcomeSteps() {
  const v = V13(), mon = v.mon || {}, hc = v.hc || {}, b = M.backups || {}, c = v.catchup || {};
  const cont = mon.containers || {}, down = Object.keys(cont).filter(k => cont[k] !== 'running');
  const apps = ((INV.health || {}).checks || []).filter(x => !x.ok).map(x => x.name);
  const og = oldestGuestBackup(), lastT = og ? og.t : b.last_ts, age = lastT ? now() - lastT : 1e9;
  const oage = b.offsite_ts ? Math.max(now() - b.offsite_ts, age) : 1e9;     // the off-site copy can't be newer than the guests' backups
  const s = [];
  s.push(['services', down.length || apps.length || mon.error ? 'am' : 'ok', 'Services', mon.error ? mon.error : down.length ? `${down.join(', ')} not running` : apps.length ? `${apps.join(', ')} not answering` : `all ${Object.keys(cont).length} monitoring containers and ${((INV.health || {}).checks || []).length} apps up`, down.length ? jb('Start them', 'mon_up', {}, 's') : '']);
  s.push(['watchdog', hc.error ? '' : hc.status === 'paused' ? 'am' : hc.status === 'up' ? 'ok' : 'am', 'Outside watchdog', hc.error ? 'healthchecks.io not connected (see the guide)' : hc.status === 'paused' ? 'paused at healthchecks.io' : 'status: ' + (hc.status || '?'), !hc.error && hc.status === 'paused' ? jb('Resume', 'hc', {action: 'resume'}, 's') : '']);
  s.push(['backup', age < 26 * 3600 ? 'ok' : 'am', 'Back up all guests', lastT ? (og ? `oldest guest backup ${ago(lastT)} (${og.title})` : 'last backup ' + ago(lastT)) : og ? `${og.title} has no backup yet` : 'no backup seen', c.state === 'running' ? '<span class="mut sm">running…</span>' : age < 26 * 3600 ? '' : jb('Back up', 'catchup', {what: 'backup'}, 's')]);
  s.push(['sync', oage < 30 * 3600 ? 'ok' : 'am', 'Copy to the off-site store', b.offsite_ts ? (age > 26 * 3600 ? 'back up first, then copy' : 'off-site copy ' + ago(b.offsite_ts)) : 'no off-site copy seen', c.state === 'running' ? '' : oage < 30 * 3600 ? '' : jb('Copy', 'catchup', {what: 'sync'}, 's')]);
  const sil = ((M.silences || {}).rows) || [];
  s.push(['silences', sil.length ? (sil.some(x => x.watchdog) ? 'rd' : 'am') : (M.silences || {}).error ? '' : 'ok', 'Alert silences',
    (M.silences || {}).error ? 'could not read Alertmanager' : sil.length ? sil.map(x => `${x.comment || 'silence'} until ${x.ends.replace('T', ' ').slice(0, 16)}${x.watchdog ? ' · also mutes the dead-man\'s switch' : ''}`).join(' · ') : 'none: every alert reaches you',
    sil.length ? sil.map(x => `<button class="btn s" data-act="unsilence" data-id="${E(x.id)}">Remove</button>`).join(' ') : '']);
  s.push(['maint', ME.maint_until > now() ? 'am' : 'ok', 'Maintenance mode', ME.maint_until > now() ? 'still on: alerts are muted' : 'off: alerts reach you', ME.maint_until > now() ? jb('Turn off', 'maint', {minutes: 0}, 's') : '']);
  return s;
}
PG.welcome = async () => {
  const st = welcomeSteps(), boot = V13().boot || {}, todo = st.filter(x => x[1] !== 'ok' && x[4]);
  return `${head('Welcome back', boot.booted ? `STRAWHATS started ${E(ago(boot.booted))}` : 'After the server has been off')}
  <section class="card"><div class="cb"><ol class="steps">${st.map((x, i) => stepRow(i + 1, x[1], x[2], x[3], x[4])).join('')}</ol></div></section>
  <div data-s="display:flex;gap:10px;align-items:center;margin-top:14px;flex-wrap:wrap"><button class="btn big p" data-act="welcome-all" ${todo.length ? '' : 'disabled'}>Do all in order</button><span class="mut sm">${todo.length ? 'Runs every open step, one after another; each turns green here.' : 'Nothing left to do.'}</span>
  ${boot.booted ? '<button class="btn" data-act="welcome-dismiss">Hide the reminder</button>' : ''}</div>`;
};
PG.away = async () => {
  const hc = V13().hc || {}, b = M.backups || {}, og = oldestGuestBackup(), lastT = og ? og.t : b.last_ts, age = lastT ? now() - lastT : 1e9, mo = ME.maint_until > now() + 86400;
  return `${head('Going away', 'Switch STRAWHATS off cleanly so nothing makes a fuss while it is off')}
  <section class="card"><div class="cb"><ol class="steps">
   ${stepRow(1, age < 12 * 3600 ? 'ok' : 'am', 'Fresh backup', lastT ? 'oldest guest backup ' + ago(lastT) : og ? `${og.title} has no backup yet` : 'none seen', jb(age < 12 * 3600 ? 'Again' : 'Back up', 'catchup', {what: 'both'}, 's'))}
   ${stepRow(2, mo ? 'ok' : '', 'Maintenance mode', mo ? 'on until you are back' : 'mutes alerts until you are back (up to 7 days); the dead-man\'s switch keeps running', mo ? '' : jb('Turn on', 'maint', {minutes: 10080}, 's'))}
   ${stepRow(3, hc.status === 'paused' ? 'ok' : '', 'Outside watchdog', hc.error ? 'healthchecks.io not connected' : hc.status === 'paused' ? 'paused' : 'pause healthchecks.io, so it doesn\'t email you while the server is off', !hc.error && hc.status !== 'paused' ? jb('Pause', 'hc', {action: 'pause'}, 's') : '')}
   ${stepRow(4, 'rd', 'Shut down the host', 'opens the confirm sheet', v13HostBtn('shutdown', 'Shut down…', 's d'))}
  </ol></div></section>
  <div class="banner" data-s="margin-top:14px"><div class="dot"></div><div class="t"><b>When you are back</b><div class="d">Power on from the BMC page (via the EdgeRouter), then open this app: the Welcome back checklist appears by itself.</div></div></div>
  <div data-s="margin-top:14px"><button class="btn big d" data-act="away-all">Do 2 and 3, then shut down…</button></div>`;
};

/* ---- phones and devices: notifications, widget/Siri tokens */
PG.devices = async () => {
  const subs = await cached('subs', '/api/v1/push/subs', 10), toks = V13().ext_tokens || [];
  const canPush = 'serviceWorker' in navigator && 'PushManager' in window && window.isSecureContext;
  const standalone = matchMedia('(display-mode: standalone)').matches || navigator.standalone;
  return `${head('Phones and devices', 'Notifications, the Home Screen app and the widget/Siri tokens')}
  <div class="grid g2">
  ${card('Notifications on this device', `${!standalone && /iPhone|iPad/.test(navigator.userAgent) ? '<div class="row d">On iPhone, first add this page to your Home Screen (Share → Add to Home Screen) and open it from there: Apple only allows notifications for Home Screen apps.</div>' : ''}
    <div class="row"><span class="t">Push notifications<div class="d">The notification only says what kind of thing happened; the details stay in the app behind your passkey.</div></span>${canPush && subs.key ? '<button class="btn s p" data-act="push-on">Turn on</button>' : `<span class="mut sm">${canPush ? 'waiting for the runner' : 'not supported here'}</span>`}</div>
    ${(subs.rows || []).map(x => `<div class="row"><span class="ok">●</span><span class="t">${E(x.name)}<div class="d">${E(x.service)} · since ${E(ago(x.t))}</div></span><button class="btn s d" data-act="push-off" data-id="${E(x.id)}">Remove</button></div>`).join('')}
    ${(subs.rows || []).length ? '<div class="cb"><button class="btn s" data-act="push-test">Send a test</button></div>' : ''}`)}
  ${card('Widget and Siri tokens', `<div class="row d">For the Scriptable widget and Siri Shortcuts, which can't use your passkey. A token can only do what you tick: read the status, start the AI VM, or switch maintenance on/off. Nothing else.</div>
    ${toks.map(t => `<div class="row"><span class="t">${E(t.name)}<div class="d">${E((t.scopes || []).join(', '))} · made ${E(ago(t.created))}</div></span>${jb('Revoke…', 'ext_token', {action: 'revoke', id: t.id}, 's d', `Revoke "${t.name}"? Widgets and shortcuts using it stop working.`)}</div>`).join('') || empty('No tokens yet')}
    <div class="cb"><button class="btn p" data-act="tok-new">New token…</button> <a class="btn" href="/static/widget.js" download="strawhats-widget.js">Widget script</a></div>
    ${CACHE._tokNew ? `<div class="banner ok"><div class="dot"></div><div class="t"><b>Copy it now: it is shown only once</b><div class="d mono" data-s="word-break:break-all">${E(CACHE._tokNew)}</div></div></div>` : ''}`)}
  </div>`;
};

/* ---- lockdown sheet (Siri "STRAWHATS lockdown" opens /#lockdown; turning it on still needs Face ID) */
PG.lockdown = async () => `${head('Lockdown', 'Locks every browser and refuses every action until you turn it off on the host-checked passkey')}
  <div class="sheet"><b>Lock everything down?</b><div class="mut" data-s="margin:6px 0 14px">Every unlocked browser is locked and every action is refused. Turning it off needs your passkey or code.</div>
  <button class="btn big d" data-act="lockdown-go">Lock down with Face ID</button> <button class="btn big" data-go="overview">Cancel</button></div>`;

/* ---- section tabs on every page that shares a section */
SECTIONS.forEach(s => s[3].length > 1 && s[3].forEach(withTabs));

/* ---- actions */
function fanBox() {
  return new Promise(resolve => {
    const lim = (V13().hw || {}).limits || {}, mn = lim.min_pct || 35;
    $('#modal').innerHTML = `<div class="ch">Custom fan speed</div><div class="cb"><label class="mut sm" for="fpct">Speed</label>
      <div data-s="display:flex;gap:12px;align-items:center"><input id="fpct" class="range" type="range" min="${E(mn)}" max="100" step="5" value="50"><b class="mono" id="fpv">50 %</b></div>
      <div class="mut sm" data-s="margin-top:12px">For</div><div data-s="display:flex;gap:8px;align-items:center">
        <input id="fhh" type="number" inputmode="numeric" min="0" max="24" value="1" aria-label="Hours" data-s="width:72px"><span class="mut">h</span>
        <input id="fmm" type="number" inputmode="numeric" min="0" max="59" step="5" value="0" aria-label="Minutes" data-s="width:72px"><span class="mut">min</span></div>
      <div class="mut sm">5 minutes to 24 hours</div>
      <div class="mut sm" data-s="margin-top:12px">If the NVMe reaches ${E(lim.nvme_max_c)} °C or the CPU ${E(lim.cpu_max_c)} °C, the fans go straight back to ${E(lim.safe_mode || 'heavyio')} and you get a push.</div>
      <div data-s="display:flex;gap:8px;justify-content:flex-end;margin-top:16px"><button class="btn" id="fx">Cancel</button><button class="btn p" id="fy">Set</button></div></div>`;
    openLayer('#modal');
    const done = v => { closeLayers(); resolve(v); };
    $('#fpct').addEventListener('input', () => { $('#fpv').textContent = $('#fpct').value + ' %'; });
    $('#fx').addEventListener('click', () => done(null));
    $('#fy').addEventListener('click', () => { const m = Math.round((+$('#fhh').value || 0) * 60 + (+$('#fmm').value || 0));
      if (!(m >= 5 && m <= 1440)) return toast('Pick between 5 minutes and 24 hours', 'bad'); done({pct: +$('#fpct').value, minutes: m}); });
    ESC = () => done(null);
  });
}
function hostBox(act) {
  return new Promise(resolve => {
    const word = act === 'reboot' ? 'Restart' : 'Shut down';
    $('#modal').innerHTML = `<div class="ch">${word} the Proxmox host</div><div class="cb"><div class="sheet">
      <div class="row"><span class="am">!</span><span class="t">Every guest stops first. This app goes offline with the host.</span></div>
      ${act === 'shutdown' ? '<div class="row"><span class="am">!</span><span class="t">Power-on afterwards only from the BMC page, via the EdgeRouter.</span></div>' : ''}
      <label class="mut sm" for="hcf" data-s="display:block;margin:10px 0 6px">Type <b class="mono">strawhats</b> to confirm</label><input id="hcf" autocomplete="off" autocapitalize="off" spellcheck="false">
      <div class="mut sm" data-s="margin-top:10px">Then your passkey or code. It happens 60 seconds later; until then you can cancel.</div>
      <div data-s="display:flex;gap:8px;justify-content:flex-end;margin-top:14px"><button class="btn" id="hx">Cancel</button><button class="btn d" id="hy">${word}</button></div></div></div>`;
    openLayer('#modal'); $('#hcf').focus();
    const done = v => { closeLayers(); resolve(v); };
    $('#hx').addEventListener('click', () => done(null));
    $('#hy').addEventListener('click', () => { if ($('#hcf').value.trim() !== 'strawhats') return toast('Type strawhats to confirm', 'bad'); done('strawhats'); });
    ESC = () => done(null);
  });
}
let PCT = null;
function powerCountdown(j, act) {
  if (!j || j.status !== 'done' || !j.result || !j.result.at || j.result.cancelled) return;
  const word = act === 'reboot' ? 'Restarting' : 'Shutting down', at = j.result.at;
  $('#modal').innerHTML = `<div class="ch">${word} the host</div><div class="cb" data-s="text-align:center">
    <b class="mono" id="pcn" data-s="font-size:56px;font-weight:500;display:block;margin:6px 0">60</b><div class="mut">seconds left · guests stop first</div>
    <button class="btn big p" id="pcx" data-s="margin-top:18px;width:100%">Cancel</button></div>`;
  openLayer('#modal');
  const stop = () => { clearInterval(PCT); PCT = null; };
  const tick = () => { const left = Math.max(0, Math.round(at - now())); const el = $('#pcn'); if (!el) return stop();
    el.textContent = left; if (!left) { stop(); el.nextElementSibling.textContent = act === 'reboot' ? 'Restarting now. This app comes back in about 5 minutes.' : 'Shutting down now. Power on from the BMC page.'; $('#pcx').remove(); } };
  stop(); tick(); PCT = setInterval(tick, 500);
  $('#pcx').addEventListener('click', async () => { stop(); closeLayers(); await runJob('host_power', {action: 'cancel'}, {noUndo: true}); route(true); });
  ESC = () => {};
}
async function explain(name, text) {
  const ai = V13().ai || {};
  if (!ai.running && !(await confirmBox('The AI VM is off. Start it (about a minute) and explain this alert? It switches itself off again after an hour without use.'))) return;
  $('#drawer').innerHTML = `<div class="ch">Explain: ${E(name)}</div><div class="cb"><div class="mut">${ai.running ? 'Asking the local AI…' : 'Starting the AI VM, then asking… (about a minute)'}</div></div>`; openLayer('#drawer');
  const j = await runJob('ai_explain', {name, text: text || '', start: !ai.running}, {noUndo: true, quiet: true});
  if (!j) return;
  $('#drawer').innerHTML = `<div class="ch">Explain: ${E(name)}</div><div class="cb">${j.status === 'done' ? `<div class="answer">${E(j.result.answer)}</div><div class="mut sm" data-s="margin-top:10px">From ${E(j.result.model)} on VM 107, offline. It can be wrong: check commands before running them.</div>` : `<div class="rd">${E((j.result || {}).error || j.status)}</div>`}</div>`;
  openLayer('#drawer');
}
async function chain(steps, label) {
  for (const [type, params] of steps) {
    const j = await runJob(type, params, {noUndo: true});
    if (!j || j.status !== 'done') { toast(`${label} stopped at: ${jobLabel({type, params})}`, 'bad'); return false; }
  }
  return true;
}
const b64uToU8 = s => new Uint8Array(b64uToBuf(s));
document.addEventListener('click', async e => {
  const a = e.target.closest('[data-act]'); if (!a) return;
  const k = a.dataset.act, d = a.dataset;
  if (k === 'open-ai') {       // a plain link does nothing inside the iPhone Home Screen app; window.open hands it to Safari
    const u = (ME.links || {}).ai || 'https://ai.lab.example.com/';
    if (!/^https:\/\/[a-z0-9.-]+\//.test(u)) return;
    const w = window.open(u, '_blank'); if (w) { try { w.opener = null; } catch (e) {} } else location.href = u;
  }
  if (k === 'hard-reload') location.reload();
  if (k === 'unsilence') { await pageAction('/api/v1/am/unsilence', {id: d.id}, 'Silence removed: alerts reach you again'); await refresh(true); route(true); }
  if (k === 'reload-page') { Object.keys(CACHE).forEach(x => { if (!x.startsWith('_')) delete CACHE[x]; }); await loadMe().catch(() => {}); route(true); }
  if (k === 'fan-mode') runJob('fan_mode', {mode: d.mode}, {noUndo: true});
  if (k === 'fan-custom') { const v = await fanBox(); if (v) runJob('fan_custom', v, {noUndo: true}); }
  if (k === 'host-power') { const c = await hostBox(d.a); if (c) powerCountdown(await runJob('host_power', {action: d.a, confirm: c}), d.a); }
  if (k === 'explain') explain(d.name, d.text);
  if (k === 'welcome-dismiss') { await pageAction('/api/v1/welcome/dismiss', {}, 'Hidden until the next start'); await loadMe(); route(true); }
  if (k === 'welcome-all') {
    a.disabled = true;
    const st = welcomeSteps().filter(x => x[1] !== 'ok' && x[4]), steps = [];
    for (const x of st) {
      if (x[0] === 'silences') { for (const r of ((M.silences || {}).rows || [])) await pageAction('/api/v1/am/unsilence', {id: r.id}, 'Silence removed'); }
      if (x[0] === 'services') steps.push(['mon_up', {}]);
      if (x[0] === 'watchdog') steps.push(['hc', {action: 'resume'}]);
      if (x[0] === 'maint') steps.push(['maint', {minutes: 0}]);
    }
    const bk = st.some(x => x[0] === 'backup'), sy = st.some(x => x[0] === 'sync');
    if (bk || sy) steps.push(['catchup', {what: bk && sy ? 'both' : bk ? 'backup' : 'sync'}]);
    if (await chain(steps, 'Welcome back')) toast('Started everything: the backup and off-site copy carry on in the background', 'ok');
    a.disabled = false; route(true);
  }
  if (k === 'away-all') {
    const hc = V13().hc || {}, steps = [['maint', {minutes: 10080}]];
    if (!hc.error && hc.status !== 'paused') steps.push(['hc', {action: 'pause'}]);
    if (!(await chain(steps, 'Going away'))) return;
    const c = await hostBox('shutdown'); if (c) powerCountdown(await runJob('host_power', {action: 'shutdown', confirm: c}), 'shutdown');
  }
  if (k === 'lockdown-go') runJob('lockdown', {on: true}, {fresh: true, noUndo: true});
  if (k === 'push-on') {
    try {
      const subs = await get('/api/v1/push/subs');
      const reg = await navigator.serviceWorker.register('/sw.js', {scope: '/'});
      if ((await Notification.requestPermission()) !== 'granted') return toast('Notifications were not allowed', 'bad');
      const sub = await reg.pushManager.subscribe({userVisibleOnly: true, applicationServerKey: b64uToU8(subs.key)});
      const n = /iPhone/.test(navigator.userAgent) ? 'iPhone' : /iPad/.test(navigator.userAgent) ? 'iPad' : /Mac/.test(navigator.userAgent) ? 'Mac' : /Windows/.test(navigator.userAgent) ? 'Windows PC' : 'This device';
      await pageAction('/api/v1/push/subscribe', {endpoint: sub.endpoint, name: n}, 'Notifications on');
      delete CACHE.subs; route(true);
    } catch (er) { toast(er.message || 'Could not turn on notifications', 'bad'); }
  }
  if (k === 'push-off') { await pageAction('/api/v1/push/unsubscribe', {id: d.id}, 'Removed'); delete CACHE.subs; route(true); }
  if (k === 'push-test') { await pageAction('/api/v1/push/test', {}, 'Test sent: it arrives within a few seconds'); }
  if (k === 'tok-new') {
    const n = await nameBox('Name this token', 'e.g. iPhone widget, Siri', 'iPhone widget'); if (!n) return;
    const scopes = (await confirmBox('Allow this token to start the AI VM and switch maintenance mode, as well as reading the status? (Cancel = status only)')) ? ['status', 'ai', 'maint'] : ['status'];
    const j = await runJob('ext_token', {action: 'create', name: n, scopes}, {noUndo: true});
    if (j && j.status === 'done' && j.result && j.result.token) { CACHE._tokNew = j.result.token; route(true); setTimeout(() => { delete CACHE._tokNew; }, 120000); }
  }
});

/* ---------------------------------------------------------------- styles under a strict CSP
   style="" attributes are blocked by the policy (good: injected markup can't style itself), so layout
   values travel as data-s and are applied through the CSSOM, which the policy allows. */
const applyStyles = root => { if (root.nodeType !== 1) return; if (root.dataset && root.dataset.s) { root.style.cssText = root.dataset.s; }
  root.querySelectorAll('[data-s]').forEach(el => { el.style.cssText = el.dataset.s; }); };
new MutationObserver(ms => { for (const m of ms) m.addedNodes.forEach(applyStyles); }).observe(document.body, {childList: true, subtree: true});

/* ---------------------------------------------------------------- refresh loop */
async function refresh(force) {
  if (!unlockedNow() || (location.hash || '').startsWith('#approve-')) { drawTop(); if (force) route(true); return; }
  await Promise.all([loadState(), loadInv()]);
  LASTREF = now(); drawTop();
  const busy = document.querySelector('.modal.show, .drawer.show') || (document.activeElement && /INPUT|SELECT/.test(document.activeElement.tagName));
  if (force || !busy) route(true); else drawNav((CUR || '').startsWith('machine-') ? 'machines' : CUR);
}
(async () => {
  try { await loadMe(); } catch (e) { $('#view').innerHTML = `<div class="banner bad"><div class="dot"></div><div class="t"><b>Can't reach Security Command</b><div class="d">${E(e.message)} · reload the page</div></div></div>`; return; }
  await refresh(true);
  setInterval(() => { if (!document.hidden) refresh(false); }, 20000);
  setInterval(drawTop, 15000);
  setInterval(() => { if (!document.hidden) loadMe().catch(() => {}); }, 60000);
  // 13.0.4: pull down at the top of a page to refresh (the Home Screen app has no browser refresh)
  (() => {
    const v = $('#view'); if (!v || !matchMedia('(pointer:coarse)').matches) return;
    const ind = document.createElement('div'); ind.id = 'ptr'; ind.setAttribute('aria-hidden', 'true'); v.parentNode.insertBefore(ind, v);
    let y0 = null, dy = 0, busy = false;
    v.addEventListener('touchstart', e => { y0 = v.scrollTop <= 0 && !busy ? e.touches[0].clientY : null; dy = 0; }, {passive: true});
    v.addEventListener('touchmove', e => {
      if (y0 === null) return; dy = Math.max(0, e.touches[0].clientY - y0);
      if (dy > 4 && v.scrollTop <= 0) { ind.className = 'show'; ind.textContent = dy > 80 ? 'Release to refresh' : 'Pull to refresh'; ind.style.height = Math.min(dy * 0.5, 56) + 'px'; }
    }, {passive: true});
    v.addEventListener('touchend', async () => {
      if (y0 === null) return; y0 = null;
      if (dy > 80 && !busy) {
        busy = true; ind.textContent = 'Refreshing…'; ind.style.height = '40px';
        Object.keys(CACHE).forEach(x => { if (!x.startsWith('_')) delete CACHE[x]; });
        try { await loadMe(); await refresh(true); route(true); } catch (e) {}
        busy = false;
      }
      ind.className = ''; ind.style.height = '0px';
    }, {passive: true});
  })();
  // 13.0.1: the phone freezes the app in the background; catch up the moment it is opened again
  const back = () => { if (!document.hidden && now() - LASTREF > 5) loadMe().then(() => refresh(false)).catch(() => {}); };
  document.addEventListener('visibilitychange', back); window.addEventListener('pageshow', back); window.addEventListener('focus', back);
})();
})();

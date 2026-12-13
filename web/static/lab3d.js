/* Security Command · 3D lab map (canvas 2D, no libraries).
   Real machines from the model; ring of light = Cloudflare + firewalls; red ripples = blocked attacks (rate from the last 24 h).
   Drag to spin, click a machine to open it. Stops itself when the page changes. */
"use strict";
window.LAB3D = function (c, M, INV) {
  if (!c || !M) return;
  const x = c.getContext('2d'), Wd = c.width, Ht = c.height;
  const S = window._lab3d || (window._lab3d = {a: 0, hits: []});
  const g = (M.guests || []).slice().sort((p, q) => Number(p.id) - Number(q.id));
  const col = n => !n.up ? '#56606b' : n.state === 'bad' ? '#ff7b72' : n.state === 'warn' ? '#d29922' : '#3fb950';
  const host = {id: 'host', n: 'Proxmox host', p: [0, 0, 0], r: 26, c: M.host && M.host.fw ? '#f0f6fc' : '#ff7b72', up: true};
  const nodes = [host, ...g.map((m, i) => {
    const ang = i / Math.max(1, g.length) * Math.PI * 2, rad = 170;
    return {id: m.id, n: (m.title || m.id).slice(0, 22), p: [Math.cos(ang) * rad, 0, Math.sin(ang) * rad], r: 14, c: col(m), up: m.up};
  })];
  const shell = []; let seed = 7; const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  for (let i = 0; i < 160; i++) { const t = Math.acos(2 * rnd() - 1), f = rnd() * 6.283; shell.push([290 * Math.sin(t) * Math.cos(f), 290 * Math.cos(t) * .6, 290 * Math.sin(t) * Math.sin(f)]); }
  const k = M.counters || {}, blocked = (k.drops24 || 0) + ((INV && INV.cloudflare && INV.cloudflare.events) || []).length;
  const every = blocked ? Math.max(40, Math.round(86400 / blocked / 30)) : 0;      // frames between ripples (0 = quiet)
  let drag = null, moved = 0, t = 0, proj = [];
  const P = p => { const ca = Math.cos(S.a), sa = Math.sin(S.a), X = p[0] * ca - p[2] * sa, Z = p[0] * sa + p[2] * ca, Y = p[1], tl = .45;
    const Y2 = Y * Math.cos(tl) - Z * Math.sin(tl), Z2 = Y * Math.sin(tl) + Z * Math.cos(tl), s = 700 / (700 + Z2); return [Wd / 2 + X * s, Ht / 2 + 20 + Y2 * s, s, Z2]; };
  const pos = e => { const r = c.getBoundingClientRect(); return [(e.clientX - r.left) * Wd / r.width, (e.clientY - r.top) * Ht / r.height]; };
  c.addEventListener('pointerdown', e => { drag = e.clientX; moved = 0; c.setPointerCapture(e.pointerId); });
  c.addEventListener('pointermove', e => { if (drag != null) { S.a += (e.clientX - drag) / 200; moved += Math.abs(e.clientX - drag); drag = e.clientX; } });
  c.addEventListener('pointerup', e => { drag = null; if (moved > 4) return; const [mx, my] = pos(e);
    const hit = proj.find(q => (q.sx - mx) ** 2 + (q.sy - my) ** 2 < (q.r + 6) ** 2); if (hit) location.hash = hit.id === 'host' ? '#machine-host' : '#machine-' + hit.id; });
  const font = s => `${Math.round(12 * s)}px -apple-system,Segoe UI,sans-serif`;
  (function f() {
    if (!c.isConnected) return;
    t++; if (drag == null) S.a += .004; x.clearRect(0, 0, Wd, Ht);
    for (const q of shell) { const [sx, sy, s] = P(q); x.fillStyle = `rgba(139,148,158,${.12 + .25 * s})`; x.beginPath(); x.arc(sx, sy, 1.4 * s, 0, 7); x.fill(); }
    if (every && t % every === 0) S.hits.push({q: shell[Math.floor(Math.random() * shell.length)], t: performance.now()});
    S.hits = S.hits.filter(h => performance.now() - h.t < 1000);
    for (const h of S.hits) { const age = (performance.now() - h.t) / 1000, [sx, sy] = P(h.q); x.strokeStyle = `rgba(255,123,114,${1 - age})`; x.lineWidth = 2; x.beginPath(); x.arc(sx, sy, 4 + age * 20, 0, 7); x.stroke(); }
    const H = P(host.p);
    for (const n of nodes.slice(1)) { const [sx, sy] = P(n.p); x.strokeStyle = n.up ? 'rgba(63,185,80,.35)' : 'rgba(86,96,107,.3)'; x.lineWidth = 1.5; x.beginPath(); x.moveTo(H[0], H[1]); x.lineTo(sx, sy); x.stroke();
      if (n.up) { const kk = ((t * .012) + n.p[0] * .003 + 10) % 1; x.fillStyle = n.c; x.beginPath(); x.arc(H[0] + (sx - H[0]) * kk, H[1] + (sy - H[1]) * kk, 3, 0, 7); x.fill(); } }
    proj = nodes.map(n => { const [sx, sy, s, z] = P(n.p); return {id: n.id, n, sx, sy, s, z, r: n.r * s}; }).sort((u, v) => v.z - u.z);
    for (const q of proj) { x.fillStyle = '#161b22'; x.strokeStyle = q.n.c; x.lineWidth = 2; x.beginPath(); x.arc(q.sx, q.sy, q.r, 0, 7); x.fill(); x.stroke();
      x.fillStyle = q.n.up ? '#e6edf3' : '#7d8590'; x.font = font(q.s); x.textAlign = 'center'; x.fillText(q.n.n, q.sx, q.sy + q.r + 16); }
    x.fillStyle = '#7d8590'; x.font = '12px -apple-system,Segoe UI,sans-serif'; x.textAlign = 'left';
    x.fillText(blocked ? `outer shell = Cloudflare + firewalls · red ripples = ${blocked} blocked in 24 h · light = live machines` : 'outer shell = Cloudflare + firewalls · quiet: nothing blocked in 24 h', 16, Ht - 18);
    requestAnimationFrame(f);
  })();
};

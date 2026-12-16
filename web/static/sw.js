/* Security Command 13 · service worker. Only two jobs: show push notifications and open the app.
   It caches nothing: the app must never show data from disk while locked or offline. */
'use strict';
self.addEventListener('install', e => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('push', e => {
  e.waitUntil((async () => {
    let row = null;
    try {
      const r = await fetch('/api/v1/push/latest', {credentials: 'same-origin', cache: 'no-store', redirect: 'error'});
      if (r.ok) { const j = await r.json(); row = (j.rows || [])[0] || null; }
    } catch (err) { row = null; }
    const title = (row && typeof row.title === 'string') ? row.title.slice(0, 60) : 'Security Command';
    const body = (row && typeof row.body === 'string') ? row.body.slice(0, 160) : 'Something needs a look: open the app';
    const tag = (row && /^[a-z]{1,20}$/.test(row.tag || '')) ? row.tag : 'sc';
    await self.registration.showNotification(title, {body, tag, renotify: true, icon: '/static/icon-192.png', badge: '/static/icon-192.png', data: {tag}});
  })());
});
const TARGET = {backups: 'backups', boot: 'welcome', hardware: 'hardware', logins: 'logins', tripwires: 'tripwires', changes: 'changes', devices: 'network', autopatch: 'updates'};
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const go = '/#' + (TARGET[(e.notification.data || {}).tag] || 'overview');
  e.waitUntil((async () => {
    const all = await self.clients.matchAll({type: 'window', includeUncontrolled: true});
    for (const c of all) { if ('focus' in c) { await c.focus(); try { await c.navigate(go); } catch (err) {} return; } }
    await self.clients.openWindow(go);
  })());
});

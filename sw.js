/* YL Service Worker – nur für Push-Benachrichtigungen (kein Caching: die Daten sind
   verschlüsselt und die App soll immer den aktuellen Stand laden). Der Worker schickt
   { t: Titel, b: Text, g: Kennung, u: Produkt-Adresse }; ein Klick öffnet die App auf der
   News-Seite und springt dort auf die Zeile des gemeldeten Produkts.
   g ist je Meldung verschieden, damit mehrere Nachrichten nebeneinander stehen
   bleiben und sich nicht gegenseitig ersetzen. */
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('push', (event) => {
  let d = {};
  try { d = event.data ? event.data.json() : {}; } catch (e) { /* kein JSON */ }
  // p = dringend (alles von wog.ch): mit Ton und Vibration, bleibt stehen, bis man
  // sie wegtippt – nur so blendet Android sie oben ein und weckt den Bildschirm.
  // Alle uebrigen Meldungen sind still: sie landen lautlos im Benachrichtigungs-
  // bereich und leuchten nichts auf, auch wenn die App auf "dringend" steht.
  const eilig = !!d.p;
  const opt = {
    body: d.b || 'Neue Meldungen im News-Dashboard.',
    icon: 'icons/icon-192.png',
    badge: 'icons/badge-mono-96.png',
    tag: d.g || 'yl-news',
    renotify: true,
    requireInteraction: eilig,
    silent: !eilig,
    // u = Adresse des gemeldeten Produkts; die App springt damit auf die Zeile.
    data: { go: 'news', cart: d.c || '', u: d.u || '' },
  };
  // vibrate und silent zusammen lehnt Chrome ab.
  if (eilig) opt.vibrate = [120, 60, 120, 60, 240];
  if (eilig && d.c) opt.actions = [{ action: 'cart', title: 'In den Warenkorb' }];
  event.waitUntil(self.registration.showNotification(d.t || 'YL News', opt));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const data = event.notification.data || {};
  const cart = data.cart;
  // "In den Warenkorb" oeffnet den Shop-Link; bestellt wird dort von Hand.
  if (event.action === 'cart' && cart) { event.waitUntil(self.clients.openWindow(cart)); return; }
  const u = data.u || '';
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const open = wins.find((c) => c.url.startsWith(self.registration.scope));
    if (open) {
      await open.focus();
      // App schon offen: zur News-Seite wechseln und dort auf das gemeldete Produkt springen
      open.postMessage({ go: 'news', u });
    } else {
      // Kaltstart: das Ziel muss durch die Adresse mitgegeben werden
      await self.clients.openWindow(self.registration.scope + '#news'
        + (u ? '?p=' + encodeURIComponent(u) : ''));
    }
  })());
});

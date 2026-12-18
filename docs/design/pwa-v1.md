# ETIS mobile app v1 — installable console and "Share → ETIS" (18 December 2026)

ETIS ships its phone app as a **Progressive Web App**: the same console, installed from the
browser to the phone's home screen, with no app store and no second code base. It talks only to
the user's own ETIS server.

## What it does

- **Install.** `etis-frontend/public/manifest.webmanifest` (name, lapis theme colour, guardian
  icons 192/512 and a maskable 512, `start_url` `/scan`, standalone display).
- **Share → ETIS.** The manifest declares a Web Share Target (`GET /scan?title&text&url`). On
  Android, after installing, ETIS appears in the share sheet of SMS, WhatsApp, Gmail, the
  browser, etc. Sharing opens the Scan page with the link and message already in the form
  (`src/pwa/share.ts`, tests in `tests/share-target.test.mts`). **Nothing is analysed until the
  user presses Analyze**, and the shared values are removed from the address bar and history
  at once (`history.replaceState`).
- **Offline shell.** `public/sw.js` caches only the console's own static files (content-hashed
  `/assets/*`, the shell page, icons and manifest). It never touches `/api/` — every scan goes
  to the live server and no request or answer is cached — and never caches other origins.
  Pages are fetched live first, so a shared `?text=…` never enters the cache.

## Where it works

| Where the console is opened | Install + share target | Notes |
| --- | --- | --- |
| `http://localhost:5173` on the PC | Yes (localhost is a secure context) | Desktop Chrome/Edge "Install ETIS" |
| Phone on the LAN via the Docker reverse proxy `https://<server-ip>:8443` | Yes, once the phone trusts the LAN certificate | Browsers only allow service workers on trusted HTTPS; install the LAN CA/leaf certificate on the phone first (docs/design/docker-lan-v1.md) |
| Phone on plain `http://<server-ip>` | Console works, no install | The service worker is skipped (`window.isSecureContext` is false) |

iPhone: "Add to Home Screen" works, but iOS Safari does not support Web Share Targets, so
sharing into ETIS is Android (Chrome, Edge, Samsung Internet) only.

## Security notes

- The web proxy's Content-Security-Policy now allows only `'self'` for fonts, styles, the
  manifest and the worker; the Google Fonts hosts were removed because the fonts are bundled.
- The service worker is served with `Cache-Control: no-cache` so an update is picked up on the
  next visit.

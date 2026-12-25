# ETIS apps v1: Windows, Android and iPhone (25 December 2026)

Requested by the owner on 25 December 2026. The apps package the existing scanner. They add no detector and
change no rule, model, threshold or verdict. The installable web console (pwa-v1.md) stays.

## 1. Decisions

| Topic | Decision | Why |
| --- | --- | --- |
| Windows | `ETIS-Setup.exe` installs per user, without administrator rights: the backend, console, a private Python and Node, and a small launcher (`ETIS.exe`) | The user needs no Python, Node or terminal |
| Phones | A small app that asks the ETIS on the user's own PC. It gives **no verdict without that PC** | The measured models run in Python. A second, unmeasured detector on the phone would not be ETIS's result |
| Phone access | Off by default. A separate gateway with three routes: pair, status, check a message | The console has no login, so it must never be opened to the network |
| Data | A message goes from the phone to the user's PC only. The apps have no analytics and no other server | Project rule: no message or link goes to an outside service |

## 2. Phone gateway (`etis-frontend/phone-gateway.mjs`)

- Listens on one private LAN address (never `0.0.0.0` or a public address), port 8443, HTTPS only, and answers private addresses only.
- The launcher creates a self-signed certificate on the PC. The phone does not trust it blindly; it pins it (below).
- Routes: `POST /phone/v1/pair`, `GET /phone/v1/status`, `POST /phone/v1/analyze`. Everything else is 404, so incidents,
  devices and settings cannot be reached from a phone.
- `analyze` accepts only `text`, `url`, `sender_type`, up to 32 KB, 20 checks a minute per phone. Nothing is logged.

**Pairing.** The PC shows an address and a 20-character code. The first 12 characters are the first 60 bits of the
certificate's SHA-256. The last 8 are a one-use 40-bit secret, valid for 10 minutes and 5 attempts. The phone first
compares the certificate with the first part and only then sends the second part. It receives a 256-bit token and from then
on accepts only that exact certificate. The PC stores the token's SHA-256, at most 10 phones, and can disconnect all of them.

## 3. Threats considered

| Threat | Handling |
| --- | --- |
| Someone on the Wi-Fi pretends to be the PC | The certificate does not match the code or the pin, so nothing is sent |
| Someone on the Wi-Fi guesses the code | 40-bit secret, 5 attempts, 10 minutes, one use |
| A stolen phone | "Disconnect all phones" on the PC; the token opens only the check route |
| Token read from the phone | Android Keystore (AES-GCM) / iOS Keychain (this device only); excluded from backups |
| A shared message is sent by accident | Sharing only fills the form. Nothing is sent before the user presses Check |
| A malicious page inside the app's web view | The view loads bundled files only, blocks every navigation, and the interface writes text, never HTML |

## 4. What is not claimed

- The installer and apps are not signed with a paid certificate. Windows SmartScreen will warn, and stores need the team's own accounts.
- An iPhone app can only be installed on a real iPhone after signing with an Apple account.
- Phone and PC must be on the same network.
- MITRE ATT&CK, YARA and Sigma files are not inside the installer (docs/data-licences.md). The launcher downloads the pinned
  files from their official sources when the user asks.

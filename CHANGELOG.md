# Changelog

Dates are 2026. Earlier history is in README.md ("Development history") and LOCAL-IMPLEMENTATION.md.

## v1.0.0 — unreleased (network step 9 results are in, 23 December)

### Scope rule (20 December)
ETIS provides what Windows and phones do not already do for free: Arabic/Egyptian phishing analysis,
Egypt-specific threat intelligence, Windows event-log and network-log correlation into incidents with
ATT&CK mapping, LAN agents, and a software-only GPS track check. The YARA file scanner stays as a
second opinion beside Windows Defender, not a replacement.

### Tested
- **First outside test** (23 Dec): one person installed ETIS from the GitHub ZIP on their own Windows PC. One of 4 real
  legitimate messages was a MEDIUM false alarm; the text model is weak on short English messages (report 10.2). The
  model is unchanged. SETUP.md now explains the nested ZIP folder.

### Added
- **Four-step phishing protection** (24 Dec): ETIS now covers the message, the link, the page that asks for details and
  the moment before typing. `/analyze` names what a message asks for (`requested_details`, explanation only). The
  browser extension 0.2.0 finds password, card, PIN, code and national ID fields and warns before typing; automatic
  protection is a switch that is off by default. Verdict rules are unchanged. The false-alarm check on ordinary pages
  is still to do. Design: docs/design/phishing-four-steps-v1.md; results: evaluation/page-fields-v1/RESULTS.md.
- **Host engine connected** (22 Dec): `data/scripts/import_host.py` runs the 14 shipped rules on exported Windows
  event logs; "Host (Windows)" console tab, read-only `/host/*` API, migration `011_host_imports`, retention, and
  `run --host-evtx` in the Windows agent. Rules with little or no data are marked, never shown as clean.
- **Docker**: base-image digests pinned; the LAN server was built and tested live for the first time (22 Dec).
- **Egypt threat landscape** (20 Dec): 15 sourced entries of attacks documented in Egypt — bank and
  InstaPay impersonation, fake traffic fines, Egypt Post / Smishing Triad, fake jobs, HoggPool, WhatsApp code
  theft, fake prizes, Nile Phish and OAuth phishing, Predator, Fawry/LockBit, AdHose traffic injection,
  pre-installed phone malware, DDoS, GPS jamming/spoofing at Port Said, Suez and Sinai. Mapped to ATT&CK
  v20.0 and to ETIS checks. Shown on the Threat Feed page; `/analyze` returns explanation-only
  `egypt_threats` matches. Design: docs/design/egypt-threat-landscape-v1.md.
- **GPS track check** (20 Dec): software-only detection of jumps, impossible speed, time reversal,
  frozen positions and signal drops in GPX/NMEA/CSV tracks; `POST /gps/check` and a console page.
  Detection only. Design: docs/design/gps-track-check-v1.md.
- **Sender checks** (19 Dec): explanation-only checks beside the verdict (official links, foreign
  WhatsApp numbers, short links, job/easy-money offers, personal-number senders).
- **Sender-consistency v1** (19 Dec): rule C1 (job-scam corroboration) ships by default after its frozen
  gate passed on 28,429 real Egyptian SMS (Zenodo 24934692); C2 failed and stays off.
- **Installable app (PWA)** with "Share to ETIS" (18 Dec).
- **Egyptian console redesign** with an animated guardian, hieroglyph walls and a lapis/gold theme (18 Dec).
- **Windows agent and LAN devices** (agent client, console, revoke) merged in the 18 Dec release.
- **Host engine**: 14 rules ship (6 native + 8 Sigma) after gate 4 was re-measured under amendment 5
  (p95 28.787 s).
- **Malware engine**: YARA ships with 5,175 of 5,179 rules after owner-PC run 2 (N = 56,619); the
  file model fails gate 5 (p95 1.47 s > 1.0 s) and does not ship; hash lists stay blocked.

### Security
- SHA-256 pinning of model artifacts before any joblib/pickle load; vite upgraded; scan report
  docs/security/SECURITY-SCAN-2026-12-18.md.

### Fixed
- The network engine stopped on DNS names with an underscore (23 Dec, amendment 4).
- The Egypt pack listed AdHose traffic injection as pending; it is not covered (23 Dec).
- The Docker feed worker was always reported as unhealthy; the agent notice named commands that do not exist (22 Dec).
- The Docker server could not start, and then ran without its phishing models (22 Dec; details in LOCAL-IMPLEMENTATION.md).
- PostgreSQL connections failed on new installations with SQLAlchemy 2.1 (22 Dec).
- `/gps` returned 404 when the page was refreshed (22 Dec).
- Imported Egypt indicators stopped matching after 30 days, like a stale feed (22 Dec).
- The demo showed a host rule that did not ship, and its smoke test failed on the Threat Feed page (22 Dec).
- Date-dependent tests that would have failed after 25 December 2026 and in January 2027.
- Tests that needed optional data (ATT&CK download, malware extras) now skip cleanly on a fresh install.

### Evaluation (real Egyptian data)
- Genuine SMS spot check v1 (10 owner messages, kept out of Git): 4/4 scams flagged, 2/6 legitimate
  flagged, 0 HIGH.
- Zenodo Egyptian SMS (28,429): ham flagged 1.89 %, 0 HIGH; spam flagged 29.6 %, 63 HIGH.
- Network step 9 (23 Dec): 5 rules ship (N1, N3, N4, N5, N8); N6, N7 and N9 fail the false-alarm gate. Only 2 device-days;
  the speed gate passed on a single re-measurement (81.0 s) after failing at 173.5 s.

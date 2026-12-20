# Changelog

Dates are 2026. Earlier history is in README.md ("Development history") and LOCAL-IMPLEMENTATION.md.

## v1.0.0 — unreleased (tag after the network step 9 results, 23 December)

### Scope rule (20 December)
ETIS provides what Windows and phones do not already do for free: Arabic/Egyptian phishing analysis,
Egypt-specific threat intelligence, Windows event-log and network-log correlation into incidents with
ATT&CK mapping, LAN agents, and a software-only GPS track check. The YARA file scanner stays as a
second opinion beside Windows Defender, not a replacement.

### Added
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
- Date-dependent tests that would have failed after 25 December 2026 and in January 2027.
- Tests that needed optional data (ATT&CK download, malware extras) now skip cleanly on a fresh install.

### Evaluation (real Egyptian data)
- Genuine SMS spot check v1 (10 owner messages, kept out of Git): 4/4 scams flagged, 2/6 legitimate
  flagged, 0 HIGH.
- Zenodo Egyptian SMS (28,429): ham flagged 1.89 %, 0 HIGH; spam flagged 29.6 %, 63 HIGH.
- Pending: network step 9 (benign window to 23 Dec) and the descriptive Egypt-match rates on Zenodo.

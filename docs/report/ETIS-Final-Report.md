# ETIS — Egyptian Threat Intelligence System: Final Project Report

Dec 18, 2026 · @Pika

## Abstract

ETIS (Egyptian Threat Intelligence System) is a self-hosted, local-first threat intelligence platform for Egyptian individuals and small and medium enterprises. It checks Arabic and English SMS, email and links for phishing, and adds host, network and malware detection engines, a Windows endpoint agent, a browser extension and an installable mobile app. Everything runs on the user’s own computer or LAN server; no message, link or file is sent to an online analysis service.

The phishing scanner combines explainable rules, a curated Egyptian brand registry, offline blocklists, a host/path URL LightGBM model and a TF-IDF LightGBM text model. On the PhreshPhish benchmark the deployed URL configuration raised recall from 2.9% to 42.3% while adding 21 false positives in 91,260 benign URLs. Findings from every engine share one schema, are grouped into incidents, mapped to MITRE ATT&CK v20.0 and exportable as STIX 2.1.

Every model and rule set was chosen under a frozen, dated selection rule written before measurement, with owner-PC benign corpora for false-alarm gates. The release passes 2,918 backend tests, the frontend build, lint, unit and axe accessibility audits in Arabic and English, and a static and dependency security scan. On 28,429 real Egyptian SMS from a public dataset, ETIS flagged 1.89% of legitimate messages (none HIGH) and 29.6% of spam; a spot check on 10 genuine messages from the owner’s phone flagged all 4 scams. ETIS turns 15 attack methods documented in Egypt into detection rules and 73 published indicators, and a software-only GPS check covers the jamming and spoofing documented at Port Said, the Suez Canal and over Sinai.

## 1. Introduction

Egyptian users are targeted by Arabic SMS and email scams that impersonate banks, telecom operators, delivery companies and government services. Most commercial protection is English-first, cloud-based and priced for large organisations. ETIS gives individuals and SMEs a free, explainable tool that runs locally, understands Egyptian Arabic and Egyptian brands, and grows from a phishing checker into a small threat intelligence platform.

### 1.1 Aim

Build and evaluate a self-hostable system that detects phishing in Arabic and English messages and links, and extends detection to the user’s own Windows computers and network, while keeping all data on the user’s machines.

### 1.2 Objectives

1.  Detect phishing SMS, email and URLs with explainable verdicts (LOW, MEDIUM, HIGH) and Arabic and English advice.

2.  Add host (Windows event log), network (Windows DNS and firewall logs) and malware (static PE file) engines that emit one shared Finding format.

3.  Group Findings into incidents, map them to MITRE ATT&CK v20.0 and export them as STIX 2.1.

4.  Collect Findings from several PCs through a LAN Windows agent, and check links in the browser through an extension.

5.  Offer a bilingual, accessible console and an installable mobile app with “Share to ETIS”.

6.  Select every model and rule set under a frozen, pre-registered rule, and report what ships and what does not.

### 1.3 Scope

In scope: local detection, explanation, incident handling and reporting on the user’s own devices. Out of scope: paid cloud hosting, active blocking of traffic, voice-call detection (a future direction) and any scan of third-party systems. ETIS treats URLs as inert text: it never visits a suspected phishing site.

Scope rule (20 December 2026): ETIS provides only what Windows and phones do not already do for free. Arabic and Egyptian phishing analysis, Egypt-specific threat intelligence, event-log and network-log correlation into incidents, LAN agents and a GPS track check are in scope. Real-time file scanning is Windows Defender’s job, so the ETIS file scanner is a second opinion, not a replacement. The team has no hardware, so every feature is software only.

### 1.4 Contributions

- An Arabic-first phishing scanner with an Egyptian brand registry and official-contact advice.

- A shared Finding, incident and ATT&CK layer that lets independent engines corroborate each other.

- A frozen-evaluation discipline with dated, pre-result amendments, applied to five engines.

- An Egyptian-themed, accessible console with a state-aware guardian character, and a mobile share target.

### 1.5 Report structure

Chapter 2 reviews background and related work. Chapters 3 to 6 cover requirements, architecture, the detection engines and the implementation. Chapters 7 and 8 give the evaluation method and results. Chapter 9 covers testing and security. Chapters 10 and 11 discuss limitations, ethics and future work.

## 2. Background and related work

ETIS sits between consumer anti-phishing tools, which are cloud-based and English-first, and enterprise SIEM/EDR products, which need staff and budget that Egyptian SMEs rarely have. It borrows open standards and public datasets from both worlds and keeps the processing local.

### 2.1 Phishing detection

Phishing detectors combine three signal families: lists of known-bad URLs (PhishTank, OpenPhish), lexical URL features (length, subdomains, look-alike brands, punycode, IP hosts) and text classifiers over the message. Character n-gram TF-IDF models with linear or gradient-boosted classifiers remain strong baselines for short texts, and transformers (MARBERTv2, CAMeLBERT-DA for Arabic) can raise recall at a large CPU cost. ETIS measured all three families; transformers failed its local CPU latency gate (p95 about 2.4 s against a 1.5 ms LightGBM).

### 2.2 Arabic and Egyptian context

Egyptian scams mix Modern Standard Arabic, Egyptian dialect, Arabizi and English, and impersonate local brands such as CIB, Banque Misr, the National Bank of Egypt, Fawry, InstaPay, Vodafone Cash, Orange, Etisalat and WE. Arabic text needs normalisation (alef, yaa and taa marbuta forms, diacritics, tatweel) before character models. Public Arabic phishing corpora are small and mostly not Egyptian SMS; this is the main data limitation of the project.

### 2.3 Host, network and malware detection

- **Host.** Windows event logs (Security, Sysmon, PowerShell) are the standard evidence for endpoint attacks. Sigma is the open rule format; EVTX-ATTACK-SAMPLES provides labelled attack logs.

- **Network.** Without packet capture, Windows DNS-Client and firewall logs still reveal beaconing, rare destinations, DGA-like names and non-standard ports. abuse.ch Feodo Tracker lists botnet command-and-control IPs.

- **Malware.** Static PE classification on EMBER features with gradient-boosted trees is the established baseline; EMBER2024 adds Win64 and .NET files and time-ordered weeks. YARA rules and hash lists (NSRL, MalwareBazaar) give exact matches.

### 2.4 Threat intelligence standards

MITRE ATT&CK names adversary techniques (SMS phishing is Mobile T1660), and STIX 2.1 is the exchange format for indicators and incidents. ETIS uses ATT&CK v20.0 and writes STIX 2.1 bundles marked TLP:AMBER.

### 2.5 Legal context in Egypt

Law 175 of 2018 on Combating Information Technology Crimes criminalises unauthorised access and data interception, so ETIS only analyses data the user owns. Law 151 of 2020 on Personal Data Protection (PDPL) requires a lawful basis, minimisation and protection of personal data; ETIS keeps data local, stores hashes instead of raw indicators where possible, and pseudonymises devices and accounts.

## 3. Requirements and design principles

Seven principles shaped every engine; each is enforced by code or tests, not only by policy.

| Principle                         | What it means in ETIS                                       | How it is enforced                                                                                            |
|-----------------------------------|-------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------|
| Local-first                       | Runs on the user’s PC or LAN server; no paid cloud          | No outbound analysis calls; fonts, ATT&CK data and blocklists are bundled or fetched once with SHA-256 checks |
| URLs are inert                    | A suspected link is never opened, resolved or sent anywhere | Indicators are shown de-fanged (hxxps://…\[.\]…); tests fail on raw rendering                                 |
| Privacy by design (PDPL 151/2020) | Keep only what is needed, pseudonymise people and devices   | Hash-only scan indicators, srv: device references, aggregates-only evaluation commits, retention jobs         |
| Explainable verdicts              | Every alert names its reasons and what to do                | Reason codes, engine chips, bilingual recommended actions                                                     |
| Frozen evaluation                 | Choose models and rules before seeing results               | selection_rule.md + FREEZE.json per engine; dated amendments; freeze tests                                    |
| Arabic first                      | Arabic and English everywhere, right-to-left layout         | i18n parity check (904 keys), Arabic normalisation, RTL tests                                                 |
| Accessible                        | Usable by keyboard and screen reader, readable contrast     | axe audit on every page, both languages and themes; reduced-motion support                                    |

### 3.1 Functional requirements

1.  Analyse a pasted or shared SMS, email or link and return LOW, MEDIUM or HIGH with reasons and advice.

2.  Import Windows event logs, DNS/firewall logs and PE files from the user’s own PC and emit Findings.

3.  Group Findings into incidents with ATT&CK techniques, analyst notes, merge and campaigns.

4.  Pair Windows agents on the LAN and receive their Findings in batches.

5.  Check links from the browser through a paired extension.

6.  Export incidents as STIX 2.1.

### 3.2 Non-functional requirements

- Text model p95 latency at most a few milliseconds on a laptop CPU; malware model p95 at most 1 s per file; host engine at most 60 s per 100,000 events.

- Runs on Windows 11 with Python 3.12 and Node 22, or in Docker on a LAN server.

- No secret in the repository or in a container image.

## 4. System architecture

ETIS is one FastAPI backend with pluggable detection engines and a shared core; four kinds of client feed it, and nothing leaves the user’s machines.

<img src="docs/report/media/media/image1.png" style="width:6in;height:3.5625in" alt="ETIS architecture · 4 inputs, 1 backend, shared core" />

ETIS architecture · 4 inputs, 1 backend, shared core

Each engine implements the same registry protocol (app/engines/registry.py), reports its own health in /health/ready, and writes finding-v1 records. The shared core then does the cross-engine work once: indicator storage, incident grouping (shared indicators within 14 days), ATT&CK mapping, device risk and STIX export.

### 4.1 Components

| Component         | Technology                                    | Role                                                                     |
|-------------------|-----------------------------------------------|--------------------------------------------------------------------------|
| Backend           | Python 3.12, FastAPI, SQLAlchemy, Alembic     | /analyze, SOC routes, agent and extension endpoints                      |
| Database          | SQLite (single PC) or PostgreSQL (Docker LAN) | Scans, Findings, indicators, incidents, devices                          |
| Console           | React 19, MUI, i18next, Vite                  | Nine pages in Arabic and English, light and dark                         |
| Web proxy         | Node server.mjs / nginx (LAN)                 | Same-origin API allowlist, sessions, rate limits, CSP; holds the API key |
| Windows agent     | Python, Windows                               | Collects host, network and malware Findings and sends them in batches    |
| Browser extension | Chrome Manifest V3                            | Checks the current link against the paired local server                  |
| Mobile app        | PWA manifest + service worker                 | Install from the browser; “Share to ETIS” from SMS, mail and chat apps   |

### 4.2 Deployment profiles

1.  **Single PC:** Install-ETIS.ps1 and Start-ETIS.ps1 start the backend on 127.0.0.1:8000 and the console on 127.0.0.1:5173.

2.  **Office LAN:** Docker Compose runs the backend, PostgreSQL, the web proxy and nginx with TLS on port 8443; agents and phones on the LAN connect to it. Secrets live only in an ignored .env. The stack was built and tested live on 22 December (section 9.1).

## 5. Detection engines

ETIS has five engines. The phishing engine decides the user-facing verdict; the other four emit Findings that the shared core correlates into incidents.

| Engine                                    | Input                             | Method                                                                                                                               | Output                                                 |
|-------------------------------------------|-----------------------------------|--------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------|
| phishing                                  | SMS, email text, URL, sender type | Rules + brand registry + offline blocklists + URL model + text model                                                                 | LOW / MEDIUM / HIGH verdict, reasons, advice, Findings |
| phishing.payment_rules + email auth check | .eml headers and body             | SPF, DKIM, DMARC and ARC results; payment-detail-change and provider-claim rules                                                     | Findings (never changes the verdict)                   |
| host.windows                              | Exported Windows event logs       | 12 native rules (H1–H4, H6–H13) and 544 Sigma candidates, evaluated in an in-memory SQLite table                                     | Findings with ATT&CK techniques                        |
| network.windows                           | DNS-Client and firewall logs      | 9 rules designed (N1–N9), 5 ship: C2 IP list, indicator store, URL model on domains, DGA, DNS tunnelling | Findings                                               |
| malware.files                             | PE files on disk                  | Layer a: hash lists; layer b: YARA (signature-base); layer c: static-feature model on EMBER2024 features                             | Findings per file                                      |

### 5.1 Phishing engine

1.  **Rules and patterns.** IP hosts, userinfo, non-standard ports and punycode alert on their own; other URL patterns are observations that support a verdict.

2.  **Brand registry.** Egyptian banks, wallets and telecoms with their verified domains and official phone numbers, drawn from documented sources. A look-alike claim of a registered brand is decisive, and the advice shows the brand’s official contact.

3.  **Offline blocklists.** PhishTank and OpenPhish feeds, refreshed safely by a worker with rollback; lookups never touch the network.

4.  **URL model.** A LightGBM classifier on the host and path only (queries and fragments excluded from model input), at the frozen threshold 0.98707. Its support is ordinary: it can raise a scan to MEDIUM, and to HIGH with another signal.

5.  **Text model.** A TF-IDF LightGBM model over normalised Arabic and English windows. A text-only HIGH needs corroboration from another signal, otherwise it becomes MEDIUM.

The verdict is the highest supported tier. The scanner also accepts what the SMS showed as sender (company name, short code or mobile number), because a bank name sent from a personal mobile number is itself a warning sign.

### 5.2 Host engine

Native rules target what most often hits Egyptian users and small offices: password guessing and spraying against RDP (H1, H2), new local or admin accounts (H3, H4), new services and scheduled tasks (H6, H7), cleared logs (H8), RDP from outside (H9), Defender disabled (H10), Office starting a shell (H11), shadow-copy deletion (H12) and run-as abuse (H13). Sigma candidates cover suspicious PowerShell (H5) and refine others. Combinations raise severity, never create new kinds.

Only the 14 rules that passed the gates (section 8.5) run. Since 22 December `import_host.py` applies them to event logs the user exported, stores Findings with keyed device and account references, and shows them in the console with the coverage of every rule. A rule whose events Windows did not record is marked “little or no data” or “not visible”, never “nothing found”. An incident opens only when a Finding of medium severity or higher shares an address, link or file hash; a new administrator or a cleared log is shown as a Finding only.

### 5.3 Network engine

The network engine works without packet capture: only logs Windows already keeps. Popular domains (Tranco top 100,000) are only an exclusion; nothing is marked safe. Five of the eight candidate rules passed the gates and run: N1 (C2 IP list), N3 (indicator store), N4 (URL model on domains), N5 (DGA-like names) and N8 (DNS tunnelling). It reuses the frozen URL model on queried domains and the ETIS indicator store, so a phishing domain seen in an SMS and later queried by a PC joins the same incident.

### 5.4 Malware engine

Files are hashed (SHA-256, SHA-1, MD5) and checked against offline lists, then YARA rules, then the static model. The model candidates are logistic regression (LR) and two LightGBM settings (L1, L2) on the 2,568 EMBER v3 features extracted locally by the pinned thrember code. The product never executes a scanned file.

Windows Defender already scans every file in real time, so the file engine is positioned as a second opinion beside it. What it adds is 5,175 pinned YARA rules whose matches become findings and incidents with ATT&CK techniques, which free Defender does not do.

### 5.5 Egypt detection pack

ETIS turns 15 attack methods documented in Egypt into detection rules. Each rule has an id (egy\_\*), a detection type, the engine that runs it and its logic; sources were re-checked on 20 December 2026 and are listed in docs/design/egypt-threat-landscape-v1.md.

| Type              | Rules                                                                                        | What fires                                                               |
|-------------------|----------------------------------------------------------------------------------------------|--------------------------------------------------------------------------|
| Text rule         | 9: bank, wallet, traffic fine, parcel, job, investment, WhatsApp code, prize, document share | intel.egypt finding beside a phishing finding                            |
| Indicators        | Predator (12 domains), Egypt Post / Smishing Triad (3 domains, 58 IPs)                       | Blacklist match in /analyze; indicator-store match in the network engine |
| Host rules + YARA | Ransomware (e.g. LockBit at Fawry, 2023)                                                     | Host rules H2, H4, H8, H9, H11, 8 Sigma rules, YARA                      |
| Not covered       | HTTP traffic injection (AdHose)                                                              | None: Windows logs do not show web redirects, and rule N9 did not ship   |
| GPS rule          | GNSS interference                                                                            | GPS track check (5.6)                                                    |
| Not covered       | Pre-installed phone malware, DDoS                                                            | Nothing; stated, not claimed                                             |

A text rule normalises Arabic (diacritics removed, alef, yaa and taa marbuta unified, Arabic digits mapped) and applies all/any regular expressions or a named function. The traffic-fine and parcel rules do not fire when every link goes to the official host (ppo.gov.eg). The intel.egypt finding (finding-v1, kind egypt_threat_pattern, severity low, single signal) is emitted only beside a phishing finding for the same scan, so a LOW scan never creates one. It copies that finding’s hash-only indicators, so both join one incident, and carries the matched rules’ ATT&CK techniques and a recommended action per rule. The verdict parity gate still passes: findings never change the /analyze result.

The 73 published indicators (Citizen Lab 2023; DeXpose 2025) are stored de-fanged and imported into the blacklist as source egypt_intel by data/scripts/import_egypt_iocs.py. Because the indicator store also feeds the network engine, the import had to wait for the network measurement of 23 December.

On the 28,429 real Egyptian SMS of section 8.4 (21 December 2026, one run), the text rules matched none of the 25,105 legitimate messages (0.00%) and 257 of the 3,324 spam messages (7.73%), most of them fake job offers; per-rule counts are in evaluation/reports/2026-12-egypt-threat-landscape-v1/RESULTS.md.

### 5.6 GPS track check

GNSS interference is documented near Port Said and the Suez Canal since 2018 (U.S. MARAD advisories) and over the Cairo FIR, most of all Sinai, since October 2023 (NANSC at ICAO MID). Software cannot stop radio jamming or spoofing, so ETIS detects it after the fact. It reads a track a phone, tracker or ship system already recorded (GPX, NMEA or CSV) and flags position jumps of 20 km or more within a minute, speeds impossible for the platform, time running backwards, a position frozen while moving, and sudden loss of satellites or accuracy. Nothing is stored. No labelled Egyptian GPS dataset exists, so no accuracy figure is claimed. Design: docs/design/gps-track-check-v1.md.

## 6. Implementation

The system was built in small, reviewed branches between July and December 2026, with parallel AI coding agents under fixed repository rules (CLAUDE.md): tests and freeze checks must pass before main moves, no force-push, owner data never enters git.

### 6.1 Backend and core

- **Core v1 (18 Nov):** finding-v1, hash-only indicators, incidents, ATT&CK v20.0 mapping, retention. A parity gate replays 153 existing inputs with Findings off and on to prove verdicts did not change.

- **Core v2 (30 Nov):** de-fanging shared by backend and console, STIX 2.1 export, 73 bilingual recommended actions (drafts until reviewed), device-risk-v1, server-wrapped device references and the LAN agent endpoints.

- **Model integrity:** pickle-based model files load only when their SHA-256 matches ml/models/TRUSTED_ARTIFACTS.json (added after the security scan, chapter 9).

### 6.2 Windows agent

The agent runs the host, network and malware engines on each PC without administrator rights by default, pseudonymises device and account names with HMAC before sending, and pairs with the server once using a one-time code. Batches hold at most 100 Findings and 512 KB, travel over HTTPS with a pinned server certificate, and wait in a bounded offline queue (14 days) when the server is unreachable. It installs no service, scheduled task or startup entry: the user runs it.

### 6.3 Browser extension

A Manifest V3 extension for Chrome and Edge sends only the link the user chooses to the local server on 127.0.0.1, after a one-time pairing. It never sends page content and shows the verdict in a banner and popup in Arabic or English.

Since 24 December the extension also covers the later steps of a phishing attack. It recognises fields that ask for a password, card number, security code, card PIN, one-time code or national ID from their type and labels, never from what is typed, and warns when the user enters such a field. The user can turn on automatic protection, which is off by default and needs access to all sites; otherwise it works after a click on “Check current tab”. It warns and does not block. On invented test pages it found 48 of 48 sensitive fields and marked none of 70 others; the same author wrote the pages and the rules, so this is not an estimate for real sites. The false-alarm check on ordinary pages has not been done yet (evaluation/page-fields-v1/RESULTS.md).

### 6.4 Console and Egyptian redesign

The React console has eleven pages: Live analysis, Threat feed, Statistics, Incidents, File scans, Network (Windows), Host (Windows), Devices, Indicator search, ATT&CK coverage and GPS check. The December redesign gives it an Egyptian identity while keeping every accessibility check green:

- Papyrus cream, lapis, gold and terracotta palette; every text pair at or above 5.4:1 contrast.

- Marcellus headings and Cairo body text, bundled locally (no font CDN).

- A cartouche logo and a gold zig-zag border in the header.

- A pharaonic guardian robot that mirrors the scan state: calm teal eyes when idle, gold while scanning, green for LOW, amber for MEDIUM, and red angry eyes, danger rays and an alarm pulse for HIGH.

- Carved backgrounds of security hieroglyphs: Eye of Horus (monitoring), ankh-key (encryption), scarab shield (protection), cartouche lock (access control), djed (integrity), maat feather (verification), shield (defence), was sceptre (authority).

- All motion stops for users who ask for reduced motion.

### 6.5 Mobile app

The console is an installable Progressive Web App. On Android, once installed, ETIS appears in the share sheet of SMS, WhatsApp, Gmail and the browser; sharing opens the scan form already filled in, and nothing is analysed until the user presses Analyze. A service worker caches only the console’s own static files and never an API request. Installation needs a trusted HTTPS origin, which the Docker LAN profile provides on port 8443.

## 7. Evaluation method

Every engine was evaluated under a selection rule written and hashed before any result was seen, so no threshold or rule could be tuned on the numbers it is judged by.

### 7.1 Frozen selection rules

1.  The design’s evaluation section is copied to selection_rule.md and its SHA-256, plus the hashes of every pinned input, go into FREEZE.json.

2.  Tests fail if the design text and the frozen copy differ, or if any pinned input changes.

3.  A change after freezing is a dated amendment, approved by the owner, that states whether any result had been seen. Seven malware, five host and five network amendments were recorded this way.

4.  Each rule fixes the candidates, the splits, the threshold rule, the gates every shipped item must pass and the tie-breakers. What fails a gate does not ship, and the report says so.

### 7.2 Data

| Engine        | Development data                                                                                                                 | Benign data for false-alarm gates                              | Sealed / not used                                                      |
|---------------|----------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------------|------------------------------------------------------------------------|
| Phishing text | Two public corpora (Kaggle Arabic phishing; Salloum–Gaber bilingual), each held out in turn; 12 invented everyday probes         | Legitimate messages in those corpora                           | Genuine Egyptian SMS: none available (count 0)                         |
| Phishing URL  | ETIS URL set; PhreshPhish (url, label, target, date, lang only)                                                                  | 91,260 PhreshPhish and 2,916 ETIS benign URLs                  | PhreshPhish official test used for thresholds only, never for training |
| Host          | EVTX-ATTACK-SAMPLES, 277 samples split by content hash (136 development, 141 report)                                             | The owner’s own PC event logs                                  | Report half, measured once at the end                                  |
| Network       | EVTX-ATTACK-SAMPLES network events; Feodo Tracker list                                                                           | The owner’s PC DNS-Client and firewall logs (14 to 23 Dec; firewall from 19 Dec) | —                                                                      |
| Malware       | EMBER2024 Win32, Win64 and .NET, weeks 1–44 train, 45–48 calibration, 49–52 validation (2.34 million files after de-duplication) | Every PE file on the owner’s PC                                | Weeks 53–64 and the challenge set                                      |

### 7.3 Owner-PC benign corpora

False alarms are measured on the owner’s own Windows PC, with consent, processed only locally. Only aggregate counts are committed; the reports say “one owner PC, one user’s habits”. The owner reviews each alerting rule and labels it benign-explained, unexplained or suspected-malicious; unexplained alerts count as false alarms.

### 7.4 Gates

- **Text:** an equal-weight loss over mean source miss rate, mean source false-alarm rate and the share of 12 everyday probes flagged, plus a local CPU latency gate.

- **URL:** own-model and incremental false-positive limits on benign URLs, then highest integrated recall.

- **Host:** per-rule benign alerts at most ⌊N/7⌋ over N host-days, invented unit tests pass, the rule fires on its ATT&CK samples, and CPU p95 at most 60 s per 100,000 events.

- **Network:** the same shape as host, with rules that cannot run on the benign corpus never shipping.

- **Malware:** validation FPR at most 0.1% at the calibrated threshold, owner-PC false alarms at most ⌊N/1,000⌋, runtime and published feature parity, and p95 at most 1 s per file.

## 8. Results

The phishing text and URL models ship with measured gains; the malware model passed its validation gates; the host, network and malware owner-PC measurements are complete, and what failed does not ship.

### 8.1 Text model (26 Oct 2026)

Seven candidates were compared under the frozen loss (lower is better). TF-IDF LightGBM was selected.

| Candidate                      | Mean held-out miss rate | Mean held-out false-alarm rate | Everyday probes flagged /12 | Loss      | CPU p95 (ms) | Latency gate |
|--------------------------------|-------------------------|--------------------------------|-----------------------------|-----------|--------------|--------------|
| **TF-IDF LightGBM (selected)** | 0.181                   | 0.122                          | 2                           | **0.157** | 1.5          | Pass         |
| BiLSTM                         | 0.131                   | 0.166                          | 5                           | 0.238     | 20.3         | Pass         |
| Word+char TF-IDF logistic      | 0.096                   | 0.074                          | 8                           | 0.279     | 3.2          | Pass         |
| Char TF-IDF logistic           | 0.099                   | 0.145                          | 8                           | 0.303     | 2.1          | Pass         |
| Char TF-IDF calibrated SVM     | 0.088                   | 0.335                          | 8                           | 0.363     | 3.1          | Pass         |
| MARBERTv2 (3 seeds)            | 0.106                   | 0.433                          | 6/6/4                       | 0.328     | 2,398        | Reject       |
| CAMeLBERT-DA (3 seeds)         | 0.093                   | 0.576                          | 9/7/6                       | 0.427     | 2,470        | Reject       |

The selected model misses more phishing than the transformers (18.1% against about 10%), a trade-off the equal-weight objective accepts for far fewer everyday false alarms and a 1,600-fold lower latency. No candidate ever flagged an everyday probe as HIGH.

### 8.2 URL model (23 Oct 2026)

| Configuration                                    | PhreshPhish recall      | PhreshPhish false positives | ETIS recall         | ETIS false positives |
|--------------------------------------------------|-------------------------|-----------------------------|---------------------|----------------------|
| Before (model as corroboration only)             | 2,205 / 76,800 (2.9%)   | 206 / 91,260                | 94 / 5,973 (1.6%)   | 8 / 2,916            |
| **After (host/path LightGBM, ordinary support)** | 32,474 / 76,800 (42.3%) | 227 / 91,260                | 764 / 5,973 (12.8%) | 14 / 2,916           |

The model itself adds 21 false positives in 91,260 benign PhreshPhish URLs and 6 in 2,916 ETIS benign URLs. All 88 query/path probes and 17 legitimate-host probes stay LOW.

### 8.3 Malware model (validation, weeks 49–52)

Thresholds were set on calibration weeks at 0.1% false-positive rate, then applied once to validation (90,000 benign and 90,000 malicious files).

| Candidate                                    | Validation detection rate | Validation false-positive rate | False positives |
|----------------------------------------------|---------------------------|--------------------------------|-----------------|
| L2: LightGBM (128 leaves, learning rate 0.1) | 85.8%                     | 0.081%                         | 73              |
| L1: LightGBM (default)                       | 84.8%                     | 0.107%                         | 96              |
| LR: logistic regression (C = 0.01)           | 37.3%                     | 0.111%                         | 100             |

Run 1 on the owner PC was recorded as a failed run because a library mismatch broke feature extraction on 62% of files; amendment 7 re-pinned the signature library. Run 2 (2 and 19–20 December) is valid: 56,619 distinct PE files, feature_error 0, parity verified on 1,546 of 1,551 compared files. L1 and L2 passed gates 1–4 (20 owner-PC false alarms each, limit 56) but failed gate 5: end-to-end p95 was 1.47 s against 1.0 s, almost all of it feature extraction (1.39 s). The model therefore does not ship (M0). YARA ships 5,175 of 5,179 rules; the 4 rules that alerted on the owner PC are removed. Hash lists do not ship because their step was blocked.

### 8.4 Genuine Egyptian SMS spot check (18 Dec 2026)

The first real Egyptian SMS run through ETIS: 10 messages from the owner’s phone, labels fixed and hashed before scoring, one valid run on the release build. All 4 scams were flagged; 2 of 6 legitimate marketing messages were also flagged; no message reached HIGH.

| Group                                                                                                             | Messages | Flagged (MEDIUM or HIGH) | HIGH |
|-------------------------------------------------------------------------------------------------------------------|----------|--------------------------|------|
| Scams (account-suspension call-back, SHEIN and Amazon job offers via WhatsApp, “earn 2,000 EGP a day” short link) | 4        | 4                        | 0    |
| Legitimate (ECA awareness, Orange and OrangeCash offers, Air France, a clothing shop, a pharmacy)                 | 6        | 2                        | 0    |

The scams stayed at MEDIUM because a text-only HIGH needs corroboration, and their links (wa.me, rb.gy) are shared or shortener domains ETIS does not judge by name. The two false alarms came from the text model alone, one on an Orange offer whose link is Orange’s own verified domain. Two candidate rules follow (brand-verified links from a company sender; a mobile sender plus a foreign WhatsApp number plus a daily-salary offer), but they need a new frozen rule and new data before any change. Since 19 December the console shows them as explanation-only “Sender checks” under the verdict (for example “a WhatsApp link leads to a number outside Egypt”); a test confirms they never change the verdict. The first run of this check used an empty blacklist and is recorded as a failed setup (evaluation/reports/2026-12-genuine-sms-v1).

**Sender-consistency v1 (C1 shipped, C2 off).** The spot check and published evidence point the same way: about 92% of reported SMS scams come from phone numbers rather than sender names (Timko et al., 2025), and the Central Bank of Egypt warned in October 2026 about fake job offers promising large pay. Two candidate rules follow: C1 lets an easy-money job offer with a shortened link or a foreign WhatsApp number corroborate a text-model HIGH; C2 drops an uncorroborated text-model alert when every link is a verified official brand domain. Their gates were frozen on 19 December before any evaluation data was seen, and they are evaluated once on the Arabic SMS Spam Dataset (AASTMT, Zenodo 10.5281/zenodo.24934692, CC BY 4.0): 28,429 real SMS from phones in Egypt, 25,105 ham and 3,324 spam. That run also gives the first large real-world Egyptian false-alarm rate for ETIS.

Results (19 December 2026, one run, nothing tuned): the current policy flagged 474 of 25,105 legitimate messages (1.89%), none at HIGH, and 985 of 3,324 spam messages (29.6%), 63 at HIGH. On the dataset’s own 10% holdout the false-alarm rate was 2.07% (52 of 2,511). C1 raised 4 spam messages and no legitimate message to HIGH, so it passed its gate and now runs by default. C2 lowered 125 spam messages and no legitimate message, so it failed its gate and stays off. The labels are ham and spam, not phishing, so the spam figure measures unwanted messages in general, including promotions.

### 8.5 Host engine

On 9 owner host-days (186,618 events), 12 native rules and 556 candidates were gated. Gate 4 first failed (CPU p95 65.3 s against 60 s) because the measurement overlapped a full test run, so amendment 5 allowed exactly one quiet-machine re-measurement. On 19 December that re-measurement gave a p95 of 28.787 s over 5 runs (background CPU 2–6%), and the unchanged gate script shipped 14 rules: 6 native (H2, H4, H7, H8, H9, H11) and 8 Sigma. 113 Sigma candidates never ship because their log sources are not visible on the owner PC. The report half of the samples has not been measured.

### 8.6 Network engine

The single benign export was measured on 23 December: 524,706 DNS records and 436,525 firewall records. Firewall logging had started only on 19 December, so both logs cover just **2 full device-days**, and the frozen limit was therefore 0 false alarms per rule. N6 (periodic connections, 5), N7 (unusual ports, 14) and N9 (rare first-seen destinations, 514) alerted on those days and do not ship. The owner had not labelled them; they were counted as false alarms, the strictest choice. N1, N3, N4, N5 and N8 had none and ship, with confidence capped at a single signal.

This is weak evidence: 2 days of one PC, no attack sample for any rule, one address in the C2 list, and an empty indicator store, so N3 could not have alerted. Two amendments were needed on the day. Amendment 4 fixed a crash on DNS names with underscores before any result existed. Amendment 5 was approved **after** the speed gate had failed (slowest run 173.5 s against 120 s, with identical runs between 79 s and 174 s): it allowed one re-measurement on a prepared PC, which passed at 81.0 s. The cause of the slow runs was not proven.

### 8.7 Status of the final measurements

| Engine               | Ships today                                                       | Last step                                         | Result folder                                        |
|----------------------|-------------------------------------------------------------------|---------------------------------------------------|------------------------------------------------------|
| Phishing text        | Yes: TF-IDF LightGBM                                              | Done                                              | evaluation/reports/2026-10-v5                        |
| Phishing URL         | Yes: host/path LightGBM                                           | Done                                              | evaluation/reports/2026-10-v4                        |
| Malware              | YARA: 5,175 rules. Model: no (gate 5, p95 1.47 s). Hash lists: no | Done (20 Dec, run 2 and step 11)                  | evaluation/reports/2026-11-malware-v1                |
| Host                 | Yes: 14 rules (6 native, 8 Sigma)                                 | Done (19 Dec, gate 4 p95 28.8 s)                  | evaluation/reports/2026-11-host-v1/step9             |
| Network              | Yes: 5 rules (N1, N3, N4, N5, N8), 1 list                         | Done (23 Dec, 2 device-days, gate 4 p95 81.0 s)   | evaluation/reports/2026-11-network-windows-v1/step9  |
| Egypt detection pack | Yes: 9 text rules, 73 indicators (imported by the operator)       | Done (match rates on 28,429 real SMS)             | evaluation/reports/2026-12-egypt-threat-landscape-v1 |
| GPS track check      | Yes: detection only                                               | Done (20 Dec)                                     | docs/design/gps-track-check-v1.md                    |

These are the final figures of version 1.

## 9. Testing and security assessment

The 20 December release passes 2,918 backend tests (13 skipped for optional dependencies), 89 frontend unit tests, i18n parity, and the axe accessibility audit on every console page in Arabic and English, light and dark. The three freeze checks (host, network, malware) pass. A fresh-install test from a clean clone passed 2,777 tests with 37 skips (optional data and extras absent); it found two tests that failed without optional data, which were fixed to skip.

After the host engine was connected on 22 December, the suite passes 2,877 backend tests on the development PC on 23 December, with the network rules included (29 skipped because optional packages or data were not installed there).

### 9.1 Test strategy

- **Unit and integration tests** on isolated databases, with invented data only; no real message, phone number or owner log appears in a test.

- **Freeze tests** that fail if a frozen rule, input or hash changes.

- **Parity tests** that replay existing inputs to prove a new layer (Findings, de-fanging, agents) does not change any verdict.

- **Proxy tests** that start the real server.mjs and check the API allowlist, origin, session and rate limits.

- **Accessibility tests** with Playwright and axe-core across all routes, languages and themes.

- **End-to-end demo script** (docs/demo/DEMO-SCRIPT.md) covering install, scan, incident and agent flows in five minutes.

- **Live Docker test** (22 December, invented data and temporary keys): 39 checks on the running LAN stack, covering PostgreSQL migrations, HTTPS, 11 scans equal to a local installation, a Windows agent that paired, sent Findings and was refused after revocation, and backup, refusal of a wrong key and restore. The first run failed, and eight deployment faults that offline contract tests had not found were fixed, one of them in the feed worker’s health check. The feed worker was tested with an invented feed; its real downloads and access from a second PC were not tested.

- **First outside test** (23 December): one person who is not on the team installed ETIS from the public GitHub ZIP on their own Windows PC, using only the written guide, and reported the results. The installation finished without errors once they found the inner folder of the ZIP. Of 4 real legitimate messages, 3 were LOW and 1, a Steam Wallet gift-card code without a link, was MEDIUM: a false alarm. The guide’s invented scam was HIGH and its invented normal message LOW. The tester had no real scam messages, so this says nothing about detection. They found the reasons clear, no page hard to use and the Arabic natural. One tester and 4 messages give no false-alarm rate, and this does not replace the Arabic review.

### 9.2 Security scan of ETIS itself

ETIS was scanned with Bandit, Semgrep (local community rules), pip-audit, npm audit and Gitleaks over all 219 commits. Nothing was sent to an online service.

| Finding                                                                         | Severity       | Outcome                                                                                                                         |
|---------------------------------------------------------------------------------|----------------|---------------------------------------------------------------------------------------------------------------------------------|
| Runtime models loaded with pickle/joblib could run code if a file were replaced | Medium         | Fixed: SHA-256 of every pickle-based model is pinned and checked before loading                                                 |
| Vite 8.2.0 dev server advisories (7, incl. network-exposed RCE)                 | Critical (npm) | Fixed: upgraded to 8.4.4; npm audit clean                                                                                       |
| MD5/SHA-1 objects in the malware hasher                                         | High (tool)    | False positive: file identifiers only; marked usedforsecurity=False                                                             |
| CSP allowed Google Fonts hosts                                                  | Low            | Fixed: fonts bundled, CSP 'self' only                                                                                           |
| signify 0.7.1 (CVE-2025-70887)                                                  | High           | Accepted: pinned by malware amendment 7, used only for feature extraction on the owner PC, never for trust decisions            |
| Dynamic SQL identifiers                                                         | Medium (tool)  | False positive: identifiers regex-checked and quoted; values bound                                                              |
| 27 Gitleaks matches                                                             | —              | False positives: invented test values, file hashes, attacker tokens inside phishing URLs in datasets. No real secret in history |

The full report is in docs/security/SECURITY-SCAN-2026-12-18.md. Dynamic testing (for example Strix) is limited to the Docker LAN demo instance.

## 10. Discussion, limitations, ethics and legal

ETIS shows that a small team can build a useful, explainable, local threat intelligence system for Egyptian users; its main weakness is evidence, not engineering.

### 10.1 What worked

- **Frozen selection** prevented quiet re-tuning and made every result reproducible from hashed inputs; it also forced honest “nothing ships” outcomes (the first host and network speed gates) instead of moved goal-posts.

- **One Finding format** let unrelated engines corroborate each other: a domain from an SMS and a DNS query from a PC join one incident.

- **Local-first design** removed most privacy risk: no message, link or file leaves the user’s machines.

### 10.2 Limitations

1.  **Very few genuine Egyptian SMS.** Selection used two public corpora and 12 invented probes; the only real Egyptian SMS are the 10 in the spot check (8.4), too few to estimate accuracy. The sealed final test has not been run.

2.  **Exposed development evidence.** Several selections reused data already seen; none is an independent final validation.

3.  **One owner PC.** Every benign corpus is one PC and one user’s habits; an office or a family PC will differ.

4.  **Artificial malware balance.** EMBER2024 weeks are exactly 50% malicious, and its labels come from antivirus aggregation; precision-like figures would not transfer.

5.  **Text-model trade-off.** The selected model misses about 18% of held-out phishing; the rules, brand registry and URL model cover part of that gap.

6.  **Ordinary English messages.** The text model often warns on short, harmless English messages. After the outside test (9.1), invented examples were scored against its warning threshold of 0.101: “Your library book is due on Sunday.” scored 0.551, “Your pharmacy order is ready for pickup.” 0.311 and a Steam Wallet code message 0.551. The model scores words and word pairs, and in such messages it recognises only a few common ones, such as “your” and “code”. Without other evidence the verdict stays MEDIUM, never HIGH. These examples are probes, not a rate. The model and threshold were not changed.

7.  **Coverage without admin rights.** The agent sees fewer logs without administrator rights, and reports that coverage honestly rather than guessing.

8.  **Phishing pages can avoid the page check.** ETIS cannot prove that a page is real. It knows 37 official domains, cannot read fields inside embedded frames of other sites, and a page can draw a field that is not a normal input. The extension works in desktop browsers only.

### 10.3 Ethics and law

- Only data the user owns is analysed, with consent; this follows Law 175/2018 on IT crimes, which prohibits unauthorised access.

- PDPL 151/2020: data minimisation (hash-only indicators, aggregates-only evaluation), pseudonymised devices and accounts, local storage and retention limits.

- Suspected phishing links are never visited, and no data is sent to third-party analysis services.

- Every invented example is labelled as invented; no generated text is presented as a real Egyptian SMS.

- Dataset licences are recorded in docs/data-licences.md; restricted research data stays out of git.

- The project licence (AGPL-3.0 is proposed) awaits the team’s decision.

## 11. Conclusion and future work

ETIS delivers a working, local, bilingual threat intelligence platform: a phishing scanner with Egyptian brand knowledge and measured URL and text models, four further engines behind one Finding format, incidents with ATT&CK and STIX, a LAN agent, a browser extension, an installable mobile app and an Egyptian-themed accessible console. Its evaluation is deliberately conservative: what has not passed a frozen gate does not ship.

### 11.1 Future work

1.  **Real Egyptian SMS evaluation:** collect consented, de-identified Egyptian SMS and run the sealed final test once. Label them with three separate fields — sender status (verified, unverified, confirmed unauthorised), message category (legitimate, marketing, spam, phishing, scam) and risk level — and turn the explanation-only sender checks into a pre-registered rule.

2.  **Scam-call (voice) detection:** extend detection to phone scams that impersonate banks and wallets.

3.  **Native mobile protection:** an Android app that checks incoming SMS on the device, beyond the share target.

4.  **More benign corpora:** office and family PCs for host, network and malware false-alarm gates.

5.  **Ordinary English messages:** add harmless English messages to the training data and evaluate the new model under a new frozen rule.

6.  **Reviewed recommended actions:** finish the Arabic and English review of the 73 action texts so they show by default.

7.  **Community sharing:** a consented, CC0 community-report flow and STIX/TAXII exchange with EG-CERT-style partners.

## References

1.  MITRE. [ATT&CK STIX 2.1 data, Enterprise and Mobile v20.0](https://github.com/mitre-attack/attack-stix-data).

2.  [PhreshPhish dataset](https://huggingface.co/datasets/phreshphish/phreshphish) (url, label, target, date and lang columns only).

3.  FutureComputing4AI. [EMBER2024 code](https://github.com/FutureComputing4AI/EMBER2024) and [dataset](https://huggingface.co/datasets/joyce8/EMBER2024).

4.  SigmaHQ. [Sigma rules, release r2026-07-01](https://github.com/SigmaHQ/sigma/releases/tag/r2026-07-01) and [pySigma SQLite backend](https://github.com/SigmaHQ/pySigma-backend-sqlite).

5.  S. Bousseaden. [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES).

6.  F. Roth. [signature-base YARA rules](https://github.com/Neo23x0/signature-base).

7.  abuse.ch. [Feodo Tracker IP blocklist](https://feodotracker.abuse.ch/blocklist/).

8.  [PhishTank](https://phishtank.org/terms.php) and [OpenPhish](https://openphish.com/terms.html) feeds and terms.

9.  [Tranco list of popular domains](https://tranco-list.eu/).

10. [Arabic phishing dataset (Kaggle)](https://www.kaggle.com/datasets/sultannizar/arabic-phishing-dataset).

11. Library of Congress. [Egypt: Personal Data Protection Law No. 151 of 2020](https://www.loc.gov/item/global-legal-monitor/2020-10-29/egypt-data-protection-law-enters-into-force/).

12. IETF. [RFC 7208 SPF](https://www.rfc-editor.org/rfc/rfc7208), [RFC 6376 DKIM](https://www.rfc-editor.org/rfc/rfc6376), [RFC 7489 DMARC](https://www.rfc-editor.org/rfc/rfc7489), [RFC 8617 ARC](https://www.rfc-editor.org/rfc/rfc8617).

13. Unicode. [UTS \#39 Security Mechanisms](https://www.unicode.org/reports/tr39/) and [UTS \#46 IDNA](https://www.unicode.org/reports/tr46/).

The full bibliography is docs/references.bib; data licences are in docs/data-licences.md.

## Appendix A. Repository map

| Path               | Contents                                                                          |
|--------------------|-----------------------------------------------------------------------------------|
| backend/app        | FastAPI app, engines, core, agent server                                          |
| backend/tests      | 2,848 tests, invented data only                                                   |
| etis-frontend      | Console, proxy, PWA                                                               |
| browser-extension  | Manifest V3 extension                                                             |
| docs/design        | One design per engine and platform layer, including the Egyptian redesign and PWA |
| evaluation/reports | Frozen rules, FREEZE.json files and results per engine                            |
| docs/security      | Security scan report                                                              |
| docs/demo          | Five-minute demo script                                                           |

## Appendix B. How to run

1.  Single PC: ./Install-ETIS.ps1 -Start, then open http://127.0.0.1:5173/scan; stop with ./Stop-ETIS.ps1.

2.  LAN server: Docker Compose with TLS on port 8443 (docs/design/docker-lan-v1.md).

3.  Phone: open the LAN address over HTTPS, choose Install, then share any SMS or link to ETIS.

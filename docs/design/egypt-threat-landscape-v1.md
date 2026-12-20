# Egypt threat landscape v1

Date: 20 December 2026. Status: shipped as **explanation only**.

## 1. Why

ETIS is the *Egypt-Specific* Threat Intelligence System, so its threat intelligence should describe the
attacks that actually happen in Egypt rather than only global feeds (PhishTank, OpenPhish). This design adds a
sourced catalog of attack methods documented against people and organisations in Egypt. Each method is tied to:

- the official Egyptian warnings or published investigations that describe it;
- MITRE ATT&CK v20.0 techniques (checked against the bundled `data/external/attack/*-attack-20.0.json`);
- the ETIS checks that see it (text model, URL model, blacklist, brand registry, the secret-request and
  urgent-contact rules, sender checks, the C1 job-scam rule, host, malware and network rules).

## 2. Catalog

Source: `backend/app/data/egypt_threat_catalog.json` (`egypt-threat-catalog-v1`). It sits inside the backend
package so the Docker image carries it. Every entry has English and Egyptian-Arabic text for the method, its
warning signs and the official advice, plus at least one `https://` source with a publisher and a date.
On 20 December 2026 every source URL was returned by a live web search.

| ID | Method | Main sources |
|---|---|---|
| EG-BANK-IMPERSONATION | Fake bank employee: "update your data" / "account stopped"; asks for PIN, card or OTP | CBE (Sep 2026), NBE (Oct 2026), Al-Ahram Weekly (Jun 2026), Kaspersky survey (57% exposed to phishing in e-payments) |
| EG-INSTAPAY-WALLET | InstaPay or wallet "freeze" calls and links | CBE (Sep 2026), InstaPay (Mar 2026), Ministry of Interior arrests (Feb 2026) |
| EG-TRAFFIC-FINE | Fake traffic-fine SMS with a payment link | Ministry of Interior (Jun 2026), Cabinet (Jan 2026), Egypt Post (real link is only ppo.gov.eg/tr) |
| EG-POST-PARCEL | Fake Egypt Post parcel or shipping-fee message | Egypt Post (May 2025), hotline 16789 |
| EG-FAKE-JOB | Part-time job with daily pay, moved to WhatsApp, small "start" transfers | CBE (Oct 2026); ETIS Zenodo evaluation (C1) |
| EG-INVESTMENT-APP | Crypto / cloud-mining app with fixed daily profit (HoggPool, 2022–23, LE 19 M, 29 arrested) | Ministry of Interior via Egypt Today, CBS News, Al Jazeera |
| EG-WHATSAPP-CODE | WhatsApp takeover by asking for the 6-digit code | El Watan, Youm7, Al Jazeera Net |
| EG-FAKE-OFFER-PRIZE | Fake prize, gift or discount to collect card data | Cabinet (Jun 2026), CBE |
| EG-DOC-SHARE-PHISH | Fake Google/Dropbox document shares against NGOs (Nile Phish) | Citizen Lab and EIPR (2017) |
| EG-TARGETED-SPYWARE | Predator spyware via SMS/WhatsApp links and network injection | Citizen Lab (2023), NTRA/EG-CERT (Dec 2025) |
| EG-RANSOMWARE-ORGS | Ransomware and data extortion against Egyptian organisations | Positive Technologies (2025 landscape), Kaspersky (H1 2026: 8.3 M web attacks stopped in Egypt) |

| EG-ISP-TRAFFIC-INJECTION | HTTP traffic redirected to ads and crypto-mining at a Telecom Egypt demarcation point (AdHose, 2018) | Citizen Lab |
| EG-PREINSTALLED-MALWARE | Cheap Android phones sold with ad-fraud / Triada malware (2018, 2020) | Upstream via Dark Reading, Infosecurity Magazine |
| EG-DDOS | DDoS floods, mostly against telecom carriers (1H 2025) | NETSCOUT Egypt page |
| EG-GNSS-INTERFERENCE | GPS jamming and spoofing at Port Said / Suez Canal and over Sinai | MARAD 2018-004B, 2019-013; NANSC at ICAO MID; S&P Global |

Updated the same day: Fawry/LockBit (Nov 2023) was added to the ransomware entry, Smishing Triad to the Egypt Post
entry, and the 2019 OAuth phishing wave (Amnesty, Check Point "Eye on the Nile") to the Nile Phish entry.

Entries that describe host, network, radio or supply-chain attacks never match a message; they appear on the
Threat Feed page. Where ETIS has no engine for a threat (pre-installed phone malware, DDoS) the entry says
"not covered by ETIS" instead of claiming coverage. GNSS interference has no ATT&CK Enterprise/Mobile
technique, so its ATT&CK list is empty; ETIS covers it with the GPS track check (docs/design/gps-track-check-v1.md).

Not added because no Egyptian incident was found: hardware GPS supply-chain attacks, SCADA, smart meters,
AIS spoofing as a separate case, and the other hypothetical scenarios in the team's research notes.

## 3. Matching

`backend/app/engines/egypt_threats.py`:

- Arabic text is normalised (diacritics removed; أ/إ/آ→ا, ى→ي, ة→ه; Arabic digits→Latin) and lower-cased.
- Each entry has `all` / `any` regular expressions, or a named function (`job_scam` reuses
  `has_easy_money_offer`; `whatsapp_code` needs a code word, a WhatsApp word and a *request* word, so the genuine
  "Don't share this code" message does not match).
- Entries with `official_link_hosts` (traffic fine, Egypt Post) do not match when every link in the message goes
  to that official host (ppo.gov.eg), so a genuine fine notice is not labelled as the scam.
- At most three matches are returned, in catalog order.

## 4. What it changes

- `/analyze` returns a new `egypt_threats` list: id, Arabic and English name, official advice, ATT&CK IDs and the
  first source link. It is computed after scoring and **never changes** the verdict, score, decisive reason or
  supporting signals. A test checks this against `calculate_final_risk_score`.
- `GET /threats/egypt-landscape` returns the catalog without the match patterns. It is read-only and allowed
  through the console proxy for GET only.
- The console shows "Known scams in Egypt this resembles" under the verdict, and an "Egypt threat landscape"
  section at the top of the Threat Feed page, in Arabic (RTL) and English.

## 5. Why explanation only

Turning a match into a verdict rule would need a frozen rule and a dated evaluation, like sender-consistency v1.
The catalog patterns were written from public warnings, not tuned on data, so they stay as context.
`evaluation/egypt_threat_match_eval.py` measures how often each entry matches the real Egyptian ham and spam
in the locked Zenodo dataset. It is descriptive and has no gate. Its counts go to
`evaluation/reports/2026-12-egypt-threat-landscape-v1/match_rates.json` once the owner PC runs it.

## 6. Keeping it current

Add an entry only with an official Egyptian warning or a published investigation as its source. Re-check
source links before each release and update `catalog_version` and `sources_checked`. Do not add patterns that
need fetching a URL; URLs stay inert strings.

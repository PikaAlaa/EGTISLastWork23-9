# Local implementation handover — 8 October 2026

## 30 November 2026 core v2 and LAN agent server

Steps 1–10 of [the core v2 design](docs/design/core-v2.md) §6 are implemented; this note is step 11.
API details: [core v2 additions](docs/api-v2.md#core-v2-additions-november-2026).

- **De-fang (`defang-v1`).** `app/core/defang.py` and `etis-frontend/src/api/defang.ts` share
  `docs/design/defang-cases.json`. The console shows indicators only through `IndicatorValue`; a static
  check fails on raw rendering. The indicator lookup refangs its input. Stored values stay canonical.
- **STIX 2.1 export.** `data/scripts/export_stix.py`: offline, sockets blocked, never overwrites,
  deterministic ids from `ETIS_STIX_NAMESPACE`, TLP:AMBER by default. Only analyst-entered values,
  CC0-accepted confirmed community values (none can be recorded yet) and Feodo Tracker IPs are written;
  OpenPhish, PhishTank, scan-derived hash-only values and malware file hashes are only counted.
- **Recommended actions.** `recommended-actions-v1` (68 reason entries, 4 kind defaults, a fallback) in
  Arabic and English; every reason code declared by the engines in `engine_reason_codes()` is covered (`host.windows` joins when it emits Findings). All texts are
  `draft` and hidden unless `ETIS_SHOW_DRAFT_ACTIONS=1` until the reviewer named by the owner marks
  them `reviewed`. Shown in incident detail and the device Risk panel.
- **Device attribution.** `ETIS_SERVER_REF_KEY` wraps endpoint `hmac:` device and account refs into
  `srv:` before storage (migration `009_finding_devices`); `data/scripts/rewrap_device_refs.py` rewrites
  older rows once. Device refs never pivot incidents.
- **Device risk (`device-risk-v1`).** Fixed points by severity and confidence, 7-day full weight,
  per-engine windows of at most 30 days, +3/+6 cross-engine term; bands high/elevated/low/none.
  Computed when read, never stored, read by nothing else. Console Devices tab.
- **LAN agent server.** Migration `010_agent_devices`; `/agent/v1/pair|batches|heartbeat|unpair`
  (bearer token, privacy gate with per-engine evidence allowlists, 100 Findings and 512 KB per batch)
  and operator `/devices/*` (API key). Retention covers agent batches, sensor Findings and revoked
  devices. The operator routes are not yet in the console proxy allowlist.

Known gaps (30 November 2026):

- `device_status` in `/device-risk` is always `null`; it is not yet joined to `devices.status`.
- No console page manages agent devices yet; `/devices/*` must be called directly on the backend.
- No submission form records a community reporter's CC0 acceptance, so no community value is exported.
- The recommended-action texts await the Arabic and English review before they can be shown by default.

## 18 November 2026 core v1 platform

All 17 steps of [the core v1 design](docs/design/core-v1.md) §10 are implemented.

- **Findings.** `finding-v1` schema; categorical confidence; hash-only scan indicators.
  `/analyze` records findings in the scan's transaction behind `ETIS_FINDINGS_ENABLED`
  (default on). Verdicts, thresholds, the v4 URL candidate and the text model are unchanged.
- **Indicator store.** Copied from `blacklist_entries`/`feed_observations` by the worker
  after each refresh, expiry or rollback. Feed tables remain the lookup source.
- **Incidents.** Grouped by shared indicators within 14 days. Shared hosting, verified
  brand domains and the four official bank hotlines are excluded. Workflow, notes, merge,
  campaigns and campaign suggestions are available. Analyst actor is `local-operator`.
- **ATT&CK.** Pinned v20.0 Enterprise/Mobile STIX, fetched once with SHA-256
  verification, stored in ignored `data/external/attack/`, loaded into
  `attack_techniques`. Mapping `attack-map-v1` never uses `T1566.004` (voice) or the
  revoked `T1656`.
- **Retention.** Scan-derived findings and orphaned scan-only indicators are deleted
  with their scans, on SQLite as well. Incidents keep a `findings_expired` event.
- **Console.** Incidents, Indicator search (exact lookup only, community review when
  reports exist) and ATT&CK coverage (with the MITRE copyright statement). Arabic and
  English, RTL. Indicators are inert text.
- **Proxy.** Explicit SOC routes and methods are allowlisted; Host/Origin/session/rate checks are unchanged.
- **Engines.** `app/engines/registry.py` protocol and registry. `/health/ready` adds a
  per-engine report. Guide: [engine authors](docs/engine-authors.md).
- **Migrations.** `004_indicators`, `005_findings_incidents`, `006_attack_catalogue`.
  `001_baseline` skips core tables so a fresh PostgreSQL install creates them in order.

| Check | Result |
| --- | --- |
| Backend tests | 640 passed (includes the proxy spawned against a stub backend, migrations, parity gate) |
| Verdict parity gate | 153 existing inputs identical with findings off and on (real and fixture text model) |
| Database initialization, frontend build, oxlint | Passed after every step |
| Live local check | Scan → incident → note → indicator lookup → ATT&CK coverage through the proxy. Three console pages rendered in Chrome in Arabic and English with no console errors. Smoke rows removed afterwards. |

Remaining work and known limits:

1. PostgreSQL/Docker paths were not executed (Docker unavailable), as before.
2. The emitter extracts mobile numbers with the policy's own pattern, so 5-digit hotlines
   in message text are not extracted. Hotline exclusion is tested at the service level.
3. Shared-hosting exclusion works at registered-domain level (for example all of `google.com`), which is broader than the design.
4. The MITRE Terms of Use page was not re-read; `docs/data-licences.md` quotes the
   statement embedded in the STIX files.
5. Community-report promotion to the `manual` blacklist, a first non-phishing engine and
   adding `finding_ids` to `/analyze` remain separately approved later work.
6. The large frontend bundle warning (over 500 kB) predates this work.

Genuine Egyptian SMS final-test count remains 0. No sealed final test ran.

## 26 October text selection and deployment

Phase 2 selects and deploys the frozen TF-IDF LightGBM pipeline at its existing
eligible-validation threshold, with no refit or retuning. Primary loss: 0.156583;
new common-protocol CPU p95: 1.475 ms. All seven candidates were re-timed using
the same ordered 227 eligible validation messages and two-thread protocol. Both
transformers fail the 300 ms p95 gate on this PC. Historical timings and the
discarded incomplete eager-BiLSTM attempt remain separately disclosed.

The existing twelve invented probes change from 0 HIGH / 8 MEDIUM / 4 LOW to
0 HIGH / 2 MEDIUM / 10 LOW. The legacy `deployed_char.joblib` configuration path
now contains the selected LightGBM probability pipeline; its metadata and API
model identifier name the actual model. See the [Phase 2 report](evaluation/reports/2026-10-v5/REPORT.md)
and `ml/models/deployment_model.json` for evidence and artifact identity. The URL
deployment, September artifacts and frozen/reviewed evidence are unchanged.
No sealed final test; genuine Egyptian SMS test count remains 0.

## 17 October follow-up

**23 October replacement:** candidate `ee0ba9f0077c1fd140aa` is deployed with
`host_path` model input, threshold `0.9870690448552604`, and ordinary support.
The owner authorized rewriting 29 obsolete historical-artifact/policy test
expectations as query-safety and deployment-metadata checks. The full suite,
40 query tests, 23/7/15 replays, 17 hosts and 88 query/path probes pass. The
[release report](evaluation/reports/2026-10-v4/REPORT.md) records current checks
and the historical containment's recall cost. Historical promoters remain blocked.
No v4 evaluation rerun, threshold/selection change, push or merge.

Historical changes and measured checks are in the [v4 report](evaluation/reports/2026-10-v4/REPORT.md).
Rule v3 had replaced the v2 fallback with ordinary support from an existing full-URL
LightGBM, using the unchanged frozen calibration threshold. Its cohort-level gates
passed but did not establish query robustness. A pattern proposal chosen only
on PhreshPhish training/calibration passes the test FPR and replay checks. Its
substantial recall cost and six remaining brand-resemblance false alarms are
explicit in the report. The September text model/tokenizer and
frozen splits remain unchanged. The optional `sender_type` input adds supporting evidence only and
is not retained as an input field. Sourced payment, delivery and government registry
entries are documented in [brand sources](docs/brand-sources.md).

Raw snapshots and derived exports were removed from the current Git tree with their
local bytes retained. Use the [licence/recovery instructions](docs/data-licences.md)
for authorized research copies. Candidate binaries are local in `release-artifacts/`
with `MANIFEST.json`; a report copy of the hashes is committed. Historical copies
remain on GitHub unless public access is restricted or a separately authorized
history rewrite purges them. No rewrite or push was performed.

No sealed final test ran; genuine Egyptian SMS test count remains zero. The older
sections below are historical and their model/verification claims are superseded.

Current model evidence is in the [13 October review report](evaluation/reports/2026-10-v3/review-2026-10-13/REPORT.md). The older evaluation and selection claims below are historical. See [data licences](docs/data-licences.md) before publishing the preserved data.

The required engineering work has been implemented in this separate local copy.
**The full completion plan is not yet satisfied:** genuine-data evaluation, acceptance
approval and remaining detection weaknesses still need work. The original local review
base was `bd56f3b`. The user subsequently authorized publication to
`PikaAlaa/EGTISLastWork23-9`; see [repository integration notes](docs/repository-integration.md).
The source checkout's Mido-77 origin remains protected from pushes.

Open the running app: <http://127.0.0.1:5173/scan>.
Start/stop instructions and a fresh-install command are in [SETUP.md](SETUP.md).

## 9–10 October 2026 v3 follow-up

The text-only HIGH rule now requires a separate corroborating signal, the NBE probe
passes without an xfail, and an offline host-only lexical URL model is evaluated from
a pinned Tranco list and Public Suffix List. The original September data, deployed
model, tokenizer and reviewed baseline reports remain unchanged. The host-only URL
model uses LightGBM; the local text winner is character TF-IDF + logistic regression.
Text selection follows the frozen macro-F1/FPR/latency rule, with calibration also
reported; the final selection waits
for the MARBERTv2 and CAMeLBERT-DA runs. See the [v3 report](evaluation/reports/2026-10-v3/REPORT.md)
for exact metrics, source-held-out results, reproduction commands and limitations.
No final sealed test ran; authentic Egyptian SMS remains unavailable (count 0).
The twelve invented everyday probes now produce 0 HIGH, 8 MEDIUM and 4 LOW.
The sections below preserve the 8 October handover; use the v3 report for current results.

The review follow-up fixes validation reporting, the incomplete final candidate
comparison and platform-dependent dataset identity. All three candidates were
retrained locally on the same content and the character model remains selected.
See [validation results by source](docs/validation-by-source.md) and
[the review follow-up](docs/review-followup.md). These changes do not resolve the
known everyday-SMS false alarms or establish final accuracy.

The supplied reviewer follow-up inputs and captured outputs are now preserved with
checksums. [The portable replay](evaluation/FOLLOWUP.md) reproduces 23/23 detection
cases, 7/7 robustness probes and 14/15 additional probes. All 15 additional outcomes
match the supplied report, including the known NBE-notice HIGH false alarm. No model
was retrained or threshold changed while importing these now-exposed regressions.

## Implemented

- Decision-v2 collects all applicable evidence before choosing HIGH, INCOMPLETE,
  MEDIUM or LOW. Strong evidence is never diluted; an official domain cannot hide
  phishing text. Scores are indicator strengths rather than confidence percentages.
- One URL parser handles real hosts, usernames before @, Unicode/IDNA, strict schemes
  and ports, scheme-specific default ports, path/query preservation and fragment
  identity. Exact blacklist lookup precedes shared-hosting exceptions. Embedded,
  defanged and bare links are extracted; more than ten links is explicitly incomplete.
- Brand rules cover dot/hyphen tokens, action words, disguised userinfo, full-domain
  embedding and an extended, pinned Unicode confusable map. Official subdomains and
  unrelated substrings have negative regression tests.
- Arabic/English advice, translated errors, retry, incomplete explanations and
  non-clickable destination displays are integrated. Four banks have sourced official
  contact advice. The experimental warning explains the observed bank-message weakness.
- A same-origin proxy keeps keys out of the browser, issues signed session cookies,
  limits requests and checks Host/Origin and body size. Local servers bind to loopback.
- Privacy migrations remove raw submissions and old matched snippets, retaining only
  hashes and minimal outcome metadata. A worker runs retention every refresh cycle.
  Missing components degrade honestly; save failure preserves the verdict.
- Feed downloads are bounded and validated before transactional activation. Failed or
  partial refreshes retain the previous copy. Per-source observations support expiry
  and rollback without discarding another source's observations. Both feeds refreshed
  successfully in the recorded local run after an initial PhishTank download rejection.
- Data rebuilding removes ambiguous spam labels, groups near-copy text before splitting,
  groups all subdomains under their registered parent, and reserves genuine consented
  SMS groups before final testing. 112 authored synthetic examples are **training only**.
- Character, BiLSTM and LightGBM candidates were trained and compared on the same
  rebuilt validation set. Character was selected using validation F1 and is packaged
  with an artifact hash. Original September data, model and tokenizer are unchanged:
  **True**. Historical training scripts and evidence are labelled as historical.
- Alembic migrations, Windows install/start/stop scripts, Compose files and a local CI
  workflow are present. Evaluation tools use separate frozen blacklists, verification
  dates, source/language/content-type reports, 95% intervals and one-shot final gates.

## Recorded verification

| Check | Result |
| --- | --- |
| Backend tests | 144 passed, 1 expected failure (known NBE false alarm); one upstream test-client deprecation warning |
| Reviewer follow-up | 14/15 meet expectations; all 15 outcomes match the supplied capture, including the known miss |
| Evaluation guards | Portable LF/CRLF identity, subgroup false-alarm reporting, three-candidate dataset/artifact matching tested |
| Real selected-model development cases | 23/23 passed, including the reference case |
| Real selected-model robustness probes | 7/7 passed |
| Frontend build and lint | Passed on Node 22.12.0 |
| Installer | Rerun successfully in the prepared local copy |
| SQLite migrations | Tested from empty schema and legacy records; idempotent upgrade tested |
| Live local health | ready; both feeds fresh and text model available |
| Proxy/authentication/privacy | Passed; marker absent from database, logs and error responses |
| Concurrent local requests | 10 passed; latest recorded p95 149.6 ms |
| Browser | Arabic warning/advice and English UI checked; page refresh/navigation works; no browser errors observed |
| Phone layout | 390-pixel viewport; no horizontal page overflow |
| Known-URL development check | 1,000 canonical variants passed; functional lookup, not detection accuracy |
| Git | Publication authorized to PikaAlaa/EGTISLastWork23-9; original Mido-77 origin stays protected |

The exact installed Python environment is recorded in `requirements-windows.lock.txt`.
Reports are under ignored `evaluation/local-results/`. Model/data versions are saved
with them. The displayed app preview is [docs/local-preview.jpg](docs/local-preview.jpg).

## Important remaining work

1. **Routine SMS false alarms are unresolved.** On the review's twelve invented everyday
   messages, the selected model produced 5 HIGH,
   3 MEDIUM and 4 LOW.
   These are development probes, not a population estimate. Synthetic augmentation
   improved the short phishing regression but does not replace representative genuine
   bank-message training and independently sealed real SMS evaluation.
2. **New-domain detection remains weak.** On the complete grouped URL validation cohort
   (9,496 URLs), MEDIUM-or-HIGH phishing recall was
   17.18%. Report its saved 95% interval and dataset composition. This is a
   development result, not a final or real-traffic detection claim. General new-site
   protection cannot be claimed from the current rules/blacklist.
3. Collect at least 200 independent, consented, anonymized everyday SMS groups and
   200 genuine reviewed shared links. None were fabricated to meet those requirements;
   currently sealed genuine SMS count is 0. Review labels and
   dialect/formal-email coverage; additional phishing examples are needed for supported
   subgroups. English remains experimental and unvalidated.
4. Obtain supervisor approval of targets in `evaluation/targets.json`, including a
   development-derived new-domain minimum. The final runner was checked to refuse
   scoring while approval is missing. No final sealed test was run or peeked at.
5. Complete the final URL/time/SMS experiments and thesis interpretation. The July
   retrospective protocol uses both submission and verification before the cutoff;
   four late-verification records are excluded. It cannot reconstruct a full historical
   feed. External-tool comparisons need approved credentials and timestamped observations;
   no user messages or URLs were sent to Safe Browsing or VirusTotal.
6. Docker/PostgreSQL Compose and the GitHub-hosted workflow were **not executed** here:
   Docker is unavailable. The workflow is included for the now-authorized publication;
   its hosted result must be checked separately. Have another member
   verify a clean installation. Public deployment/TLS was not performed.

Reporting, user accounts/history and Telegram are deferred as requested. This is a
working local experimental implementation with recorded gaps, not a claim that every
Definition of Done criterion has passed.

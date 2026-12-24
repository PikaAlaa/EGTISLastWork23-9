# Analyze API — decision-v2

`POST /analyze`, protected by server-side `X-API-Key` when configured. The browser uses
same-origin `/api/analyze` through the Node proxy and receives no key. Send JSON:

```json
{"url":"https://example.com/","text":"Optional suspicious message","sender_type":"unknown"}
```

At least one nonempty string is required. Text max 5,000 characters; URL max 2,048;
unknown fields, invalid hosts, schemes and ports return 400. HTTP(S), bare domains,
IDNA, userinfo and scheme-specific default ports use the shared parser. Fragments do
not change reputation identity; path/query case and content remain evidence. An
additional tracking-stripped lookup key never rewrites the analyzed URL.

`sender_type` is optional: `company_name`, `short_code`, `mobile_number` or `unknown`.
Omitting it or sending `null` means unknown. It describes what the user sees in the
SMS sender display; do not submit the actual number or sender name. Invalid enum
values/types return 400. The browser sends this field only with message text.

A bank, wallet, payment/finance or telecom sender claim together with
`sender_type=mobile_number` adds `brand_claim_from_mobile_number`. Named claims
use the eligible brand registry and curated Arabic/English keyword lists; branded
prefixes, sender signatures and explicit generic bank/wallet/telecom claims are
recognized. Casual mid-sentence brand mentions alone are insufficient. This is a
heuristic, not verified sender identity or an exhaustive claim parser.

This signal alone produces MEDIUM. It does not corroborate a high text-model score
into HIGH. Other independent decisive findings keep their normal precedence; missing
required checks still produce INCOMPLETE. Advice explains that banks normally send
under their company name, but sender names can be faked. A company-name/short-code
selection never reduces existing evidence or proves legitimacy.

The sender field is transient: no database column, input echo, browser storage or
logging is added. Existing minimal scan metadata can retain the computed reason code,
as it retains other supporting signals; the submitted sender category itself is not
stored. The existing privacy/retention policy is otherwise unchanged.

The response includes:

| Field | Meaning |
| --- | --- |
| verdict | LOW, MEDIUM, HIGH, INCOMPLETE |
| decisive_reason | Stable reason/rule code, translated by the client |
| supporting_signals | All applicable supporting/decisive reason codes |
| checked_links | Up to 10 destinations, real hosts, brand/pattern/blacklist findings |
| links_truncated | Additional destinations were present; analysis is incomplete |
| text_finding | Model output, model/artifact version and window count; nullable |
| analysis_complete | Whether every required applicable check completed |
| checks_unavailable | Stable failure codes without private snippets |
| final_score | Heuristic indicator strength; not calibrated confidence |
| policy_version | decision-v2 |
| timing_ms | Processing time |
| saved, save_error | Persistence outcome independent of the verdict |

The decision order is decisive HIGH, otherwise INCOMPLETE, otherwise supporting MEDIUM,
otherwise LOW. All applicable checks run before deciding. Official domains bypass only
brand resemblance; they never override text or exact-blacklist evidence. No arithmetic
fusion, confidence percentage or unvalidated two-signal escalation is used.

The current URL deployment uses corroboration-only model support at the frozen
calibration threshold, following the query-shortcut review of `16fc7a5`.
A raw model alert alone cannot create MEDIUM or corroborate text HIGH. Independent
brand evidence, an alerting pattern on the same link, domain blacklist evidence,
or an explicit secret request is required for URL-model support.
`url_model_raw_above_threshold` still reports the uncorrected classifier result;
`url_model_above_threshold` reports eligible support after policy and suppression.
See the [mitigation and recall cost](../evaluation/reports/2026-10-v4/query-shortcut/REPORT.md).
Text-only HIGH still requires corroboration. `checked_links[].patterns` contains flags eligible to
support a warning; `pattern_observations` retains all detected pattern flags,
including diagnostic observations that cannot create a warning alone. The
separately evaluated pattern policy and acceptance results are recorded in the
v4 report and deployment metadata. Official/shared-host model suppression and
decisive/incomplete precedence remain.

Brand findings can include `official_contact`: a manually verified organization-owned
contact page, Egyptian retail hotline and verification date. Details are from the
registry, never from submitted content. Four banks currently have sourced hotlines;
other brands fall back to advice to use an independently trusted app/contact channel.
Sources and dates are in `backend/app/core/brand_contacts.py`.

Raw message text is not echoed. Checked URLs are returned for the immediate analysis,
including path/query evidence, but are never persisted as scan submissions. Scan records
contain hashes, verdicts, reason codes and versions only. Model output probabilities
describe classifier output, not a validated probability that the user's message is fraud.

Database/model failures cannot silently become LOW. Missing authentication is 401,
throttling 429, unexpected unavailable service 503. Saving failure is a normal 200
verdict with `saved=false`. Health has separate live and component-aware ready routes.

## Core v1 additions (November 2026)

Design: [core v1](design/core-v1.md). None of these routes or records changes a verdict,
threshold, model or the `/analyze` response shape.

**Findings from `/analyze`.** With `ETIS_FINDINGS_ENABLED=1` (the default), HIGH,
MEDIUM and INCOMPLETE-with-signals scans also record one `finding-v1` Finding in the same
transaction as the scan record. LOW and signal-free INCOMPLETE record none. Indicators
from scans are stored as SHA-256 hashes only. If recording fails, the verdict is still
returned with `saved=false`, and neither the scan nor its finding is kept. Set
`ETIS_FINDINGS_ENABLED=0` to reproduce pre-core behaviour exactly. Retention
(`ETIS_RETENTION_DAYS`) deletes scan-derived findings and orphaned scan-only indicators.
Incidents keep a `findings_expired` event with the count.

**`GET /health/ready`** adds `engines`: per-engine `{domain, version, available, reason}`.
Today the only engine is `phishing.analyze`. The `status` field and the HTTP code are
computed exactly as before.

All routes below require `X-API-Key` when configured. The browser reaches them through
the same-origin proxy as `/api/...`. The proxy forwards only the listed paths and methods
and keeps its Host/Origin, session-cookie and rate-limit checks. Errors use
`{error, detail}` with fixed codes and never echo submitted values. Validation failures are
400 `invalid_input`, unknown ids 404 `not_found`, and refused workflow actions 409 with a code.

| Method and path | Purpose |
| --- | --- |
| `GET /incidents?status=&severity=&domain=&brand=&since=&until=&limit=&offset=` | Incident list. `brand` matches brands recorded in the incident's findings; dates filter last activity (UTC). |
| `GET /incidents/{id}` | Detail: findings timeline, indicators (URL values never listed; scan values hash-only), ATT&CK techniques, events, related/merge links, campaign, `expired_findings`. |
| `PATCH /incidents/{id}` | `{status?, resolution?, note?}`. Transitions: open→investigating, open/investigating→resolved (resolution required), resolved→open (note required). A note alone adds a note event. Codes: `invalid_transition`, `resolution_required`, `reopen_note_required`. |
| `POST /incidents/{id}/merge` | `{into, note?}`: moves findings and indicators into `into`; the source becomes resolved/duplicate with a `merged_into` link. Never automatic. |
| `GET /campaigns`, `POST /campaigns` | List; create `{name, description?}` (201). |
| `POST /campaigns/{id}/incidents` | `{incident_id}`: assign an incident to a campaign. |
| `GET /campaigns/suggestions` | Pairs of incidents sharing a phone/email, or a brand plus a pivotable indicator. Suggestions only. |
| `GET /indicators?type=&q=&hash_algo=` | Exact lookup: `q` is normalized and hashed. Returns the stored value only on this exact match. No partial search, no export. `q` is not stored or logged. |
| `GET /indicators/{id}` | Indicator detail: sightings, findings (up to 100), incidents. |
| `GET /community-reports?status=`, `PATCH /community-reports/{id}` | Analyst review `{status: confirmed\|rejected, indicator_type?}`. Confirming creates a community sighting only; it never adds to `blacklist_entries`. |
| `GET /attack/techniques?matrix=enterprise\|mobile` | Local catalogue (pinned v20.0) with tactic order, `installed` flag and MITRE copyright statement. |
| `GET /attack/coverage?matrix=&since=&until=` | Per-tactic technique grid with finding and incident counts, plus technique ids recorded but not in the catalogue. |
| `GET /attack/techniques/{technique_id}?matrix=` | Technique, finding count and linked incidents. The MITRE URL is data for inert display only. |

Analyst actions are recorded with actor `local-operator`; user accounts remain deferred.

## Host imports (December 2026)

Read-only, with the API key. Imports start only from `data/scripts/import_host.py`; nothing accepts an upload.

| Endpoint | Returns |
| --- | --- |
| `GET /host/imports?limit=&offset=` | Import records, newest first: times, engine version, input-file SHA-256 and size, event counts, coverage per rule, findings by kind. |
| `GET /host/imports/{id}` | One import with its Findings: kind, severity, confidence, window, event counts, `srv:` device and account references, ATT&CK, and for a Sigma match the rule's title, author, licence and source. 404 `not_found`. |
| `GET /host/health` | `available`, `reasons` (`rules_missing`, `sigma_backend_unavailable`), a detail code, the shipped rules and how many can run. |

Coverage states: `visible`, `partial` (the log is present but has none of the rule's
events, or only the program starts Windows records at every boot),
`not_visible` (could not run), `inactive` (the rule did not ship).

## Core v2 additions (November 2026)

Design: [core v2](design/core-v2.md); LAN agent: [windows-agent-lan-v1](design/windows-agent-lan-v1.md).
Verified against the code on 30 November 2026. As before, nothing here changes `/analyze`, a verdict,
a threshold or a frozen model, and errors are `{error, detail}` with fixed codes that never echo input.

### Settings

| Variable | Default | Effect |
| --- | --- | --- |
| `ETIS_SERVER_REF_KEY` | none | 32+ byte hex key that wraps every endpoint `hmac:` device/account ref into the stored `srv:` form before anything is written (`app/core/device_names.py`). Generated into `.env` by `scripts/initialize.py` only when absent; never overwritten, never sent to an agent. Without it, `record_findings` drops device/account refs (logged once, never stored as `hmac:`), and agent pairing and batches answer 503 `server_ref_key_missing`. |
| `ETIS_STIX_NAMESPACE` | none | UUID namespace for deterministic STIX ids. Generated by `initialize.py` only when absent. `export_stix.py` refuses to run without a valid value (`stix_namespace_missing` / `stix_namespace_invalid`). |
| `ETIS_SHOW_DRAFT_ACTIONS` | `0` | `1` shows recommended-action texts whose catalogue status is still `draft`; the console labels them Draft. With `0`, only `reviewed` texts are returned, so action lists are empty while every text is draft. |
| `ETIS_AGENT_PRIMARY_CERT_SHA256`, `ETIS_AGENT_NEXT_CERT_SHA256` | empty | SHA-256 of the LAN server's DER leaf certificate (and an optional next one for rotation), returned in a pairing invite so the agent can pin TLS. Empty means not configured (`null` in the invite). |
| `ETIS_MALWARE_RETENTION_DAYS`, `ETIS_NETWORK_RETENTION_DAYS`, `ETIS_HOST_RETENTION_DAYS` | `30` each | Retention of file-scan, network-import and host Findings (also for agent-submitted Findings of those engines). Device risk uses min(30, the engine's setting) as that engine's window. |

### Recommended actions (`recommended-actions-v1`)

Fixed Arabic and English texts keyed by reason code, in `backend/app/resources/recommended-actions-v1.json`.
The strict loader refuses links, e-mail addresses, digits and placeholders in any text. Texts are for a
person to read; no endpoint performs an action. All 73 texts (68 reason entries, 4 kind defaults, the
fallback) are `draft` today.

| Method and path | Purpose |
| --- | --- |
| `GET /recommended-actions` | `{version, show_drafts, entries{code: {audience, status, en, ar, rank}}, kind_defaults, fallback, reviewed_texts, total_texts}`. Draft texts are left out unless `ETIS_SHOW_DRAFT_ACTIONS=1`. 503 `recommended_actions_unavailable` if the catalogue fails to load. |
| `GET /incidents/{id}` | Each finding row gains `recommended_actions`: up to three, a primary action then up to two more by catalogue rank (for `phishing.analyze` the decisive reason comes first); without a shown reason entry, the kind default, then the fallback. The incident gains top-level `recommended_actions`: the de-duplicated primary actions of its highest-severity findings. |

Each action is `{reason_code, source: reason|kind_default|fallback, audience: user|analyst, status, en, ar, catalogue_version}`.

### Device risk (`device-risk-v1`)

A fixed, explainable count per device, computed when read and never stored; no engine, correlation step
or verdict reads it. Points per Finding by severity and confidence (for example critical/confirmed 10,
high/confirmed 6, high/corroborated 5, high/single_signal 3, medium/single_signal 1, low/single_signal 0,
info 0); full weight for 7 days, half (rounded up) until the engine's window (at most 30 days) ends; one
Finding per (engine, kind); +3 for each additional device domain (malware, host, network) with a counted
Finding of at least 3 points in the last 7 days, capped at +6. Findings of incidents resolved as
`false_positive` or `benign` are not counted. Bands: `high` ≥ 10, `elevated` ≥ 5, `low` ≥ 1, `none` 0.

| Method and path | Purpose |
| --- | --- |
| `GET /device-risk?limit=&offset=` | `{version, computed_at, total, results[]}`; each result `{device_ref, band, points, counted_findings, engines, last_finding_at, device_status}`, sorted by band, then points. `limit` 1–500 (default 100). |
| `GET /device-risk/detail?device_ref=srv:<32 hex>` | The formula with its explanation: `points`, `band`, `counted[]` (each with points before and after recency, repeats not counted and its first `recommended_action`), `cross_engine`, `not_counted[]` with a reason (`outside_window`, `repeat`, `incident_resolved_*`), per-engine `windows`. Only the stored `srv:` form is accepted (400 otherwise); an unknown ref is 404. |

Devices are identified only by the stored `srv:` ref in `finding_devices` (migration `009_finding_devices`).
`device_status` is currently always `null` in both responses, also after `010_agent_devices`; the router's
docstring plans to join `devices.status` later.

### De-fanged display (`defang-v1`)

Display only: the console shows indicator values as `hxxps://login[.]example[.]test`, IPv4 addresses as
`192.0.2[.]10` and e-mail addresses as `name[@]example[.]org`; hashes and phone numbers are unchanged.
Stored, hashed, looked-up and exported values stay canonical, and API responses are unchanged. The rules
are in `docs/design/defang-cases.json`, shared by `etis-frontend/src/api/defang.ts` and
`backend/app/core/defang.py`.

- `GET /indicators?type=&q=` refangs `q` first (`hxxp`/`hxxps`/`fxp` schemes, `[.]`, `[@]`, `[:]`), so the
  de-fanged and the canonical forms find the same indicator.
- The console's copy button next to an indicator copies the **de-fanged** form (core v2 §4.3).

### STIX 2.1 export (a command, not an API route)

```text
python data/scripts/export_stix.py [--incident ID ... | --since YYYY-MM-DD | --open]
                                   [--include-resolved-benign] [--tlp amber|green|white] [--out PATH]
```

Offline: it reads the configured database (and, for abuse.ch list matches, the pinned local list files),
blocks every socket in its process and writes one file, by default `var/exports/etis-stix-<UTC>.json`. It
never overwrites (`output_exists`). The default scope is open and investigating incidents
(`no_incidents_in_scope` when there are none); the default marking is TLP:AMBER (TLP 1.0, built into
STIX 2.1). Objects: identity, incident, indicator, sighting, attack-pattern, relationship, one note and the
marking definition; ids are deterministic from `ETIS_STIX_NAMESPACE`.

Only redistributable values are written: analyst-entered values (`feed:manual`, `analyst:*`), confirmed
community values whose reporter accepted CC0 (no submission form records that acceptance yet, so none
today) and IPs on the CC0 abuse.ch Feodo Tracker list, each subject to the restricted-feed check.
Scan-derived hash-only values, malware file hashes and OpenPhish/PhishTank values are counted by reason in
the terminal summary and never written. Patterns hold real values; only the note's human-readable list is
de-fanged. The bundle is validated against the committed schema subset before writing (`bundle_invalid`
otherwise). Exit code 0 means written, 2 refused.

### LAN agent server

Served by the backend and never in the console proxy allowlist. On a LAN install the TLS reverse proxy
(`docker/nginx-lan.conf`, port 8443) forwards `/agent/v1/*` with a 512 KB cap and without `X-API-Key` or
cookies. Every response has `Cache-Control: no-store`; refusals are `{error, detail}` with the same fixed
code.

| Method and path | Auth | Purpose |
| --- | --- | --- |
| `POST /agent/v1/pair` | one-use pairing code | `agent-pair-v1` `{pairing_code, device_ref: hmac:<32 hex>, agent_instance_id (uuid4), agent_version, notice_version_ack: pdpl-notice-v1}` → `{device_id, agent_token, server_instance_id}`. Codes expire after 15 minutes; at most 10 attempts per source IP per minute (429). |
| `POST /agent/v1/batches` | `Authorization: Bearer <agent_token>` | `agent-batch-v1` with up to 100 Findings from `host.windows`, `malware.files` or `network.windows` only (body at most 512 KB, 413 otherwise). A privacy gate checks every evidence field against a per-engine allowlist and requires each Finding's device ref to wrap to the paired device (422 `device_ref_mismatch`). Findings are stored through `record_findings` with source kind `sensor` and ref `agent_devices:<device>:<batch>`. A repeated `batch_id` or Finding id is acknowledged as a duplicate, not stored twice. |
| `POST /agent/v1/heartbeat` | Bearer | `agent-heartbeat-v1`: last seen, versions and coverage. |
| `POST /agent/v1/unpair` | Bearer | `agent-unpair-v1`: the device is revoked (`user_uninstalled`). |

Operator routes take `X-API-Key` only; the agent token is never accepted. They are **not** in the console
proxy allowlist (`etis-frontend/proxy-routes.mjs`) today, so the console cannot call them; call them
directly on `127.0.0.1:8000`. Device refs are shown and accepted only in the `srv:` form.

| Method and path | Purpose |
| --- | --- |
| `GET /devices?status=active\|revoked&limit=&offset=` | Paired devices with counts by severity and domain, and open incidents. `limit` 1–200 (default 50). |
| `GET /devices/{id}?limit=&offset=` | One device and its Findings. |
| `POST /devices/pairing-invites` | `{display_label?}` → a one-use `pairing_code` (shown once), `expires_at` and the certificate pins. |
| `PATCH /devices/{id}` | `{display_label}` (`[A-Za-z0-9_.-]{1,64}`). |
| `POST /devices/{id}/revoke` | `{reason?}`; the default reason is `operator_revoked`. |
| `POST /devices/{id}/purge-findings` | `{since, reason}`, for a revoked device only (409 `device_not_revoked`): removes its Findings and batches from `since` through the shared expiry. Never automatic. |

## Requested details and extension check v2 (24 December 2026)

`POST /analyze` returns `requested_details`: which of `password`, `card_number`, `card_cvv`, `card_pin`,
`one_time_code` and `national_id` the message asks for, `[]` when none, and `null` when no text was sent. It is
explanation only and never changes the verdict.

`POST /extension/v1/check` also accepts `schema_version: "extension-check-v2"`. The answer is the v1 answer plus
`official_host` (boolean): whether the host belongs to a verified brand domain. Version 1 is unchanged.

# Writing an ETIS engine

This guide is for team members adding a network, malware or host engine to ETIS.
The contract is defined in [the core v1 design](design/core-v1.md) §1 and §8, extended by
[core v2](design/core-v2.md) §2–§4, and implemented in `backend/app/engines/registry.py`.

Engines that emit Findings today (checked 22 December 2026):

| Engine | Domain | Registered | Findings come from |
| --- | --- | --- | --- |
| `phishing.analyze` | phishing | at import (`registry.py`) | `/analyze` scans |
| `phishing.provider_claim` | phishing | at import (`registry.py`) | `/analyze` provider claims; SMS/e-mail review |
| `phishing.email_headers`, `phishing.payment_rules` | phishing | not registered | `python -m app.services.mail_import` (local review) |
| `malware.files` | malware | by `engine.register()`, never at import | `data/scripts/scan_files.py`; LAN agent batches |
| `network.windows` | network | by `engine.register()`, never at import | `data/scripts/import_network_windows.py`; LAN agent batches |
| `host.windows` | host | by `engine.register()`, never at import | `data/scripts/import_host.py`; LAN agent batches |

## Rules

1. **Free and local only.** Engines read local files or local sensors only. Examples are Zeek
   or Suricata logs from the operator's own network, YARA rules over files the operator
   supplies, and Sysmon or EVTX exports. Never call a cloud sandbox, VirusTotal, Safe
   Browsing or any other external analysis service. Never resolve, open or fetch an
   indicator. URLs are inert strings.
2. **Return Findings, nothing else.** `analyze(observation)` returns `list[Finding]`
   (`app.core.findings.Finding`, schema `finding-v1`). Engines never write to the
   database. `app.services.findings.record_findings` persists findings, upserts
   indicators, validates ATT&CK ids against the local catalogue and correlates incidents.
3. **Never change the phishing verdict path.** Engines must not import or alter
   `risk_scoring`, its thresholds or any frozen model. The `/analyze` verdict parity gate
   (`backend/tests/test_findings_parity.py`) must keep passing.
4. **No submitted or private content in evidence.** `evidence.details` holds reason codes,
   versions, thresholds and indicator strengths only. Indicators derived from user or
   operator data are sent hash-only (`value=None`, `value_hash` from
   `app.core.indicators.normalize`). Plaintext `value` is allowed only for public feed,
   analyst-entered or sensor-owned values.
5. **Categorical confidence.** Use `confirmed`, `corroborated`, `single_signal` or
   `undetermined`. Never use a percentage. Document how severity and confidence are
   derived in the engine's module docstring.
6. **Versioned ATT&CK mapping.** Each engine ships its own mapping table (for example
   `network-map-v1`). Every id must exist, neither revoked nor deprecated, in the pinned
   local ATT&CK version (`data/attack-lock.json`, currently 20.0). Use the right matrix:
   `enterprise` or `mobile`.
7. **Malware samples are never executed.** Static rules only.
8. **Honest health.** `health(context)` returns `{'available': bool, 'reason': str | None}`.
   A failing health check is reported for that engine only and never hides another
   engine's state.

## Core v2 obligations

9. **Reason codes and recommended actions.** Declare a module-level `REASON_CODES` frozenset of every
   code your engine can put in `evidence.reasons`, and add it to
   `app.services.recommended_actions.engine_reason_codes()`. Every code needs an entry in
   `backend/app/resources/recommended-actions-v1.json` (Arabic and English, status `draft` until
   reviewed) or a `no_action` reason; `backend/tests/test_recommended_actions.py` fails on an
   uncovered code. Action texts may not contain links, e-mail addresses, digits or placeholders.
10. **Devices.** An engine that sees a PC puts that PC's endpoint ref (`hmac:<32 hex>`, from
    `app.core.device_names.endpoint_device_ref` or `attach_device_ref`) in
    `evidence.details.device_ref` (or `host_ref`), and account refs in `account_ref`. Never put a
    `srv:` ref in a Finding: `record_findings` wraps refs with `ETIS_SERVER_REF_KEY` and writes
    `finding_devices`; a `srv:` ref is refused. Device refs never pivot incidents.
11. **Agent engines.** If the LAN agent will send your Findings, add the engine to
    `AGENT_ENGINES`/`ENGINE_DOMAINS` in `app/services/agent_schemas.py` and an evidence allowlist
    to `ALLOWLISTS` in `app/services/agent_privacy.py`; a batch with any other field is refused.
12. **Device risk and retention.** Device risk counts `malware`, `host` and `network` Findings that
    have a device. Give a new device-side engine a retention setting and add it to
    `RETENTION_SETTINGS` in `app/services/device_risk.py`; without one its window is 30 days.
13. **Display.** The console shows indicator values only through `<IndicatorValue>`, which
    de-fangs them; `etis-frontend/scripts/check-indicator-rendering.mjs` fails on a raw value.

## Skeleton

```python
from app.core.findings import Finding
from app.core.indicators import normalize
from app.engines.registry import Observation, registry

class ZeekConnEngine:
    name = 'network.zeek_conn'          # lower-case dotted name, unique
    version = 'zeek-conn-v1'
    domain = 'network'

    def analyze(self, observation: Observation) -> list[Finding]:
        # observation.data comes from a local log import; never fetch anything here.
        ...
        return [Finding.model_validate({...})]

    def health(self, context) -> dict:
        return {'available': True, 'reason': None}

registry.register(ZeekConnEngine())
```

## Required tests for a new engine

- Its Findings validate against `finding-v1` and contain no submitted content (a marker-string test).
- Each mapping row produces the expected severity, confidence and ATT&CK ids.
- Every emitted ATT&CK id exists in the v20.0 fixture `backend/tests/fixtures/attack-20.0-subset.json`
  (extend the fixture from the pinned files if needed, without descriptions).
- `record_findings` stores the engine's findings and correlation behaves as documented.
- The `/analyze` parity gate and the full suite still pass. Also run database initialization,
  frontend build and lint, as for every change.

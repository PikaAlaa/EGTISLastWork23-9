# network.windows v1 — amendment 1 (30 November 2026)

Dated pre-result amendment under `selection_rule.md` §4.10, approved by the owner. It is made
**before any measurement**: no network.windows rule has been run on any sample or on the
owner's logs, the owner-PC benign aggregates (step 8) do not exist, and no gate has been
computed on real data. No result it could be tuned to has been seen.

It amends the frozen inputs recorded in `FREEZE.json` (§4.11 item 5), not the rule. The rule
`selection_rule.md` keeps SHA-256
`16cd3669f84b151754f2118db3e5dc82db4253ca74040868684242f3c70e8c78`.

## Reason

`app.engines.network_windows.engine.verify_manifest` checked the shipped-item manifest's
`selection_rule.sha256` against a top-level `selection_rule_sha256` key in `FREEZE.json`. The
frozen `FREEZE.json` has no such key: it records the rule's hash under
`files["selection_rule.md"].sha256`. Every manifest pointing at the real `FREEZE.json` was
therefore refused with `freeze_missing`, so no shipped-item manifest (§4.7) could ever load.
The engine's tests passed only because their invented `FREEZE.json` used the top-level key.
The gap was found while writing the step 9 gates (`evaluation/network_gates.py`).

## Exact change

`backend/app/engines/network_windows/engine.py`, in `verify_manifest`:

```diff
-        frozen = str(freeze['selection_rule_sha256']).lower()
+        frozen = str(freeze['files']['selection_rule.md']['sha256']).lower()
```

and the matching docstring line. Nothing else in the engine changes.

| File | SHA-256 (LF) before | after |
| --- | --- | --- |
| `backend/app/engines/network_windows/engine.py` | `0f072d566cda6b0f387b65a06bf49666752c98932c5d89197fa3bdac8face3bd` | `e80dbe68824ddb94919f439ed142b33c9fe0b2eb26489542c00b77d867d45726` |

The test fixture that writes an invented `FREEZE.json` now uses the real shape.

## Unchanged

The rule text, units and windows (§4.3, §4.4), gates (§4.6), constants (§2.1), lists and lock,
popular list, URL model pin and threshold, and `expected_detections.json`. The original
`inputs` record in `FREEZE.json` is kept as frozen; the amendments entry records the new
engine hash, which supersedes it from this date.

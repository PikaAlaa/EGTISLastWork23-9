# network.windows v1 — step 9 results (23 December 2026)

**Outcome: 5 rules ship (N1, N3, N4, N5, N8) and the Feodo Tracker list. N6, N7 and N9 do not.** This is exposed
development evidence from **one owner PC, one user's habits**, over only **2 device-days**. Zero false alarms on 2 days is
weak evidence, and no shipped rule was validated on an attack sample.

## Benign measurement (`owner_pc_aggregates.json`)

- One export on 23 December: 524,706 DNS records over 200.5 hours and 436,525 firewall records over 75.1 hours.
- Device-days covered by both logs (§4.3): **N = 2**, not the expected 9, because firewall logging started on 19 December.
  Gate 1 limit: ⌊2/7⌋ = **0** per rule. Gate 3 limit: 2.
- The first attempt stopped on a DNS name with an underscore before writing any result (amendment 4). The export was
  then measured once.

| Rule | Findings | On device-days | Severity | Gate 1 |
| --- | --- | --- | --- | --- |
| N1, N3, N4, N5, N8 | 0 | 0 | — | pass |
| N6 periodic connections | 7 | 5 | low | **fail** |
| N7 unusual ports | 19 | 14 | low | **fail** |
| N9 rare first-seen destinations | 1,232 | 514 | info | **fail** |

**Labels:** the owner did not label these findings. They were entered as `unexplained`, which counts every one as a false
alarm. `benign_explained` would give the same result. If the owner recognises something harmful, the labels and gates
must be redone and this file corrected.

## Gate 2 — evidence

No rule has an expected sample (§4.11.3), so each passes only through its invented tests (`unit_tests.json`, all pass) and
ships `unvalidated_on_samples`, confidence capped at `single_signal`. On the 136 development files (0 DNS and 96
connection records) no rule alerted (`development_aggregates.json`). The report half was not opened or measured.

## Gate 4 — speed (limit 120 s, slowest of 5 runs)

| Measurement | Warm-up | Runs (s) | p95 | Result |
| --- | --- | --- | --- | --- |
| First (`cpu-first-failed.json`) | 195.900 | 173.539, 80.435, 79.581, 79.257, 136.060 | 173.539 | **failed** |
| Single re-measurement, amendment 5 (`cpu.json`) | 82.666 | 80.665, 80.965, 80.143, 79.943, 80.704 | **80.965** | **passed** |

The re-measurement was approved after the first result was seen. It used mains power, the Best performance mode, and
closed browsers. The cause of the slow first runs was not proven. All 5 runs of the re-measurement completed, but its
result file could not be saved (path too long for Windows), so `cpu.json` holds the seconds from the run log; each run
passed the 15% quiet check, but the readings were not logged. It was not run again.

"1,000,000 DNS events" means the first 1,000,000 records of the DNS Client log; the reader keeps only event ids 3006,
3008 and 3020 of them. The 436,799 distinct firewall lines were repeated in order up to 1,000,000.

## Limits of each shipped rule

- **N1:** the pinned list holds one IP address, so it will rarely match.
- **N3:** the indicator store was empty (`indicator_store_hashes: 0`) during the measurement, so zero alerts were certain.
  Its false-alarm rate with a filled store is unknown.
- **N4:** 543 scorable names, none at the threshold. Names with an underscore are not scored.
- **N5, N8:** need the local Tranco list; without it they are reported as not run.

## Commands

```
python evaluation/network_benign_measure.py --logs <export folder>
python evaluation/network_gate_inputs.py unit-tests --out unit_tests.json
python evaluation/network_gate_inputs.py development --samples-root data/external/evtx-attack-samples --out development_aggregates.json
python evaluation/network_gate_inputs.py cpu --logs <export folder> [--amendment-5] --out cpu.json
python evaluation/network_benign_measure.py --apply-labels
python evaluation/network_gates.py --benign owner_pc_aggregates.json --development development_aggregates.json --unit-tests unit_tests.json --cpu cpu.json --out shipped_manifest.json
```

`data/network-windows-shipped.json`, which the engine loads, is a copy of `shipped_manifest.json`.

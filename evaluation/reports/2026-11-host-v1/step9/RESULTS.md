# Host engine v1 — step 9 gate results (1 December 2026, gate 4 re-measured 19 December 2026)

## Current outcome (19 December 2026, after the amendment 5 re-measurement)

**Outcome: 14 rules ship (6 native, 8 Sigma).** Host amendment 5
(`docs/design/host-engine-v1.md`, top) allowed exactly one quiet-machine re-measurement of
gate 4, because the 1 December CPU runs overlapped a full pytest run. That single
re-measurement passed: p95 over 5 runs = **28.787 s** ≤ 60 s. `evaluation/host_gates.py` was
then run **once, unchanged** (identical to `main`), with every other input exactly as
committed on 1 December. Amendment 5 item 4 makes this result final: there is no further
re-measurement. Selection used only the development half. The report half has not been
measured. This is exposed development evidence. The benign corpus is **one owner PC, one
user's habits**, N = 9 host-days (fewer than 14).

Command (Python `.venv`, `PYTHONUTF8=1`, run from the repository root):

```
python evaluation/host_gate_inputs.py cpu --amendment-5 --samples-root ..\ETIS\data\external\evtx-attack-samples --out <step9>/cpu.json
python evaluation/host_gates.py --benign evaluation/reports/2026-11-host-v1/owner_pc_aggregates.json --development <step9>/development_aggregates.json --unit-tests <step9>/unit_tests.json --cpu <step9>/cpu.json --out <step9>/shipped_manifest.json
```

### Gate 4 — CPU, re-measured under amendment 5 (`cpu.json`) — PASSED

| Run | 1 | 2 | 3 | 4 | 5 | p95 (nearest rank = slowest) |
| --- | --- | --- | --- | --- | --- | --- |
| Seconds | 27.910 | 28.787 | 27.321 | 27.508 | 28.407 | **28.787** (limit 60) |
| Whole-PC CPU % in the 5 s before the run (limit 15) | 2.1 | 2.0 | 6.3 | 2.2 | 2.5 | |

Same measurement as on 1 December: 2,757 development-file reads per run, 100,069 events
parsed, the first 100,000 evaluated by all 12 native rules and all 544 Sigma candidates,
conversion excluded. Machine: Intel64 Family 6 Model 183, 32 logical CPUs, Windows 11,
Python 3.12.10. Before the run, browsers, Zoom, Teams, the Xbox app, Codex and OneDrive
syncing were closed or stopped. No tests, builds or scans were running.

### Shipped set (`shipped_manifest.json` → `native_rules`, `sigma_rules`)

These are exactly the 14 rules listed below under "The 14 rules that pass gates 1–3".
Gate 3 total = 0 ≤ 9, so gate 3 removed nothing.

- Native: H2, H4, H7, H8, H9, H11 (H2, H9 and H11 are `unvalidated_on_samples` with
  confidence capped at `single_signal`; H4, H7 and H8 are validated on samples).
- Sigma (8): the plink port forwarding, RDP localhost login, RDP reverse tunnel, suspicious
  scheduled task update, PowerShell credential prompt, wscript/cscript/mshta dropper, audit
  log cleared and mshta LethalHTA rules listed in the table below.

`excluded` (542): `gate2_evidence` 426, `not_visible_on_benign_corpus` 113,
`gate1_false_alarms` 3 (H6, H13, `posh_ps_web_request_cmd_and_cmdlets.yml`).
`suspected_malicious` = 0.

## Superseded: original 1 December 2026 result

Kept as amendment 5 item 5 requires. The 1 December files are
`cpu-superseded-2026-12-01.json` and `shipped_manifest-superseded-2026-12-01.json`. The gate 1–3
analysis below did not change. Only gate 4 and the outcome are superseded.

~~**Outcome: nothing ships.** Gate 4 (CPU) failed: p95 over 5 runs = **65.292 s** > 60 s.~~
(superseded). Under §4.7.5 no rule was removed automatically. Selection used only the
development half. The report half has not been measured. This is exposed development
evidence. The benign corpus is **one owner PC, one user's habits**.

`evaluation/host_gates.py` was run **once** and unchanged, against the frozen rule
(`selection_rule.md` SHA-256 `56fefddf…a6a4`, amendments 3 and 4 verified through `FREEZE.json`).
No rule, threshold, window, constant or label was changed.

## Files (all new, in this folder)

| File | What it is | Producer |
| --- | --- | --- |
| `development_aggregates.json` | Development half: per candidate, the samples (content SHA-256) it alerted on, each file imported on its own | `evaluation/host_gate_inputs.py development` |
| `unit_tests.json` | Per native rule, pass/fail of its invented tests in `backend/tests/test_host_detections.py` | `evaluation/host_gate_inputs.py unit-tests` |
| `cpu.json` | Amendment 5 re-measurement (19 Dec): 100,000 events, 5 timed runs, background CPU before each | `evaluation/host_gate_inputs.py cpu --amendment-5` |
| `shipped_manifest.json` | Output of `host_gates.py` (§4.6) on the re-measured `cpu.json`: status `shipped` | `evaluation/host_gates.py` |
| `cpu-superseded-2026-12-01.json` | 1 December CPU runs (overlapped pytest), superseded | `evaluation/host_gate_inputs.py cpu` |
| `shipped_manifest-superseded-2026-12-01.json` | 1 December gate output (nothing shipped), superseded | `evaluation/host_gates.py` |

`--benign` was the committed `../owner_pc_aggregates.json`, used without modification.

Commands (Python `..\ETIS\.venv`, `PYTHONUTF8=1`, samples from the pinned local copy):

```
python evaluation/host_gate_inputs.py unit-tests --out <step9>/unit_tests.json
python evaluation/host_gate_inputs.py development --samples-root ..\ETIS\data\external\evtx-attack-samples --benign evaluation/reports/2026-11-host-v1/owner_pc_aggregates.json --out <step9>/development_aggregates.json
python evaluation/host_gate_inputs.py cpu --samples-root ..\ETIS\data\external\evtx-attack-samples --out <step9>/cpu.json
python evaluation/host_gates.py --benign evaluation/reports/2026-11-host-v1/owner_pc_aggregates.json --development <step9>/development_aggregates.json --unit-tests <step9>/unit_tests.json --cpu <step9>/cpu.json --out <step9>/shipped_manifest.json
```

## Inputs

- **Candidate pool:** 12 native rules (H1–H4, H6–H13) and 556 candidates in total, including 544
  Sigma candidates from release `r2026-07-01`. This is the same pool the benign measurement
  used: the producer checks that the Sigma ids match `sigma_visibility` and that the count
  matches `sigma_pool.candidates`. Every Sigma candidate was run on the development half,
  including the ones not visible on the owner PC. That way §4.9 can report them as not visible
  instead of dropping them without a trace.
- **Development half:** 136 distinct samples (120 labelled, 16 undetermined), all parsed and
  hash-checked; 4,899 events. No report-half file was opened. H13 raised no alert on any
  sample, so the baseline question in §4.7.4 never arose.
- **Benign:** N = **9** host-days (`meets_minimum_14: false`). Gate 1 limit = ⌊9/7⌋ = **1**
  per rule; gate 3 limit = **9**. Owner labels: all `unexplained`. `suspected_malicious` = 0.
- **Unit tests:** every one of the 12 native rules `pass` (`unit_tests.json`). **No Sigma
  candidate has invented per-rule tests**, so none is listed. `host_gates.py` records those as
  `unit_tests: missing`, which fails gate 2 when no development file matches.

## Gate results (`shipped_manifest.json` → `per_rule`, `gates`, `excluded`, `not_visible`)

In the superseded 1 December manifest, each rule in `excluded` (all 556 entries) has the reason `gate4_cpu_limit`. That is the first
reason `host_gates.py` reports when gate 4 fails, and it hides each rule's own gate outcome. The
per-rule outcomes below come from `per_rule`.

### Gate 4 — CPU, 1 December (`cpu-superseded-2026-12-01.json`) — FAILED, superseded by the amendment 5 re-measurement above

| Run | 1 | 2 | 3 | 4 | 5 | p95 (nearest rank = slowest) |
| --- | --- | --- | --- | --- | --- | --- |
| Seconds | 65.292 | 62.942 | 61.082 | 58.221 | 56.609 | **65.292** (limit 60) |

What was measured: 2,757 development-file reads per run (the 136 files cycled), 100,069 events
parsed, the first 100,000 evaluated by all 12 native rules and **all 544 Sigma candidates**.
Rule conversion was excluded from the timing. Machine: Intel64 Family 6 Model 183, 32 logical
CPUs, Windows 11, Python 3.12.10.

**Conditions the owner should weigh:**

- **Background load:** the full pytest suite was running at the same time as this measurement.
  I started both together; that was my mistake. The runs get faster as they go (65.3 → 56.6 s),
  which fits the suite finishing partway through.
- **Full pool:** the timed set was the full candidate pool, not a shipped set.
- **Many small files:** the input was many small files (about 36 events each, so per-file
  open/hash/header overhead counts 2,757 times).

All three make the measurement slower. None of them is in the frozen rule. Amendment 5 then
allowed the single quiet-machine re-measurement reported at the top. The full pool and the
many small files were kept unchanged in it.

### Visibility (§4.9, `not_visible`) — 113 never ship

- H12: `command_line_not_logged`.
- 112 Sigma candidates: `channel_missing`.
- `unconfirmed` (ran, counted as visible): H3, H4, H7, H8.

443 candidates were visible (11 native, 432 Sigma).

### Gate 1 — per-rule false alarms ≤ 1 over 9 host-days (`per_rule[].gate1`, `false_alarms`)

| Rule | Level | False alarms on host-days | Result |
| --- | --- | --- | --- |
| H13 | medium | 6 | fail |
| H6 | low | 4 | fail |
| sigma:1139d2e2-84b1-4226-b445-354492eba8ba (`posh_ps_web_request_cmd_and_cmdlets.yml`) | medium | 29 | fail |
| sigma:61d0475c-173f-4844-86f7-f3eebae1c66b (`posh_ps_set_policies_to_unsecure_level.yml`) | medium | 1 | pass (fails gate 2) |

Every other visible candidate had 0.

### Gate 2 — evidence (`per_rule[].gate2`)

| Kind | Validated on samples, alerted | Expected file exists, no alert | No expected file, unit tests pass | No expected file, no unit tests |
| --- | --- | --- | --- | --- |
| Native (11 visible) | H4, H6, H7, H8 | H1 (0/1), H3 (0/2), H10 (0/1) | H2, H9, H11, H13 | — |
| Sigma (432 visible) | 8 | 336 | — | 88 (`missing`) |

Across the pool, 34 Sigma candidates alerted on at least one development file.

### Gate 3 — shipped-set limit (`gates.gate3_total_shipped`, `gate3_removed_in_order`)

On 1 December the set was not formed because gate 4 failed. After the re-measurement it was
formed: gate 3 total = 0 ≤ 9, nothing removed. The 14 visible rules that pass gates 1 and 2 have a combined gate-3 count of 0 ≤ 9, so gate 3
would have removed none of them.

## The 14 rules that pass gates 1–3 (shipped since the 19 December re-measurement)

Written on 1 December as information only. After gate 4 passed under amendment 5, this is
exactly the shipped set in `shipped_manifest.json`.

| Rule | Level | Gate 2 basis |
| --- | --- | --- |
| H2 Password spraying | high | unit tests (`unvalidated_on_samples`, cap `single_signal`) |
| H4 Added to local Administrators | high | samples 1/2 |
| H7 New scheduled task | low | samples 3/4 |
| H8 Audit log cleared / auditing disabled | high | samples 1/2 |
| H9 RDP logon from outside | medium | unit tests (`unvalidated_on_samples`) |
| H11 Office app starts shell/script host | high | unit tests (`unvalidated_on_samples`) |
| sigma:48a61b29-389f-4032-b317-b30de6b95314 `proc_creation_win_plink_port_forwarding.yml` | high | T1021.001, 1/5 |
| sigma:51e33403-2a37-4d66-a574-1fda1782cc31 `win_security_rdp_localhost_login.yml` | high | T1021.001, 1/5 |
| sigma:5bed80b6-b3e8-428e-a3ae-d3c757589e41 `win_security_rdp_reverse_tunnel.yml` | high | T1021.001, 1/5 |
| sigma:614cf376-6651-47c4-9dcc-6b9527f749f4 `win_security_susp_scheduled_task_update.yml` | high | T1053.005, 1/4 |
| sigma:ca8b77a9-d499-4095-b793-5d5f330d450e `posh_ps_prompt_credentials.yml` | high | T1059.001, 1/5 |
| sigma:cea72823-df4d-4567-950c-0b579eaf0846 `proc_creation_win_wscript_cscript_mshta_dropper.yml` | medium | T1059.005, 1/1 |
| sigma:d99b79d2-0a6f-4f46-ad8b-260b6e17f982 `win_security_audit_log_cleared.yml` | high | T1685.005, 1/1 |
| sigma:ed5d72a6-f8f4-479d-ba79-02f6a80d7471 `proc_creation_win_mshta_lethalhta_technique.yml` | medium | T1218.005, 1/1 |

Paths are relative to the release's extracted tree. Authors and file SHA-256s are in
`development_aggregates.json`.

## Interpretations made by the producers (stated before running, not tuned)

1. Development: every development-half manifest entry (labelled or not), using the
   alphabetically first path when content appears at two paths, read with `read_files`
   alone (§4.7.4).
2. Unit tests: a native rule passes when at least one test named `test_h<N>_…` or
   `test_h<N>_and_h<M>…` exists and all of them pass. Shared tests (rule table, privacy)
   are not attributed.
3. CPU: events come from development-half files only; the full candidate pool is evaluated;
   wall-clock timing uses `time.perf_counter`.

## Not done

- The report half has not been measured. A shipped-rule manifest now exists (19 December), so
  that is the next step.
- ~~The owner still has to decide whether to write an amendment for a CPU re-measurement~~:
  done (amendment 5, 18 December; re-measured 19 December).

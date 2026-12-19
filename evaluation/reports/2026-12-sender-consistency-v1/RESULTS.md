# Sender-consistency v1 — results on real Egyptian SMS (19 December 2026)

**Outcome: C1 ships (now on by default). C2 fails its gate and stays off.**

Frozen rule: `rule.md` (SHA-256 `711b2790…a3ccab` as LF, recorded in `FREEZE.json`). The rule,
the design, the evaluation script, `risk_scoring.py` and `sender_checks.py` were checked
against `FREEZE.json` before the run, and all five matched. The run used
`evaluation/sender_consistency_eval.py run` once, with no column arguments. Nothing was tuned,
and nothing was re-run.

## Data

Arabic SMS Spam Dataset (Saad, Aborizka, Kamel, Dahroug — AASTMT), Zenodo
10.5281/zenodo.24934692 v1.0.0, CC BY 4.0 (`docs/data-licences.md`). 28,429 real SMS from
phones in Egypt (July 2020 – October 2023): **25,105 ham and 3,324 spam**. It was downloaded on
the owner's PC to the ignored `data/external/egypt-sms-zenodo-24934692/` and locked in
`data_lock.json` (CSV SHA-256 `32cf9ca6…91d0`) before any scoring.

- **Columns** (from the dataset README): `Message` (text) and `Label` (`ham` / `spam`). The
  script picked both without ambiguity, and the label counts match the README exactly.
- **Holdout:** the dataset's 10 % holdout (`holdout_idx`, 2,843 messages) is reported
  separately below.
- **Labels are ham/spam, not phishing.** The dataset's "spam" includes unwanted promotions,
  and its README says confirmed smishing is not labelled separately. So "spam flagged" is not a
  phishing detection rate. A spam message that ETIS leaves LOW may be a real brand's
  unwanted advert. A ham message that ETIS flags is a false alarm on real Egyptian traffic.

No message text, phone number or URL from the dataset is in this folder, in git or in this
report. Only the counts are committed. Per-message verdicts stay in the ignored
`evaluation/local-results/sender-consistency-v1/`.

## Pass A — current policy: ETIS's first real-world Egyptian false-alarm rate

`ETIS_SENDER_POLICY` unset, release code, isolated in-memory database, network blocked,
healthy non-matching blacklist setup, `sender_type` unknown.

| | All 28,429 | Holdout 2,843 |
| --- | --- | --- |
| **Ham flagged MEDIUM or HIGH** | **474 / 25,105 = 1.888 %** | 52 / 2,511 = 2.071 % |
| Ham HIGH | **0** | 0 |
| Spam flagged MEDIUM or HIGH | 985 / 3,324 = 29.633 % | 95 / 332 = 28.614 % |
| Spam HIGH | 63 (1.895 %) | 5 |
| INCOMPLETE | 2 | 0 |
| Errors | 0 | 0 |

About 1 in 53 real legitimate messages gets a MEDIUM warning, and none gets HIGH.

## Pass B — `sender-consistency-v1` (C1 and C2 on): what changed

| | All 28,429 | Holdout 2,843 |
| --- | --- | --- |
| Ham flagged | 474 / 25,105 (unchanged) | 52 / 2,511 (unchanged) |
| Ham HIGH | 0 (unchanged) | 0 |
| Spam flagged | 860 / 3,324 = 25.872 % (−125) | 83 / 332 = 25.000 % (−12) |
| Spam HIGH | 67 (+4) | 5 (unchanged) |
| INCOMPLETE | 2 | 0 |

| Rule | Ham changed | Spam changed | Transition |
| --- | --- | --- | --- |
| C1 job-scam corroboration (raises) | 0 | 4 | MEDIUM → HIGH |
| C2 official-links calm (lowers) | 0 | 125 | MEDIUM → LOW |

## Gates (exactly as `rule.md`)

| Rule | Gate | Measured | Result |
| --- | --- | --- | --- |
| **C1** | raises ≤ 0.05 % of ham to HIGH (≤ 12 of 25,105) **and** raises ≥ 1 spam | 0 ham raised; 4 spam raised | **passes — ships** |
| **C2** | lowers ≥ 1 ham false alarm **and** lowers no more spam than ham | 0 ham lowered; 125 spam lowered | **fails both conditions — stays off** |

C2 did not remove a single ham false alarm. Every message it lowered was labelled spam,
probably brand promotions whose links all go to the brand's verified domain. Under the frozen
rule that is a failure, whatever the reason. Using it would need a new design and a dated
amendment.

## What changed in ETIS

- `backend/app/engines/risk_scoring.py`: **C1 now runs by default** (no `ETIS_SENDER_POLICY`
  needed). C2 still runs only with `ETIS_SENDER_POLICY=sender-consistency-v1`, as an evaluation
  comparator, and is off by default. `POLICY_VERSION` is unchanged.
- Tests (`backend/tests/test_sender_checks.py`, invented messages only): C1 raises to HIGH
  without the variable; C2 is off by default and reachable only behind the variable. The full
  suite passed: 2,856 passed, 13 skipped, 0 failed.
- Because `risk_scoring.py` changed after the run, its hash in `FREEZE.json` no longer matches.
  That is expected: `FREEZE.json` records the code that was evaluated, and it is left as it was.

## Limits

- This dataset was never used to design the rules. The owner's 10 SMS, which were used to
  design them, are not part of it.
- It is one public dataset from 2020–2023 with voluntary contributors, so it is not a
  population sample. `sender_type` was unknown throughout, because the dataset has no senders.
- C1's evidence is small: 4 spam messages raised, with 0 ham messages raised.

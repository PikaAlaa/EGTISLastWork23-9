# network.windows v1 — amendment 2 (30 November 2026)

Dated **pre-result** amendment under `selection_rule.md` §4.10, approved by the owner. It
cites the frozen `selection_rule.md` with SHA-256
`16cd3669f84b151754f2118db3e5dc82db4253ca74040868684242f3c70e8c78`, whose text is not
edited: this file is the amendment text and takes precedence over §4.1–4.11 where they differ.

**Before any measurement.** Checked on 30 November 2026: no network.windows rule has been run
on any sample or on the owner's logs; no owner-PC aggregate, development-half or report-half
result exists (no `evaluation/local-results/network-windows-v1/` in any checkout, nothing
committed under this folder beyond the frozen files and amendment 1). No result this could be
tuned to has been seen.

## Reason

Gate 1 counts benign alerts. A rule that could not run on the owner's PC — its source was not
turned on (for example no firewall log for N6/N7), or an input was missing (for example the
indicator store for N3) — has 0 benign alerts and passed gate 1 without having been tested
against the benign corpus. Design §1.2 already requires such a detection to be shown as
"not visible", never as "nothing found"; the gates did not.

## 4.12 Rules that could not run on the benign corpus (amendment 2)

1. **Visibility.** Before gate 1, each rule's visibility on the owner-PC import is read from the
   committed coverage aggregates: a rule is **not visible** when its coverage status is
   `not_visible`, or when it is listed in `coverage.not_run` with any reason (for example
   `indicator_store_unavailable`, `popular_list_missing`, `no_baseline`). `visible`, `partial`
   and an N7 `no_baseline` that still ran count as visible.
2. **Never shipped.** A not-visible rule is reported as **"not visible"** with its reason, is
   not counted in gates 1 and 3, and is never shipped — whatever gate 2 or its unit tests say.
   A list produces only N1 Findings, so a list is not visible when N1 is not visible.
3. **Fail closed.** Missing coverage, or a rule without a status, stops the gates.
4. Gates 1–5 are otherwise unchanged.

## Implementation

`evaluation/network_gates.py` reads `coverage.detections` and `coverage.not_run` (already
written by `evaluation/network_benign_measure.py`), excludes not-visible items with reason
`not_visible_on_benign_corpus`, lists them under `not_visible` in the manifest report, and
refuses to run without this amendment's `FREEZE.json` record or with an altered copy of this
file. No engine, reader, detection or other frozen input changes.

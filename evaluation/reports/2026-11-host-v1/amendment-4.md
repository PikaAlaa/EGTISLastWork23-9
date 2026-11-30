# Host engine v1 — amendment 4 (30 November 2026)

Dated **pre-result** amendment, approved by the owner, under the amendment rule recorded in
`FREEZE.json` ("Later changes are dated pre-result amendments citing selection_rule.md
sha256 above"). It cites the frozen `selection_rule.md` with SHA-256
`56fefddfaf53d653d644e517f0f815ee67099441b57c11a868dfd1adabc9d6a4`, whose text is not
edited: this file is the amendment text and takes precedence over §4.1–4.8 where they differ.

**Before any measurement.** Checked on 30 November 2026: no host rule has been run on any
owner-PC log or EVTX-ATTACK-SAMPLES file; no benign, development-half or report-half result
exists (no `evaluation/local-results/host-v1/` in any checkout, nothing committed under this
folder beyond the frozen files). No result this could be tuned to has been seen.

## Reason

Gate 1 counts benign alerts. A rule that could not run on the owner's PC — because none of the
channels it reads was exported, or process creation is not logged — has 0 benign alerts and
passed gate 1 without having been tested against the benign corpus at all. That is a result of
the audit policy, not evidence about the rule.

## 4.9 Rules that could not run on the benign corpus (amendment 4)

1. **Visibility.** Before gate 1, each candidate's visibility on the owner-PC import is read
   from the committed coverage aggregates:
   - native rules: the host coverage report's status for that detection — `not_visible`
     (none of its source channels present; for H11/H12 no process creation logged; for H12
     no command lines logged), `unconfirmed` (channel present, no event of that id) or `visible`;
   - Sigma rules: `not_visible` when none of the channels its log source reads has an event,
     or, for `process_creation` rules, when no process creation (Security 4688 or Sysmon 1)
     is logged; otherwise `visible`.
2. **Never shipped.** A `not_visible` rule is reported as **"not visible"** with its reason, is
   not counted in gates 1 and 3, and is never shipped — whatever gate 2 or its unit tests say.
3. **Ran.** `unconfirmed` counts as visible: the rule ran over the channel and found nothing.
4. **Fail closed.** A candidate without a visibility record stops the gates.
5. Gates 1–4 are otherwise unchanged.

## Implementation

- `evaluation/host_benign_measure.py` adds `sigma_visibility` (rule → status and reason) to
  the aggregates; native coverage was already committed as `coverage`.
- `evaluation/host_gates.py` reads both, excludes `not_visible` rules with reason
  `not_visible_on_benign_corpus`, lists them under `not_visible` in the manifest report, and
  refuses to run without this amendment's `FREEZE.json` record or with an altered copy of
  this file.

# network.windows v1 — amendment 3 (19 December 2026)

Dated **pre-result** amendment under `selection_rule.md` §4.10, approved by the owner. It
cites the frozen `selection_rule.md` with SHA-256
`16cd3669f84b151754f2118db3e5dc82db4253ca74040868684242f3c70e8c78`, whose text is not
edited. This file records the owner's decision about the benign collection window. It changes
no rule text, gate, constant, threshold or expected detection.

**Before any measurement.** Checked on 19 December 2026: no network.windows rule has been run
on the owner's logs. No owner-PC aggregate, development-half or report-half result exists: there
is no `evaluation/local-results/network-windows-v1/` in any checkout on the owner's PC, and
nothing is committed under this folder beyond the frozen files and amendments 1–2. No network
results have been seen.

## Reason

19 Dec 2026: the DNS-Client log rolled over (only 14-19 Dec left) and firewall logging was off.

- `Microsoft-Windows-DNS-Client/Operational` was turned on on 30 November 2026 with a 512 MB
  maximum and overwrite-oldest retention. On 19 December it was full. Its oldest remaining
  event was from 14 December (about 5.2 days), and there was no archived copy. The data from
  30 November to 13 December is lost.
- Windows Firewall logging (allowed and dropped) was off on every profile, so no firewall data
  exists for that period.

## 4.13 Benign window (amendment 3)

Owner decision: keep the frozen rule; extend the window to 23 Dec (about 9 days, gate 1 limit
1 per rule); turn firewall logging on now.

1. **Backup.** The current DNS-Client log is exported on 19 December to `C:\exports\`, outside
   the repository, as a backup only. It is measured only if the 23 December export fails.
   Then the DNS-Client log maximum is raised to 2 GB so that it does not roll over again
   before 23 December.
2. **Firewall logging on.** Windows Firewall logging (allowed and dropped, 32 MB) is turned on
   on 19 December, so that the firewall-based rules have data from then on.
3. **One measurement on 23 December.** Both logs are re-exported on 23 December, and the
   benign measurement is run once on that export. N and the span per source are whatever the
   export covers. They are recorded as found and never padded (§4.4). Gate 1's limit is
   ⌊N/7⌋ as frozen; "about 9 days, limit 1" is the expectation, not a value set here. A rule
   whose source covers less (for example the firewall rules) is treated by §4.12
   (amendment 2) and the coverage report as frozen.
4. **Deadline.** If Part B cannot finish by 24 December 2026, its RESULTS.md records "not
   completed", and nothing ships for network.windows.
5. **Turn-off.** After the 23 December export, the owner returns the DNS-Client log and
   firewall logging to their settings before this amendment.

Gates 1–5 and §4.12 are otherwise unchanged. No code changes.

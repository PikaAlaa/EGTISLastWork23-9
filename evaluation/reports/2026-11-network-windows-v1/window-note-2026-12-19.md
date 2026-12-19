# network.windows v1 — benign window note (19 December 2026)

Dated note, written **before any measurement**: **window extended to 23 Dec because the DNS
log rolled over; no network results seen yet.**

This is not a rule change. `selection_rule.md` (SHA-256
`16cd3669f84b151754f2118db3e5dc82db4253ca74040868684242f3c70e8c78`) and amendments 1–2 are
unchanged. §4.4 already says the actual N and span are recorded and used, never padded. This
note records only when the corpus is exported and why.

## What was found (read-only, 19 December 2026)

- The DNS Client log (`Microsoft-Windows-DNS-Client/Operational`) was turned on on
  30 November 2026 with a 512 MB maximum and overwrite-oldest retention. On 19 December it was
  full, and its oldest remaining event was from 14 December. About 5.2 days were left, with no
  archived copy. The 30 November to 13 December part of the window is lost.
- Windows Firewall logging (allowed and dropped) was off on every profile, so no firewall data
  exists for that period.
- Checked the same day: no `evaluation/local-results/network-windows-v1/` exists in any
  checkout on the owner's PC, and nothing exists under this folder beyond the frozen files and
  amendments 1–2. No network.windows rule has been run on the owner's logs, so no result exists
  that this choice could follow.

## Owner decision (19 December 2026)

1. Export the current DNS log now, outside the repository, as a backup only. It is not
   measured unless the 23 December export fails.
2. Raise the DNS Client log maximum to 2 GB so it does not roll over again before 23 December.
3. Turn on Windows Firewall logging now (allowed and dropped, 32 MB per file), so that the
   firewall-based rules have data from 19 December onwards.
4. Re-export on 23 December and run the benign measurement once on that export. N and the
   span per source are whatever that export covers. They are recorded as found, and N is not
   padded. If Part B cannot finish by 24 December, its RESULTS.md records "not completed", and
   nothing ships for network.windows.
5. After the 23 December export, the owner turns the extra logging back off.

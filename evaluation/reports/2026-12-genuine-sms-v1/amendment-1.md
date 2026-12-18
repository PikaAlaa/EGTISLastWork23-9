# Amendment 1 (18 December 2026, after run 1, before run 2)

**Run 1 was a failed setup, not a measurement** (`run1_failed_setup.json`). The isolated
database had no blacklist snapshot, so every message with a link returned `INCOMPLETE`
(`blacklist_empty`). A real ETIS install always holds feed snapshots, so run 1 says nothing
about how ETIS treats these messages.

**What was seen before this amendment:** the run 1 per-message output (verdicts, reasons and
text-model signals) for all 10 messages. Labels, models, thresholds, rules and texts are
unchanged; this amendment changes only the database setup.

**Change.** Run 2 seeds the isolated database with one active, invented, non-matching
blacklist entry per required source (`phishtank`, `openphish`) and an accepted snapshot
captured on the run day. This reproduces the normal state of an install whose feeds were
refreshed today and contain none of these 10 URLs. It does not claim that the real feeds
would not list them: in a live install a listed URL would only raise a verdict.

**Run 2 is final**, whatever it shows; there is no run 3.

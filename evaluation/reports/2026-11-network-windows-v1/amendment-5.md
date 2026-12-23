# network.windows v1 — amendment 5 (23 December 2026)

**Status: approved by the owner on 23 December 2026**, after the first gate 4 result and before the re-measurement.

Gate 4 (§4.6 item 4) says that if the CPU limit fails, nothing ships and a dated amendment is required before
re-measuring. This is that amendment. It allows **exactly one** re-measurement of gate 4 and nothing else. The rule keeps
SHA-256 `16cd3669f84b151754f2118db3e5dc82db4253ca74040868684242f3c70e8c78`.

## What had been seen

Unlike amendments 1–4, this one is made after results were seen, and the report must say so:

- the benign counts of 23 December (2 device-days; findings from N6, N7 and N9 only; labels still pending);
- the first gate 4 result: warm-up 195.9 s; runs 173.539, 80.435, 79.581, 79.257 and 136.06 s; p95 173.539 s against a
  limit of 120 s: **failed**.

## Reason

The five runs do identical work, yet two took about twice as long as the other three. The quiet check samples the
processor for 5 seconds before each run only. Other programs were open, little memory was free and Windows was in its
Balanced power mode. These may explain the difference; **the cause was not proven**.

## The one re-measurement

- Same script, export, code, rules, 1,000,000 DNS events, 1,000,000 firewall lines, one warm-up, 5 runs, nearest-rank p95
  and 120 s limit.
- The PC is on mains power in the Best performance mode, with browsers and other large programs closed, and is not used
  during the runs. The 15% quiet check before each run stays.
- The result is final, pass or fail. The first result stays recorded and both are reported.

## Unchanged

The rule text, gates, limits, constants, lists, model, thresholds, frozen inputs, the benign measurement and its counts.

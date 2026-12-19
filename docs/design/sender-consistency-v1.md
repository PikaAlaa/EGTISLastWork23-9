# Sender-consistency v1 — candidate verdict rules from real Egyptian SMS patterns (19 December 2026)

**Status:** candidate. Implemented behind `ETIS_SENDER_POLICY=sender-consistency-v1` and **off**
by default. It ships only if the frozen gates in
`evaluation/reports/2026-12-sender-consistency-v1/rule.md` pass on data ETIS has never seen.

## 1. Where the patterns come from

1. **The owner's 10 real SMS** (`evaluation/reports/2026-12-genuine-sms-v1`, exposed: used to
   design these rules, so never used to evaluate them).
2. **Published research and official warnings** (sources at the end).

| Pattern | Owner's real SMS | Outside evidence |
| --- | --- | --- |
| Scams come from personal mobile numbers; brands use sender names | All 4 scams from +2011/+2012 numbers; all 6 legitimate from names (ECA, Orange, OrangeCash, AirFranceEG, …) | In 7,726 user reports, about 92% of scams came from phone numbers (Timko et al. 2025). Alphanumeric sender IDs are normally reserved for one-way brand messages (Smishtank, 2024). A sender name can still be spoofed. |
| Job / easy-money offers with a daily amount | SHEIN 1,000–5,000 EGP/day, Amazon 1,000–8,000 EGP/day, "earn 2,000 EGP a day" | Central Bank of Egypt and NBE warnings (Oct 2026, "معًا نكافح الاحتيال") about fake job offers with large pay; FTC task-scam warnings |
| Move the victim to WhatsApp, often a foreign number | wa.me/263… (Zimbabwe), wa.me/1… (US) | Recruiter texts that push to WhatsApp or show a foreign number are a listed red flag (WUZZUF; FTC-based guides) |
| Shortened links | rb.gy in a scam; bit.ly also in two legitimate promotions | Shorteners are common in smishing (SmishViz/Smishtank analysis) — so a shortener alone is not enough |
| Official brand links in brand promotions | Orange and OrangeCash link to myo.orange.eg | ETIS brand registry already holds verified domains |

## 2. Candidate rules

- **C1 — job-scam corroboration (raises).** If the text model is HIGH but uncorroborated, the
  message contains a job or easy-money offer with a stated amount, **and** it has a shortened
  link or a WhatsApp link to a non-Egyptian number, the text HIGH counts as corroborated
  (`text_high_job_scam_pattern`) → HIGH. It does not use the sender field, so it can be tested
  on data without senders.
- **C2 — official-links calm (lowers).** If the only warning is an uncorroborated text-model
  HIGH, every link is a verified official domain of a registered brand, and there is no secret
  request or urgent call-to-action, the text-model signal is dropped → LOW.

Neither rule uses the displayed sender name to trust a message. The explanation-only
"Sender checks" (`app/engines/sender_checks.py`) stay as they are.

## 3. Evaluation data (unseen)

**Arabic SMS Spam Dataset** (Saad, Aborizka, Kamel, Dahroug — AASTMT; Zenodo
10.5281/zenodo.24934692, v1.0.0, CC BY 4.0): 28,429 real SMS from phones in Egypt
(July 2020–October 2023), 25,105 ham and 3,324 spam, personal details masked. Its labels are
ham/spam, not phishing: spam includes unwanted promotions. It is downloaded on the owner's PC,
kept outside git (`data/external/`), and cited in `docs/data-licences.md`.

## Sources

- Timko et al., "An Overview of 7726 User Reports: Uncovering SMS Scams and Scammer Strategies", arXiv 2508.05276.
- Timko & Rahman, "Smishing Dataset I", arXiv 2402.18430.
- Central Bank of Egypt fake-job warning, October 2026 (banker.news/156313; akhbarelyom.com/news/NewDetails/4891769/1); NBE warning (bnok24.com/?p=282756).
- WUZZUF, "How to Spot Fake Job Ads and Recruitment Scams in Egypt and Saudi Arabia".
- Zenodo record 24934692 (dataset above).

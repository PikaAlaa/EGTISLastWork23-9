# Egypt threat landscape v1: match rates on real Egyptian SMS (21 December 2026)

Descriptive measurement, no gate (see `README.md` and `docs/design/egypt-threat-landscape-v1.md`).
One run on the owner PC with `python evaluation/egypt_threat_match_eval.py`, nothing tuned.

- Dataset: Zenodo record 24934692, `ARA_SMS_Dataset_Final.csv`, SHA-256
  `32cf9ca6f209c8c73e203424b3c51c91b785827af639c2a8f0537c5026b591d0` (matches the committed
  `evaluation/reports/2026-12-sender-consistency-v1/data_lock.json`).
- Catalog version: 2026-12-20.
- Messages: 25,105 ham and 3,324 spam (28,429 in all).
- Raw counts: `match_rates.json` (counts only; no message text, number or URL).

## Any-match rate

| Label | Messages | Matched any entry | Rate  |
|-------|---------:|------------------:|------:|
| Ham   | 25,105   | 0                 | 0.00% |
| Spam  | 3,324    | 257               | 7.73% |

## Per catalog entry

Rates are matches divided by all messages of that label. A message can match more than one entry:
the per-entry spam counts add up to 261, against 257 distinct spam messages.

| Entry                    | Text rule | Ham matches | Ham rate | Spam matches | Spam rate |
|--------------------------|-----------|------------:|---------:|-------------:|----------:|
| EG-BANK-IMPERSONATION    | yes       | 0           | 0.00%    | 4            | 0.12%     |
| EG-INSTAPAY-WALLET       | yes       | 0           | 0.00%    | 4            | 0.12%     |
| EG-TRAFFIC-FINE          | yes       | 0           | 0.00%    | 0            | 0.00%     |
| EG-POST-PARCEL           | yes       | 0           | 0.00%    | 2            | 0.06%     |
| EG-FAKE-JOB              | yes       | 0           | 0.00%    | 223          | 6.71%     |
| EG-INVESTMENT-APP        | yes       | 0           | 0.00%    | 0            | 0.00%     |
| EG-WHATSAPP-CODE         | yes       | 0           | 0.00%    | 0            | 0.00%     |
| EG-FAKE-OFFER-PRIZE      | yes       | 0           | 0.00%    | 28           | 0.84%     |
| EG-DOC-SHARE-PHISH       | yes       | 0           | 0.00%    | 0            | 0.00%     |
| EG-TARGETED-SPYWARE      | no        | 0           | n/a      | 0            | n/a       |
| EG-RANSOMWARE-ORGS       | no        | 0           | n/a      | 0            | n/a       |
| EG-ISP-TRAFFIC-INJECTION | no        | 0           | n/a      | 0            | n/a       |
| EG-PREINSTALLED-MALWARE  | no        | 0           | n/a      | 0            | n/a       |
| EG-DDOS                  | no        | 0           | n/a      | 0            | n/a       |
| EG-GNSS-INTERFERENCE     | no        | 0           | n/a      | 0            | n/a       |

The six entries marked "no" have no text pattern (they are covered by indicators, host rules,
the network engine or the GPS check, or are not covered), so they cannot match an SMS.

## Reading

Matches are explanation only and never change a verdict: the intel.egypt finding is emitted
only beside a phishing finding for the same scan, and the /analyze result is unchanged. No entry
matched more than 2% of ham. In fact none matched any of the 25,105 legitimate messages, so no
entry is marked noisy and no pattern needs review. The patterns were not changed for this
measurement. The spam rate mostly reflects fake job offers (223 of 257). The labels are ham and
spam, not phishing, so a low spam rate for an entry does not by itself mean it misses scams.

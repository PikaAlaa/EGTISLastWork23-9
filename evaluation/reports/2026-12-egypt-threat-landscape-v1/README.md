# Egypt threat landscape v1: match rates

Descriptive measurement for `docs/design/egypt-threat-landscape-v1.md`. The matches are explanation only, so there is no gate.

Run on the owner PC after the Zenodo dataset is locked:

    python evaluation/egypt_threat_match_eval.py

`match_rates.json` (written by the script) holds counts only: messages per label, how many ham and spam messages matched any entry, and per-entry counts. No message text, number or URL is stored.

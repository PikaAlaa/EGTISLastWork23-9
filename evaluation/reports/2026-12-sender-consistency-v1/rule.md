# Sender-consistency v1 — frozen evaluation rule (19 December 2026, before the data is seen)

**Data.** `ARA_SMS_Dataset_Final.csv` from Zenodo 10.5281/zenodo.24934692 v1.0.0, downloaded on
the owner's PC to `data/external/egypt-sms-zenodo-24934692/` (ignored by git). Its SHA-256 is
recorded in `data_lock.json` at download, before any scoring. All 28,429 messages are used once;
the dataset's 10% holdout is also reported on its own.

**Columns.** The script takes the text column and the ham/spam label column from the README;
if either is ambiguous it stops and asks. No message text, phone number or URL from the dataset
is ever committed: only the counts below.

**Runs.** Two passes with the release code, isolated in-memory database, network blocked, the
healthy non-matching blacklist setup of genuine-SMS amendment 1, `sender_type` unknown:
(A) `ETIS_SENDER_POLICY` unset (current policy) and (B) `sender-consistency-v1`.

**Reported (both passes).** Ham flagged MEDIUM or HIGH / 25,105; ham HIGH; spam flagged / 3,324;
spam HIGH; INCOMPLETE count; for B, messages changed by C1 and by C2, split ham/spam. Pass A is
the first real-world Egyptian false-alarm measurement of ETIS and is reported whatever happens.

**Gates.**
- **C1 ships** only if it raises at most 0.05% of ham to HIGH (≤ 12 of 25,105) **and** raises at
  least 1 spam message.
- **C2 ships** only if it lowers at least 1 ham false alarm **and** lowers no more spam
  messages than ham messages.
- A rule that fails stays off; the other may still ship. Nothing is tuned after the run; a
  failed or broken run is recorded, and any re-run needs a dated amendment.

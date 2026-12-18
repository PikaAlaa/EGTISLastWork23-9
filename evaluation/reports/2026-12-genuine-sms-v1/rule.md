# Genuine Egyptian SMS spot check v1 — frozen rule (18 December 2026, before any scoring)

**What it is.** The first genuine Egyptian SMS ever run through ETIS: 10 messages from the
owner's own phone (screenshots shared 18 December 2026), transcribed by hand. It is a
**real-world spot check, not the sealed final test**: n = 10 is far too small to estimate
accuracy, and it is never used to choose, tune or change any model, threshold, rule or text.

**Data.** `data/private/genuine-sms-v1/messages.json` (ignored by git: it holds third-party
phone numbers). Only its SHA-256 and the aggregate results below are committed.

**Labels, fixed before scoring** (written by Claude from the message content, to be confirmed
by the owner; a label the owner changes later is recorded as a dated amendment, and the
original result stays in the report):

| Id | Sender shown | Label | Kind |
| --- | --- | --- | --- |
| G01 | company name (ECA) | legitimate | government awareness |
| G02 | company name (Suit Shop) | legitimate | retail marketing, bit.ly link |
| G03 | company name (pharmacy) | legitimate | pharmacy marketing with mobile number |
| G04 | mobile number | phishing | account-suspension scam asking for a call back |
| G05 | mobile number | phishing | job scam impersonating SHEIN, WhatsApp link to a foreign number |
| G06 | company name (AirFranceEG) | legitimate | airline marketing, bit.ly link |
| G07 | mobile number | phishing | job scam impersonating Amazon, WhatsApp link to a foreign number |
| G08 | mobile number | phishing | earn-money scam, rb.gy short link |
| G09 | company name (OrangeCash) | legitimate | wallet marketing (start of message not visible) |
| G10 | company name (Orange) | legitimate | telecom marketing (link path not visible) |

**Procedure.** One run of `POST /analyze` on the release commit with `text`, the URL left
empty (ETIS extracts links from the text), and `sender_type` as shown on the phone. Isolated
in-memory database, no network, no URL fetched or resolved. Run once; results are final.

**Reported.** Per message: verdict, decisive reason, supporting signals. Aggregates: phishing
messages flagged (MEDIUM or HIGH) / 4, of them HIGH / 4; legitimate messages flagged
(MEDIUM or HIGH) / 6, of them HIGH / 6. No precision, accuracy or F1 is computed (n too small).

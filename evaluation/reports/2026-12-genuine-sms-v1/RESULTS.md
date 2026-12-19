# Genuine Egyptian SMS spot check v1 — results (run 2, 18 December 2026)

First genuine Egyptian SMS run through ETIS: 10 messages from the owner's phone, labels fixed
before scoring (`rule.md`), one valid run (run 2, after amendment 1; run 1 was a failed setup).
Release commit `14cfb30`. **n = 10: a spot check, not an accuracy estimate and not the sealed
final test.** Nothing was tuned or changed because of these results.

## Summary

| Group | Messages | Flagged (MEDIUM or HIGH) | HIGH |
| --- | --- | --- | --- |
| Phishing / scam | 4 | **4** | 0 |
| Legitimate | 6 | **2** | 0 |

## Per message

| Id | Label | Sender shown | Verdict | Why |
| --- | --- | --- | --- | --- |
| G01 | legitimate | company (ECA) | LOW | no warning signs |
| G02 | legitimate | company (Suit Shop) | **MEDIUM** | text model high (p = 0.112, above the 0.101 high threshold), uncorroborated |
| G03 | legitimate | company (pharmacy) | LOW | no warning signs |
| G04 | phishing | mobile number | MEDIUM | scam keywords + text model high (p = 0.984) |
| G05 | phishing | mobile number | MEDIUM | text model high (p = 1.000), uncorroborated |
| G06 | legitimate | company (AirFranceEG) | LOW | no warning signs |
| G07 | phishing | mobile number | MEDIUM | text model high (p = 0.999), uncorroborated |
| G08 | phishing | mobile number | MEDIUM | text model high (p = 0.940), uncorroborated |
| G09 | legitimate | company (OrangeCash) | LOW | link recognised as Orange Egypt's official domain |
| G10 | legitimate | company (Orange) | **MEDIUM** | text model high (p = 0.988), although the link is Orange Egypt's official domain |

## What it shows

- **Every scam was flagged** (4/4), all at MEDIUM. None reached HIGH because a text-only HIGH
  needs corroboration, and the scams' links (`wa.me`, `rb.gy`) are shared-hosting or shortener
  domains that ETIS deliberately does not judge by domain.
- **Two of six legitimate marketing messages were flagged MEDIUM** by the text model alone,
  including an Orange offer whose link is Orange's own verified domain.
- **No message was HIGH**, right or wrong.

## Observations for a future rule (not applied)

These would need a new frozen, dated rule measured on new data before any change:

1. A message from a company sender whose links are all the matched brand's verified domains
   could keep a text-only signal at LOW (would have changed G10).
2. A mobile-number sender + a WhatsApp link to a foreign country code + a salary or "earn
   per day" offer could count as corroboration (would have raised G05 and G07).
3. More genuine Egyptian SMS, collected with consent, are needed before any accuracy claim.

## Follow-up (19 December 2026): shown as explanation only

`backend/app/engines/sender_checks.py` now shows these observations beside the verdict in the
console ("Sender checks"): links that all go to the brand's verified website from a company
sender, a WhatsApp link to a non-Egyptian number, a shortened link, a job or easy-money offer, a
personal-number sender, and the combined job-scam pattern. They are **explanation only**: a
test (`backend/tests/test_sender_checks.py`) checks that the verdict, decisive reason and
supporting signals are identical with and without them. Turning any of them into a verdict rule
still needs a new frozen rule and new data.

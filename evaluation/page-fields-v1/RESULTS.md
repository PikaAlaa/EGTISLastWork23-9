# Four-step protection v1: gate results

24 December 2026, owner's PC, Windows 11, Edge. Gates: [design, section 8](../../docs/design/phishing-four-steps-v1.md).

| Gate | Result | Status |
| --- | --- | --- |
| 1. Fields | Report pages: 48 of 48 sensitive fields found with the right category; 0 of 70 other fields marked | **Passed** |
| 2. False alarms on ordinary pages | Needs the owner: [instructions](ORDINARY-PAGES-CHECK.md) | **Not done** |
| 3. Privacy | Marker text typed into fields and placed in labels, titles and fragments: 0 occurrences in requests or storage | **Passed** |
| 4. Verdicts | Existing URL and message tests unchanged; protocol v1 and v2 give the same verdict | **Passed** |
| 5. Speed | Warning ready within 1 second on 26 of 27 pages (96.3%); median 0.12 s | **Passed** |

- **Gate 1** was measured once, after the word list was committed (`7496b89`). The same author wrote the pages and the
  rules, so a perfect score shows only that the rules work as intended, not how they do on real sites.
- **Gate 5** ran against the real local server with a temporary copy of the database, on invented pages with a card
  field that had the focus from the start. It ran four times: three times with out-of-date phishing lists (every answer
  was INCOMPLETE) and once with the list dates set to today in the copy. Each run had 26 of 27 within 1 second. The
  slow page was always the first after ETIS starts, about 1.0 s, when the "still checking" note appears.
- **Real browser:** `npm run test:extension` in `etis-frontend` runs 22 checks in Edge on invented pages: all passed.
  The test copy of the extension already has site access, because a script cannot answer the browser's own question.
- **Not tested:** the browser's permission question itself, Google Chrome, and real pages.

When the OpenPhish or PhishTank list is out of date, ETIS cannot call a link LOW, so every page with a sensitive field
shows "ETIS could not check this page". Start ETIS normally so that the lists refresh.

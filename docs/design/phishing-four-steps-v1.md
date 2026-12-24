# Four-step phishing protection v1: design

Status: **approved by the owner on 24 December 2026**, including the three decisions in section 10. It extends [browser extension v1](browser-extension-v1.md), whose section 1 excludes page forms and
automatic checks. That document stays unchanged; this one replaces those two limits only where it says so.

## 1. Goal

Phishing does its harm when a person enters their details. ETIS must cover all four steps of the attack, and
must say which steps it checked every time.

| Step | Today | With this design |
| --- | --- | --- |
| 1. A message asks for details | Checked; a request for a PIN, password or code can support HIGH | Same verdict, plus a line naming what the message asks for |
| 2. The message has a fake link | Checked when pasted, or when the user clicks the extension | Also checked automatically on pages that ask for details, if the user turns that on |
| 3. The page asks for details | Not checked | The extension finds password, card, PIN, code and national ID fields |
| 4. The user is about to type | Not covered | A warning when the user enters such a field, before typing |

ETIS cannot prove that a page is real. No text may say "safe", "real" or "genuine".

## 2. Two modes

- **Click mode (default).** "Check current tab" runs steps 2 and 3. It needs no new permission. After the check,
  step 4 works on that page until it is closed or reloaded.
- **Automatic protection (off by default).** One switch in the popup. Steps 2, 3 and 4 then run on every page
  that has a sensitive field, without a click. The browser asks the user to allow access to all sites
  (`optional_host_permissions`), and switching it off gives that permission back.

Pages without a sensitive field are never sent to ETIS in automatic mode, so most browsing causes no request.

## 3. Finding sensitive fields (step 3)

A small bundled script runs in the browser's isolated world, in the top page only.

It may read, for visible `input` fields: `type`, `autocomplete`, `name`, `id`, `inputmode`, `maxlength`,
`placeholder`, `aria-label` and the text of the field's own label. It matches them against a fixed Arabic and
English word list and returns only these categories: `password`, `card_number`, `card_cvv`, `card_pin`,
`one_time_code`, `national_id`.

It must never read a field's value, listen to key, input, paste or submit events, or return label text, page
text, titles or HTML. Fields added later are found with a rate-limited observer. Fields inside an embedded frame
from another site cannot be read; the result then says "part of this page could not be checked".

## 4. What the user sees (step 4)

The link verdict still comes from the unchanged URL policy. Page fields never change it. They only choose the
warning text. `official` means the host belongs to a verified brand domain; ETIS has 37 of them for 28 brands,
so **most honest sites are not on the list** and the text must not suggest otherwise.

| Link result | Fields on the page | Warning |
| --- | --- | --- |
| HIGH | Any sensitive field | Strong: "Do not enter your details. This link has strong signs of phishing." |
| MEDIUM | Any sensitive field | Caution: "Check the address before you enter your details." |
| LOW, not official | `card_pin` with `card_number` | Caution: "This page asks for your card PIN. Banks and shops should not ask for it online." |
| LOW, not official | Card, PIN, code or national ID | Small note: "ETIS does not know this site. Check the address before you continue." |
| LOW, not official | Password only | Popup only, to avoid a warning on every login page |
| LOW, official | Any | Popup only: "The address belongs to a known official domain." |
| INCOMPLETE or no answer | Any sensitive field | Small note: "ETIS could not check this page." Never shown as LOW |

The check starts when a sensitive field is found, so the answer is normally ready before the user reaches the
field. If it is not, the note says that the check is still running. Warnings appear once per page load beside the
page, not over the field. ETIS warns; it does not block typing or sending.

Both the popup and the Live Analysis result list the four steps as "warning", "nothing found" or "not checked".

## 5. Step 1: messages

`/analyze` gains an explanation-only list of what the message asks for, using the categories of section 3. It
never changes LOW, MEDIUM or HIGH: the message rules and thresholds are frozen. Known gap: today's secret-request
rule does not react to a request for a national ID number. The new list names it, but the verdict does not change.

## 6. Data and privacy

- Only the page's address, without its fragment, goes to ETIS on `127.0.0.1:8000`, as today. Field categories
  stay in the extension. Nothing goes to any other host.
- No address, hash, category, result or time is stored by the extension or the server. There is no list of
  visited, trusted or dismissed sites. "Pause until the browser restarts" is kept in memory only.
- Automatic mode is off in private windows and skips local and private-network addresses.
- The switch explains, in Arabic and English, that the extension will be able to see every site, what it reads,
  and what it never reads.

## 7. Protocol and security

- New schema `extension-check-v2` adds one response field, `official_host`. Version 1 keeps working.
- The page script may send the background only a set of the fixed categories. The background takes the address
  from the browser, never from the message, and accepts such messages only from the top frame of a tab while that
  mode is active. Pairing and settings actions stay limited to the real popup.
- The page script never receives the pairing token. Limits stay at 30 checks a minute and 2 at a time; beyond
  them the result is "not checked".
- A page can hide, imitate or cover a warning, or draw a field that is not an `input`. The popup stays the
  trusted place to read a result.

## 8. Evaluation, frozen before any result

1. **Fields:** invented Arabic and English pages for each category and look-alikes such as search boxes, coupon
   codes and order numbers. Split into development and report families before writing the word list. Gate on the
   report family: at least 95% of sensitive fields found, and at most 2% of other fields marked sensitive.
2. **False alarms:** the owner opens at least 50 ordinary login, shop, bank and government pages. Only counts are
   kept. Gate: no strong warning, and at most 1 caution.
3. **Privacy:** marker text placed in values, labels and titles must never appear in a request, storage or log.
   Gate: zero.
4. **Verdicts:** every existing URL and message test gives the same verdict. Gate: zero changes.
5. **Speed:** the warning is ready within 1 second of finding a field in 95% of checks on the owner's PC.

If gate 1, 2 or 5 fails, automatic protection does not ship; click mode ships only if gates 1, 3 and 4 pass. No
phishing page is ever opened. These gates do not measure how many real phishing pages ETIS catches: the URL model
still misses many new ones (final report, 8.2).

## 9. Building steps

1. Verify the browser rules marked below; freeze section 8 and the word list.
2. Step 1 list and the four-step summary in Live Analysis.
3. Protocol v2, then field detection and warnings in click mode.
4. Automatic protection with its permission switch.
5. Privacy, false-alarm and speed gates; hand test in Edge and Chrome; report and guides.

**To verify** in the official Chrome and Edge documentation: optional host permissions and their removal, script
registration, frame and worker lifetime, and private-window behaviour.

## 10. Owner decisions (24 December 2026)

1. Allow the extension to read field types and labels (section 3), never values: **approved**.
2. Add automatic protection as a switch that is off by default: **approved**.
3. Warn only, without blocking: **approved**, because a wrong block could stop a real payment.

### As built (24 December 2026)

Differences from the text above, all stricter or smaller:

- In automatic mode the page script sends no categories, only that a sensitive field exists.
- Automatic checks run one at a time, with at most 20 waiting; beyond that the page is "not checked".
- Page scripts are blocked from the extension's storage, which holds the pairing token.
- The "still checking" note appears after 1 second and, in automatic mode, in both languages.
- "Pause" uses the browser's in-memory session storage.

Edge confirmed in the real-browser test: script registration, isolated world, closed warning, popup-only commands and
in-memory session storage. The browser's own permission question and Google Chrome remain **to verify** by hand.

## 11. Not included

Phone apps, the Telegram bot, embedded payment frames, blocking, page screenshots or logos, a list of all honest
sites, and changes to any frozen model, rule or threshold.

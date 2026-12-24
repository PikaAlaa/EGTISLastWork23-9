# Page field test v1

Invented page fields for gate 1 of [the four-step design](../../docs/design/phishing-four-steps-v1.md), section 8.
Both files were committed on 24 December 2026, before the word list was written.

- `development.json` is used while writing the word list.
- `report.json` is measured once with the finished list. No word is changed because of its result.

Frozen counting rule: a sensitive field is **found** when the detector returns its expected category. It also counts
as found when the detector returns another sensitive category, but the report states how many had the wrong one.
A field with `expected: null` is a **false mark** when the detector returns any category. Gate: at least 95% found and
at most 2% false marks on `report.json`. Boxes with the same `group` stand next to each other.

Limit: the same author wrote the pages and the word list, so this shows that the rules work as intended. It does not
show how well they work on real sites; the ordinary-page check (gate 2) looks at that.

// node evaluation/page-fields-v1/measure.mjs development|report
import { readFileSync } from 'node:fs';
import { runInThisContext } from 'node:vm';

const at = (path) => new URL(path, import.meta.url);
runInThisContext(readFileSync(at('../../browser-extension/page_guard.js'), 'utf8'));
const { pages } = JSON.parse(readFileSync(at(`./${process.argv[2] || 'development'}.json`), 'utf8'));
const total = { sensitive: 0, found: 0, wrong_category: 0, other: 0, false_marks: 0 };
const errors = [];
for (const page of pages) {
  const got = globalThis.__etisPageGuard.classifyFields(page.fields.map((item) => item.field));
  page.fields.forEach((item, i) => {
    if (item.expected) {
      total.sensitive += 1;
      if (got[i]) total.found += 1;
      if (got[i] && got[i] !== item.expected) total.wrong_category += 1;
    } else {
      total.other += 1;
      if (got[i]) total.false_marks += 1;
    }
    if (got[i] !== item.expected) errors.push({ family: page.family, field: item.field, expected: item.expected, got: got[i] });
  });
}
const gate = total.found / total.sensitive >= 0.95 && total.false_marks / total.other <= 0.02;
console.log(JSON.stringify({ ...total, found_rate: +(total.found / total.sensitive).toFixed(4), false_mark_rate: +(total.false_marks / total.other).toFixed(4), gate_passed: gate, errors }, null, 1));

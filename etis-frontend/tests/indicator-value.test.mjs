// IndicatorValue's screen-reader status must stay a 1px box. In MUI `sx`, a bare `width: 1` means 100%,
// which made the hidden box as wide as the page and caused horizontal overflow (demo smoke test).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

test('hidden status box uses pixel sizes, not sx fractions', () => {
  const source = readFileSync(new URL('../src/components/IndicatorValue.tsx', import.meta.url), 'utf-8');
  const box = source.slice(source.indexOf('role="status"'), source.indexOf('</Box>', source.indexOf('role="status"')));
  assert.match(box, /width: '1px'/);
  assert.match(box, /height: '1px'/);
  assert.doesNotMatch(box, /width: 1\b|height: 1\b/);
});

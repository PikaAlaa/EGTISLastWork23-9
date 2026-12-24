import test from 'node:test';
import assert from 'node:assert/strict';
import { fourStepStatus } from '../src/api/fourSteps.ts';

const link = { analysis_complete: true, brand: { score: 0, decisive: false }, patterns: [], blacklist: { match_type: null } };
const status = (extra: object) => fourStepStatus({ supporting_signals: [], checked_links: [], links_truncated: false, requested_details: null, ...extra } as never);

test('steps without input are not checked, never clear', () => {
  assert.deepEqual(status({}), ['notChecked', 'notChecked', 'notChecked', 'notChecked']);
});
test('a requested detail and a listed link are warnings', () => {
  assert.deepEqual(status({ requested_details: ['card_pin'], checked_links: [{ ...link, blacklist: { match_type: 'exact' } }] }).slice(0, 2), ['warning', 'warning']);
});
test('a clean link is clear only when its check was complete', () => {
  assert.equal(status({ checked_links: [link] })[1], 'clear');
  assert.equal(status({ checked_links: [{ ...link, analysis_complete: false }] })[1], 'notChecked');
  assert.equal(status({ checked_links: [link], links_truncated: true })[1], 'notChecked');
});

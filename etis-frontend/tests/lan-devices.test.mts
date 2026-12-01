// "Devices (LAN)" view rules (docs/design/windows-agent-lan-v1.md §8 F1, F2, F4; §10 step 8).
// Everything is invented. Run: node --experimental-strip-types --test tests/lan-devices.test.mts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  AGENT_ENGINES, STALE_AFTER_MS, coverageSummary, displayStatus, engineView, hasQueueLoss, queueNotes, totalFindings,
} from '../src/api/lanDevices.ts';
import { routeDecision } from '../proxy-routes.mjs';

const NOW = Date.parse('2026-11-30T12:00:00Z');
const ago = (ms: number) => new Date(NOW - ms).toISOString();
const en = JSON.parse(readFileSync(new URL('../src/i18n/locales/en.json', import.meta.url), 'utf-8'));
const ar = JSON.parse(readFileSync(new URL('../src/i18n/locales/ar.json', import.meta.url), 'utf-8'));

const read = (records = 3) => ({ status: 'read' as const, records });
const gone = { status: 'unreadable_or_absent' as const, records: 0 };

test('a revoked device is revoked whatever its last report', () => {
  assert.equal(displayStatus({ status: 'revoked', last_seen_at: ago(1000) }, NOW), 'revoked');
});

test('an active device is stale only after more than 24 hours without a report', () => {
  assert.equal(displayStatus({ status: 'active', last_seen_at: ago(60 * 60 * 1000) }, NOW), 'active');
  assert.equal(displayStatus({ status: 'active', last_seen_at: ago(STALE_AFTER_MS) }, NOW), 'active');
  assert.equal(displayStatus({ status: 'active', last_seen_at: ago(STALE_AFTER_MS + 1) }, NOW), 'stale');
  assert.equal(displayStatus({ status: 'active', last_seen_at: null }, NOW), 'stale');
  assert.equal(displayStatus({ status: 'active', last_seen_at: 'not a date' }, NOW), 'stale');
});

test('an engine that never reported is "not reported", not zero gaps and not clean', () => {
  const view = engineView({}, 'host.windows');
  assert.equal(view.reported, false);
  assert.deepEqual(coverageSummary({}), { kind: 'none' });
  assert.deepEqual(coverageSummary(undefined), { kind: 'none' });
  assert.deepEqual(coverageSummary(null), { kind: 'none' });
});

test('an unreadable source, a rule that is not visible, and an engine not set up are all gaps', () => {
  const view = engineView({ engines: { 'network.windows': {
    sources: { firewall_1: gone, dns_client_1: read() },
    detections: { N1: 'visible', N3: 'not_visible', N8: 'partial', N9: 'inactive' },
    health: ['indicator_store_unavailable'],
  } } }, 'network.windows');
  assert.equal(view.reported, true);
  assert.equal(view.gaps, 3, 'one unreadable source + one not_visible rule + one partial rule');
  const unset = engineView({ engines: { 'host.windows': { sources: {}, detections: {}, health: ['engine_not_configured'] } } }, 'host.windows');
  assert.equal(unset.gaps, 1);
});

test('the summary counts engines that did not report as gaps, and says "no gaps" only when everything reported cleanly', () => {
  const clean = { sources: { a: read() }, detections: { N1: 'visible' as const }, health: [] };
  const all = { engines: Object.fromEntries(AGENT_ENGINES.map((engine) => [engine, clean])) };
  assert.deepEqual(coverageSummary(all), { kind: 'full' });
  const oneMissing = { engines: { 'host.windows': clean, 'malware.files': clean } };
  assert.deepEqual(coverageSummary(oneMissing), { kind: 'gaps', count: 1 });
  const onlyOne = { engines: { 'host.windows': clean } };
  assert.deepEqual(coverageSummary(onlyOne), { kind: 'gaps', count: 2 });
});

test('queue counters are returned as reported, including zero, and only overflow counts as loss', () => {
  assert.equal(queueNotes({}), null);
  const quiet = queueNotes({ queue_status: {
    queued_batches: 2, queued_findings: 5, queue_overflow_batches_dropped: 0, queue_overflow_findings_dropped: 0,
    queue_expired_findings_count: 4, local_rejected_batches_count: 1 } });
  assert.deepEqual(quiet, { overflowBatches: 0, overflowFindings: 0, expiredFindings: 4, rejectedBatches: 1,
    queuedBatches: 2, queuedFindings: 5 });
  assert.equal(hasQueueLoss(quiet), false, 'expired or rejected batches alone are not an overflow loss');
  assert.equal(hasQueueLoss(null), false);
  const lossy = queueNotes({ queue_status: {
    queued_batches: 100, queued_findings: 900, queue_overflow_batches_dropped: 3, queue_overflow_findings_dropped: 12,
    queue_expired_findings_count: 0, local_rejected_batches_count: 0 } });
  assert.equal(hasQueueLoss(lossy), true);
});

test('total findings adds every severity', () => {
  assert.equal(totalFindings({ findings_by_severity: { high: 2, low: 5 } }), 7);
  assert.equal(totalFindings({ findings_by_severity: {} }), 0);
});

test('the proxy exposes device list and detail as GET and revoke as the only write', () => {
  assert.equal(routeDecision('/api/devices', 'GET'), 'allowed');
  assert.equal(routeDecision('/api/devices/12', 'GET'), 'allowed');
  assert.equal(routeDecision('/api/devices/12/revoke', 'POST'), 'allowed');
  for (const [path, method] of [
    ['/api/devices', 'POST'], ['/api/devices/12', 'PATCH'], ['/api/devices/12', 'DELETE'], ['/api/devices/12/revoke', 'GET'],
    ['/api/devices/12/revoke', 'PUT'],
  ]) assert.equal(routeDecision(path, method), 'method_not_allowed', `${method} ${path}`);
  for (const [path, method] of [
    ['/api/devices/pairing-invites', 'POST'], ['/api/devices/12/purge-findings', 'POST'], ['/api/devices/abc', 'GET'],
    ['/api/agent/v1/pair', 'POST'], ['/api/agent/v1/batches', 'POST'], ['/agent/v1/pair', 'POST'],
    ['/api/devices/12/revoke/x', 'POST'], ['/api/devices/../etc', 'GET'],
  ]) assert.equal(routeDecision(path, method), 'not_found', `${method} ${path}`);
});

const DETECTION_STATES = ['visible', 'partial', 'not_visible', 'no_baseline', 'inactive'];
const SOURCE_STATES = ['read', 'unreadable_or_absent', 'not_configured'];
const HEALTH_CODES = ['engine_not_configured', 'engine_unavailable', 'engine_error', 'source_not_visible', 'source_absent',
  'findings_dropped_privacy_check', 'indicator_store_unavailable', 'local_state_corrupt'];

test('every state the agent can report has text in both languages', () => {
  for (const [name, locale] of [['en', en], ['ar', ar]] as const) {
    for (const state of DETECTION_STATES) assert.ok(locale.lan.detectionStatus[state], `${name} detectionStatus.${state}`);
    for (const state of SOURCE_STATES) assert.ok(locale.lan.sourceStatus[state], `${name} sourceStatus.${state}`);
    for (const code of HEALTH_CODES) assert.ok(locale.lan.healthCode[code], `${name} healthCode.${code}`);
    for (const state of ['active', 'stale', 'revoked']) assert.ok(locale.lan.statusLabel[state], `${name} statusLabel.${state}`);
  }
});

test('"not visible" is worded as not visible, never as zero or clean, in both languages', () => {
  assert.equal(en.lan.sourceStatus.unreadable_or_absent, 'Not visible');
  assert.equal(en.lan.detectionStatus.not_visible, 'Not visible');
  assert.equal(ar.lan.sourceStatus.unreadable_or_absent, 'غير مرئي');
  assert.equal(ar.lan.detectionStatus.not_visible, 'غير مرئية');
  for (const locale of [en, ar]) assert.doesNotMatch(locale.lan.sourceStatus.unreadable_or_absent, /\b0\b|clean|صفر|سليم/);
});

test('the Arabic plural forms for gaps cover every category', () => {
  for (const form of ['zero', 'one', 'two', 'few', 'many', 'other']) assert.ok(ar.lan[`gaps_${form}`], `gaps_${form}`);
});

test('the page never asks the browser for invitations, purges or agent routes', () => {
  const client = readFileSync(new URL('../src/api/client.ts', import.meta.url), 'utf-8');
  for (const forbidden of ['pairing-invites', 'purge-findings', '/agent/', '/api/agent']) {
    assert.ok(!client.includes(forbidden), `client.ts must not mention ${forbidden}`);
  }
  assert.match(client, /\/devices\/\$\{id\}\/revoke/);
});

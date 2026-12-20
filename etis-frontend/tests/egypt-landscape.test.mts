import { test } from 'node:test';
import assert from 'node:assert/strict';
import { routeDecision } from '../proxy-routes.mjs';

test('egypt landscape catalog is read-only through the proxy', () => {
  assert.equal(routeDecision('/api/threats/egypt-landscape', 'GET'), 'allowed');
  assert.equal(routeDecision('/api/threats/egypt-landscape', 'POST'), 'method_not_allowed');
  assert.equal(routeDecision('/api/threats/egypt-landscape/x', 'GET'), 'not_found');
});

test('gps check is POST only through the proxy', () => {
  assert.equal(routeDecision('/api/gps/check', 'POST'), 'allowed');
  assert.equal(routeDecision('/api/gps/check', 'GET'), 'method_not_allowed');
});

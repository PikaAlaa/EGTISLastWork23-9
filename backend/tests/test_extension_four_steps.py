"""Four-step protection tests (docs/design/phishing-four-steps-v1.md). Invented pages and addresses only."""
from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess

import pytest

from app.engines.requested_details import CATEGORIES
from app.services.extension_config import CHECK_SCHEMA_VERSION, CHECK_SCHEMA_VERSION_V2
from app.services.extension_scoring import evaluate_extension_url, parse_check_request

ROOT = Path(__file__).resolve().parents[2]
EXT_DIR = ROOT / 'browser-extension'
NONCE = 'req_nonce_invented_0001'
SERVER = 'srv_instance_invented_0001'


def run_node(script: str) -> str:
    proc = subprocess.run(['node', '--input-type=module', '-e', script], cwd=ROOT, capture_output=True, text=True,
                          encoding='utf-8', check=False)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    return proc.stdout


@pytest.mark.parametrize('split', ['development', 'report'])
def test_field_gate_on_frozen_pages(split):
    out = subprocess.run(['node', 'evaluation/page-fields-v1/measure.mjs', split], cwd=ROOT, capture_output=True,
                         text=True, encoding='utf-8', check=True).stdout
    assert json.loads(out)['gate_passed'] is True


def test_page_script_never_reads_typed_content():
    source = (EXT_DIR / 'page_guard.js').read_text(encoding='utf-8') + (EXT_DIR / 'page_guard_auto.js').read_text(encoding='utf-8')
    code = re.sub(r'/\*.*?\*/|//[^\n]*', '', source, flags=re.S)
    assert set(re.findall(r"addEventListener\('(\w+)'", code)) == {'focusin', 'click'}
    assert not re.search(r'\.value\b', code)
    for forbidden in ('valueAsNumber', 'FormData', 'document.title', 'document.cookie', 'innerHTML', 'outerHTML',
                      'innerText', 'getSelection', 'clipboard', 'localStorage', 'sessionStorage', 'chrome.storage',
                      'fetch(', 'XMLHttpRequest', 'eval(', 'new Function', 'pairingToken'):
        assert forbidden not in code, forbidden
    # The only message to the background carries nothing but its fixed name.
    assert re.findall(r'sendMessage\((.*?)\)', code) == ["{ action: 'PAGE_HAS_SENSITIVE_FIELD' }"]


def test_warning_table_and_bilingual_texts():
    out = run_node("""
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInThisContext } from 'node:vm';
import { STEP_COPY, buildStepRows } from './browser-extension/four_steps.mjs';
import { POPUP_I18N } from './browser-extension/i18n.mjs';
runInThisContext(readFileSync('browser-extension/page_guard.js', 'utf8'));
const g = globalThis.__etisPageGuard;
const w = (verdict, categories, official = false, state = 'result') => g.chooseWarning({ state, verdict, official, categories });
for (const c of g.CATEGORIES) {
  assert.equal(w('HIGH', [c]).level, 'strong');
  assert.equal(w('HIGH', [c], true).level, 'strong');
  assert.equal(w('MEDIUM', [c]).level, 'caution');
  assert.equal(w('LOW', [c], true), null);
  assert.equal(w('INCOMPLETE', [c]).key, 'unavailable');
  assert.equal(w('something-new', [c]).key, 'unavailable');
  assert.equal(w(null, [c], false, 'unavailable').key, 'unavailable');
  assert.equal(w(null, [c], false, 'pending').key, 'pending');
}
for (const verdict of ['HIGH', 'MEDIUM', 'LOW', 'INCOMPLETE']) assert.equal(w(verdict, []), null);
assert.equal(w('LOW', ['password']), null);
assert.equal(w('LOW', ['card_number', 'card_pin']).level, 'caution');
assert.equal(w('LOW', ['card_number']).key, 'unknownSite');
assert.equal(w('LOW', ['password', 'one_time_code']).key, 'unknownSite');

const shape = (value) => typeof value === 'string' || Array.isArray(value) ? (Array.isArray(value) ? value.length : 's')
  : Object.fromEntries(Object.entries(value).map(([k, v]) => [k, shape(v)]).sort());
for (const texts of [g.COPY, STEP_COPY]) assert.deepEqual(shape(texts.ar), shape(texts.en));
assert.deepEqual(Object.keys(STEP_COPY.en.categories), g.CATEGORIES);
for (const lang of ['ar', 'en']) {
  assert.equal(JSON.stringify([g.COPY[lang], STEP_COPY[lang]]).match(/\\bsafe\\b|genuine|آمن/), null);
  // Nothing checked is always reported as not checked, never as clear.
  const rows = buildStepRows({ ok: false, error: 'service_unavailable' }, lang).map((r) => r.value);
  assert.deepEqual(rows.slice(1), Array(3).fill(STEP_COPY[lang].notChecked));
  assert.equal(buildStepRows({ ok: true, verdict: 'INCOMPLETE', page: null }, lang)[1].value, STEP_COPY[lang].notChecked);
}
const rows = buildStepRows({ ok: true, verdict: 'LOW', officialHost: true, page: { categories: ['password'], partial: true, warning: null } }, 'en');
assert.equal(rows[1].value, 'Nothing found. The address belongs to a known official domain.');
assert.match(rows[2].value, /password.*Part of this page/);
console.log(JSON.stringify(g.CATEGORIES));
""")
    assert tuple(json.loads(out)) == CATEGORIES


def test_automatic_mode_is_off_unless_switch_and_permission_agree():
    run_node("""
import assert from 'node:assert/strict';
import { AutomaticProtection, CheckQueue, MAX_WAITING, SCRIPT_ID, handlePageMessage, isLocalAddress } from './browser-extension/automatic.mjs';
import { LocalSettingsStore } from './browser-extension/protocol.mjs';

for (const url of ['http://localhost/a', 'http://127.0.0.1:8000/', 'http://10.1.2.3/', 'http://192.168.1.1/', 'http://172.20.0.1/',
  'http://169.254.1.1/', 'http://[::1]/', 'http://[fd00::1]/', 'http://[fe80::1]/', 'http://router/', 'http://nas.local/', 'not a url']) {
  assert.equal(isLocalAddress(url), true, url);
}
for (const url of ['https://example.com/', 'http://172.32.0.1/', 'http://11.0.0.1/', 'https://localhost.example.com/']) {
  assert.equal(isLocalAddress(url), false, url);
}

const memory = (backing) => ({
  async get(key) { return key ? (key in backing ? { [key]: backing[key] } : {}) : { ...backing }; },
  async set(p) { Object.assign(backing, p); },
  async remove(keys) { for (const k of [].concat(keys)) delete backing[k]; },
});
const local = { pairingToken: 'invented_bearer_token_00000001', serverInstanceId: '%(server)s', language: 'en' };
const session = {};
let granted = false;
let scripts = [];
const settingsStore = new LocalSettingsStore(memory(local));
const automatic = new AutomaticProtection({
  settingsStore, session: memory(session),
  permissions: { async contains() { return granted; }, async remove() { granted = false; return true; } },
  scripting: {
    async getRegisteredContentScripts() { return scripts; },
    async registerContentScripts(list) { assert.equal(scripts.length, 0); scripts = list; },
    async unregisterContentScripts() { scripts = []; },
  },
});
const sent = [];
const queue = new CheckQueue();
const runtimeId = 'a'.repeat(32);
const env = { runtimeId, settingsStore, automatic, queue, nonceFn: () => '%(nonce)s', fetchImpl: async (url, init) => {
  sent.push({ url, body: JSON.parse(init.body) });
  return { ok: true, status: 200, async json() { return {
    schema_version: 'extension-check-v2', official_host: true, request_ref: '%(nonce)s', server_instance_id: '%(server)s', verdict: 'LOW',
    decisive_reason: 'no_warning_signs', supporting_signals: [], unavailable_components: [], policy_version: 'decision-v2', url_model_version: null }; } };
} };
const ask = { action: 'PAGE_HAS_SENSITIVE_FIELD' };
const from = (url, extra = {}) => ({ id: runtimeId, frameId: 0, url: 'https://spoofed.example/', tab: { id: 5, url, incognito: false }, ...extra });
const page = from('https://pay.example.com/a?b=1#marker-fragment');

assert.deepEqual(await handlePageMessage(ask, page, env), { state: 'off' });
// The switch alone does nothing while the browser has not granted access.
assert.deepEqual(await automatic.setEnabled(true), { enabled: false, paused: false });
assert.equal(scripts.length, 0);
assert.deepEqual(await handlePageMessage(ask, page, env), { state: 'off' });
granted = true;
await Promise.all([automatic.sync(), automatic.sync()]);
assert.equal(scripts.length, 1);
assert.equal(scripts[0].id, SCRIPT_ID);
assert.equal(scripts[0].allFrames, false);

assert.deepEqual(await handlePageMessage(ask, page, env), { state: 'result', verdict: 'LOW', official: true, language: 'en' });
assert.equal(sent.length, 1);
assert.deepEqual(sent[0].body, { schema_version: 'extension-check-v2', url: 'https://pay.example.com/a?b=1', request_ref: '%(nonce)s' });

// Refused without a request: extra data, frames, other extensions, private windows, prerendering, local addresses.
for (const [message, sender] of [
  [{ ...ask, url: 'https://x.example/' }, page], [{ action: 'CHECK_ACTIVE_TAB' }, page], [ask, { ...page, frameId: 3 }],
  [ask, { ...page, id: 'b'.repeat(32) }], [ask, { ...page, tab: { ...page.tab, incognito: true } }],
  [ask, { ...page, documentLifecycle: 'prerender' }], [ask, { ...page, tab: undefined }], [ask, from('http://192.168.1.1/login')],
]) assert.deepEqual(await handlePageMessage(message, sender, env), { state: 'off' });
assert.equal(sent.length, 1);

assert.deepEqual(await automatic.setPaused(true), { enabled: true, paused: true });
assert.equal(scripts.length, 0);
assert.deepEqual(await handlePageMessage(ask, page, env), { state: 'off' });
await automatic.setPaused(false);
assert.equal(scripts.length, 1);

// Local ETIS stopped or not paired: "could not check", never LOW.
const down = await handlePageMessage(ask, page, { ...env, fetchImpl: async () => { throw new TypeError('refused'); } });
assert.deepEqual(down, { state: 'unavailable', language: 'en' });
assert.equal(JSON.stringify([local, session]).match(/example|LOW|marker/), null);
await settingsStore.clearPairing();
assert.deepEqual(await handlePageMessage(ask, page, env), { state: 'unavailable', language: 'en' });
assert.equal(sent.length, 1);

// Access taken back in the browser's settings turns the mode off for good.
granted = false;
await automatic.accessRemoved();
assert.equal(local.automaticProtection, false);
assert.equal(scripts.length, 0);
granted = true;
await automatic.sync();
assert.equal(scripts.length, 0);
await automatic.setEnabled(true);
await automatic.setEnabled(false);
assert.equal(granted, false);

// One automatic check at a time, with a bounded waiting list.
let active = 0; let most = 0;
const jobs = Array.from({ length: MAX_WAITING + 5 }, () => queue.run(async () => {
  active += 1; most = Math.max(most, active); await new Promise((r) => setTimeout(r, 1)); active -= 1; return 'done';
}));
const results = await Promise.all(jobs);
assert.equal(most, 1);
assert.equal(results.filter((r) => r === null).length, 5);
""" % {'server': SERVER, 'nonce': NONCE})


@pytest.mark.parametrize('official', [True, False])
def test_v2_adds_only_official_host_and_keeps_the_verdict(db, monkeypatch, official):
    from app.engines import risk_scoring
    real = risk_scoring.calculate_final_risk_score

    def scored(**kwargs):
        result = real(**kwargs)
        for link in result['checked_links']:
            link['verified_official_host'] = official
            link['url_model_probability'], link['url_model_threshold'] = 0.1, 0.9
        return result

    monkeypatch.setattr(risk_scoring, 'calculate_final_risk_score', scored)
    answers = {}
    for version in (CHECK_SCHEMA_VERSION, CHECK_SCHEMA_VERSION_V2):
        request = parse_check_request(json.dumps(
            {'schema_version': version, 'url': 'https://invented-shop.example/pay', 'request_ref': NONCE}).encode())
        answers[version] = evaluate_extension_url(db, request, server_instance_id=SERVER).model_dump(mode='json')
    old, new = answers[CHECK_SCHEMA_VERSION], answers[CHECK_SCHEMA_VERSION_V2]
    assert 'official_host' not in old
    assert new.pop('official_host') is official
    assert {**old, 'schema_version': None} == {**new, 'schema_version': None}

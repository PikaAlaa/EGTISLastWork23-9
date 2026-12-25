import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
const read = path => readFileSync(new URL(`../../mobile/${path}`, import.meta.url), 'utf8').replaceAll('\r\n', '\n');
const sandbox = {}; new Function('window', read('shared/strings.js'))(sandbox);
const { en, ar } = sandbox.ETIS_STRINGS;

test('both apps carry the same interface files', () => {
  for (const file of ['index.html', 'app.css', 'app.js', 'strings.js'])
    for (const copy of ['android/app/src/main/assets', 'ios/Web']) assert.equal(read(`${copy}/${file}`), read(`shared/${file}`), `run node mobile/build-shared.mjs (${copy}/${file})`);
});

test('result wording is the console wording', () => {
  for (const [language, words] of [['en', en], ['ar', ar]]) {
    const console_ = JSON.parse(readFileSync(new URL(`../src/i18n/locales/${language}.json`, import.meta.url), 'utf8'));
    assert.deepEqual(words.verdict, console_.verdict); assert.deepEqual(words.reason, console_.reason, 'run node mobile/build-shared.mjs');
    for (const verdict of ['LOW', 'MEDIUM', 'HIGH', 'INCOMPLETE']) assert.deepEqual(words.advice[verdict], console_.advice[verdict]);
  }
});

test('Arabic and English have the same texts, and every error has a message', () => {
  const keys = value => typeof value === 'object' && !Array.isArray(value) ? Object.entries(value).flatMap(([k, v]) => keys(v).map(x => `${k}.${x}`)) : [''];
  assert.deepEqual(keys(ar), keys(en));
  const sources = ['android/app/src/main/java/eg/etis/phone/MainActivity.java', 'android/app/src/main/java/eg/etis/phone/PcClient.java', 'ios/Shared/EtisViewController.swift', 'ios/Shared/PcClient.swift'].map(read).join('')
    + readFileSync(new URL('../phone-gateway.mjs', import.meta.url), 'utf8');
  const codes = [...sources.matchAll(/(?:Failure\((?:code: )?|error: )["']([a-z_]+)["']/g)].map(m => m[1]);
  assert.ok(codes.length > 10);
  // These two cannot reach a phone that uses only the three routes; the app shows its general message.
  for (const code of new Set(codes)) if (!['not_found', 'scan_failed', 'too_large'].includes(code)) assert.ok(en.app.errors[code], code);
});

test('the interface cannot load anything from the internet or read a message as HTML', () => {
  assert.match(read('shared/index.html'), /default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'/);
  assert.doesNotMatch(read('shared/app.js'), /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|fetch\(|XMLHttpRequest/);
});

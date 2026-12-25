import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { createGateway, isPrivateAddress, scanInput } from '../phone-gateway.mjs';
import { makeCertificate, prefix } from '../../mobile/e2e/certificate.mjs';

const hash = value => createHash('sha256').update(value).digest('hex');
let folder, gateway, scanner, certificate, clock = Date.now(), forwarded = [];
const pairing = (secret, extra) => writeFileSync(join(folder, 'pairing.json'), JSON.stringify({ sha256: hash(secret), expires: clock + 600000, ...extra }));
const forget = () => rmSync(join(folder, 'phones.json'), { force: true });
function call(method, path, { token, body, raw } = {}) {
  return new Promise((resolve, reject) => {
    const request = https.request({ host: '127.0.0.1', port: gateway.address().port, path, method, ca: undefined, rejectUnauthorized: false,
      headers: { ...(token && { Authorization: `Bearer ${token}` }) } }, response => {
      let text = ''; response.on('data', part => { text += part; }).on('end', () => resolve({ status: response.statusCode, body: JSON.parse(text) }));
    });
    request.on('error', reject); request.end(raw ?? (body && JSON.stringify(body)));
  });
}
const pair = async secret => (await call('POST', '/phone/v1/pair', { body: { secret } })).body.token;

before(async () => {
  folder = mkdtempSync(join(tmpdir(), 'etis-phone-'));
  certificate = makeCertificate(folder);
  scanner = http.createServer(async (req, res) => {
    let text = ''; for await (const part of req) text += part;
    forwarded.push({ url: req.url, key: req.headers['x-api-key'], body: JSON.parse(text) });
    res.setHeader('Content-Type', 'application/json'); res.end('{"verdict":"LOW"}');
  });
  await new Promise(done => scanner.listen(0, '127.0.0.1', done));
  gateway = createGateway({ folder, ...certificate, apiKey: 'secret-key', backend: `http://127.0.0.1:${scanner.address().port}`, now: () => clock });
  await new Promise(done => gateway.listen(0, '127.0.0.1', done));
});
after(() => { gateway.close(); scanner.close(); rmSync(folder, { recursive: true, force: true }); });

test('the fingerprint prefix is the same on the PC, Android and iPhone', () => {
  assert.equal(prefix(createHash('sha256').update('etis').digest()), '47ZNMFMUZAUT');
});

test('only private addresses may connect', () => {
  for (const good of ['10.1.2.3', '192.168.0.9', '172.16.0.1', '172.31.255.1', '::ffff:192.168.1.5', '127.0.0.1']) assert.ok(isPrivateAddress(good), good);
  for (const bad of ['8.8.8.8', '172.32.0.1', '0.0.0.0', '2001:db8::1', '192.168.1', '', undefined]) assert.ok(!isPrivateAddress(bad), String(bad));
});

test('only the three scan fields are accepted', () => {
  assert.deepEqual(scanInput({ text: 'a', url: '', sender_type: 'short_code' }), { text: 'a', sender_type: 'short_code' });
  for (const bad of [null, [], 'x', {}, { sender_type: 'unknown' }, { text: 1 }, { text: 'a', other: 'b' }, { text: 'x'.repeat(5001) }, { text: 'a', sender_type: 'boss' }]) assert.equal(scanInput(bad), null);
});

test('a code works once, and the phone token is stored only as a hash', async () => {
  forget(); clock += 61000; pairing('ABCDEFGH');
  const token = await pair('abcdefgh');
  assert.match(token, /^[0-9a-f]{64}$/);
  assert.equal((await call('POST', '/phone/v1/pair', { body: { secret: 'ABCDEFGH' } })).body.error, 'pairing_closed');
  const stored = readFileSync(join(folder, 'phones.json'), 'utf8');
  assert.ok(!stored.includes(token) && stored.includes(hash(token)));
});

test('five wrong guesses or ten minutes close the pairing', async () => {
  forget(); clock += 61000; pairing('ABCDEFGH');
  for (let i = 0; i < 5; i++) assert.equal((await call('POST', '/phone/v1/pair', { body: { secret: 'WRONG' + i } })).body.error, 'wrong_code');
  assert.equal((await call('POST', '/phone/v1/pair', { body: { secret: 'ABCDEFGH' } })).body.error, 'pairing_closed');
  pairing('ABCDEFGH', { expires: clock });
  assert.equal((await call('POST', '/phone/v1/pair', { body: { secret: 'ABCDEFGH' } })).body.error, 'pairing_closed');
});

test('a paired phone reaches the scanner and nothing else', async () => {
  forget(); clock += 61000; pairing('ABCDEFGH'); forwarded = [];
  const token = await pair('ABCDEFGH');
  assert.deepEqual((await call('POST', '/phone/v1/analyze', { token, body: { text: 'hello', url: '' } })).body, { verdict: 'LOW' });
  assert.deepEqual(forwarded, [{ url: '/analyze', key: 'secret-key', body: { text: 'hello' } }]);
  for (const [method, path] of [['GET', '/incidents'], ['GET', '/api/stats'], ['POST', '/analyze'], ['GET', '/phone/v1/analyze'], ['GET', '/phone/v1/status?x=1'], ['GET', '/']])
    assert.equal((await call(method, path, { token })).status, 404, `${method} ${path}`);
  assert.equal((await call('POST', '/phone/v1/analyze', { token, body: { text: 'a', admin: true } })).status, 400);
  assert.equal((await call('POST', '/phone/v1/analyze', { token, raw: '{' })).status, 400);
  assert.equal((await call('POST', '/phone/v1/analyze', { token, raw: 'x'.repeat(40000) })).status, 413);
  assert.equal(forwarded.length, 1);
});

test('no token, a wrong token or a disconnected phone gets nothing', async () => {
  forget(); clock += 61000; pairing('ABCDEFGH');
  const token = await pair('ABCDEFGH');
  assert.equal((await call('GET', '/phone/v1/status')).status, 401);
  assert.equal((await call('GET', '/phone/v1/status', { token: 'f'.repeat(64) })).status, 401);
  assert.equal((await call('GET', '/phone/v1/status', { token })).status, 200);
  forget();
  assert.equal((await call('GET', '/phone/v1/status', { token })).status, 401);
});

test('checks are limited to 20 a minute for each phone', async () => {
  forget(); clock += 61000; pairing('ABCDEFGH');
  const token = await pair('ABCDEFGH'), codes = [];
  for (let i = 0; i < 21; i++) codes.push((await call('POST', '/phone/v1/analyze', { token, body: { text: 'a' } })).status);
  assert.deepEqual([...new Set(codes.slice(0, 20))], [200]); assert.equal(codes[20], 429);
});

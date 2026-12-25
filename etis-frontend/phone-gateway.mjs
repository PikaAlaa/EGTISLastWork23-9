// Phone gateway (docs/design/apps-v1.md §2): the only part of ETIS a phone can reach.
// Three routes, HTTPS only, one private LAN address. It never logs a request.
import https from 'node:https';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const MAX_BODY = 32768, MAX_PHONES = 10, PER_MINUTE = 20, MAX_ATTEMPTS = 5;
const SENDERS = new Set(['company_name', 'short_code', 'mobile_number', 'unknown']);
const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');
const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));

export function isPrivateAddress(address) {
  const ip = String(address || '').replace(/^::ffff:/, '');
  const part = ip.split('.').map(Number);
  if (part.length !== 4 || part.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  return part[0] === 10 || part[0] === 127 || (part[0] === 192 && part[1] === 168)
    || (part[0] === 172 && part[1] >= 16 && part[1] <= 31) || (part[0] === 169 && part[1] === 254);
}

/** Only the three fields the scanner accepts; null when the input is not valid. */
export function scanInput(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const out = {};
  for (const [key, item] of Object.entries(value)) {
    if (item === null || item === '') continue;
    if (typeof item !== 'string') return null;
    if (key === 'text' && item.length <= 5000) out.text = item;
    else if (key === 'url' && item.length <= 2048) out.url = item;
    else if (key === 'sender_type' && SENDERS.has(item)) out.sender_type = item;
    else return null;
  }
  return out.text || out.url ? out : null;
}

export function createGateway({ folder, pfx, passphrase, apiKey, backend = 'http://127.0.0.1:8000', now = Date.now }) {
  const phonesFile = path.join(folder, 'phones.json'), pairingFile = path.join(folder, 'pairing.json');
  const limits = new Map();
  const readJson = (file, fallback) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; } };
  const writeJson = (file, value) => { fs.writeFileSync(file + '.part', JSON.stringify(value)); fs.renameSync(file + '.part', file); };
  // The files are read on every request, so "Disconnect all phones" on the PC works at once.
  const phones = () => { const list = readJson(phonesFile, []); return Array.isArray(list) ? list : []; };
  const allowed = (id, limit) => {
    if (limits.size > 4096) limits.clear();
    const entry = limits.get(id);
    if (!entry || now() - entry.at >= 60000) { limits.set(id, { at: now(), count: 1 }); return true; }
    return ++entry.count <= limit;
  };
  const send = (res, status, value) => {
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
    res.end(JSON.stringify(value));
  };
  const readBody = async req => {
    const chunks = []; let size = 0;
    for await (const chunk of req) { size += chunk.length; if (size > MAX_BODY) return undefined; chunks.push(chunk); }
    try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { return null; }
  };

  const pair = body => {
    const pending = readJson(pairingFile, null);
    if (!pending || typeof pending.sha256 !== 'string' || !(now() < pending.expires)) return [403, { error: 'pairing_closed' }];
    const secret = typeof body?.secret === 'string' ? body.secret.toUpperCase() : '';
    if (!same(sha256(secret), pending.sha256)) {
      const attempts = (pending.attempts || 0) + 1;
      if (attempts >= MAX_ATTEMPTS) fs.rmSync(pairingFile, { force: true });
      else writeJson(pairingFile, { ...pending, attempts });
      return [403, { error: 'wrong_code' }];
    }
    const list = phones();
    if (list.length >= MAX_PHONES) return [409, { error: 'too_many_phones' }];
    fs.rmSync(pairingFile, { force: true });
    const token = crypto.randomBytes(32).toString('hex');
    writeJson(phonesFile, [...list, { sha256: sha256(token), paired: new Date(now()).toISOString() }]);
    return [200, { token }];
  };

  return https.createServer({ pfx, passphrase, minVersion: 'TLSv1.2' }, async (req, res) => {
    try {
      const remote = req.socket.remoteAddress;
      if (!isPrivateAddress(remote)) { res.destroy(); return; }
      if (!allowed('ip:' + remote, 60)) return send(res, 429, { error: 'too_many_requests' });
      const route = `${req.method} ${req.url}`;
      if (route === 'POST /phone/v1/pair') {
        const body = await readBody(req);
        if (body === undefined) return send(res, 413, { error: 'too_large' });
        return send(res, ...pair(body));
      }
      if (route !== 'GET /phone/v1/status' && route !== 'POST /phone/v1/analyze') return send(res, 404, { error: 'not_found' });
      const token = /^Bearer ([0-9a-f]{64})$/.exec(req.headers.authorization || '')?.[1];
      const id = token && sha256(token);
      if (!id || !phones().some(phone => same(id, String(phone.sha256)))) return send(res, 401, { error: 'not_paired' });
      if (req.method === 'GET') return send(res, 200, { status: 'ready' });
      if (!allowed('phone:' + id, PER_MINUTE)) return send(res, 429, { error: 'too_many_requests' });
      const body = await readBody(req);
      if (body === undefined) return send(res, 413, { error: 'too_large' });
      const input = scanInput(body);
      if (!input) return send(res, 400, { error: 'invalid_input' });
      const upstream = await fetch(backend + '/analyze', {
        method: 'POST', body: JSON.stringify(input), signal: AbortSignal.timeout(30000),
        headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey, 'X-ETIS-Session': id.slice(0, 32) } });
      if (!upstream.ok) return send(res, upstream.status === 429 || upstream.status === 400 ? upstream.status : 502, { error: 'scan_failed' });
      return send(res, 200, await upstream.json());
    } catch {
      if (!res.headersSent) send(res, 502, { error: 'service_unavailable' }); else res.destroy();
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { ETIS_PHONE_FOLDER: folder, ETIS_PHONE_HOST: host, ETIS_PHONE_PASS: passphrase } = process.env;
  const envFile = path.join(path.dirname(process.argv[1]), '../.env');
  const apiKey = process.env.ETIS_API_KEY || fs.readFileSync(envFile, 'utf8').match(/^ETIS_API_KEY=(.+?)\s*$/m)?.[1];
  if (!isPrivateAddress(host)) throw new Error('phone_gateway_needs_a_private_address');
  if (!apiKey) throw new Error('missing_api_key');
  const pfx = fs.readFileSync(path.join(folder, 'server.pfx'));
  createGateway({ folder, pfx, passphrase, apiKey }).listen(Number(process.env.ETIS_PHONE_PORT || 8443), host, () => console.log('ETIS phone gateway ready'));
}

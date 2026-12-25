// The real phone gateway in front of a stand-in scanner, for the app tests. Every message and answer is invented.
// Prints one line: the 20-character code. Usage: node mobile/e2e/server.mjs <folder>
import http from 'node:http';
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createGateway } from '../../etis-frontend/phone-gateway.mjs';
import { makeCertificate } from './certificate.mjs';
const folder = process.argv[2], secret = 'TESTKEYS'; // only letters a real code can contain (no 0, 1, I or O)
mkdirSync(folder, { recursive: true });
const { pfx, passphrase, prefix } = makeCertificate(folder);
writeFileSync(join(folder, 'pairing.json'), JSON.stringify({ sha256: createHash('sha256').update(secret).digest('hex'), expires: Date.now() + 3600000 }));
const scanner = http.createServer((req, res) => {
  req.resume(); res.setHeader('Content-Type', 'application/json');
  res.end(JSON.stringify({ verdict: 'HIGH', final_score: 98, decisive_reason: 'blacklist_exact', supporting_signals: [], checked_links: [], links_truncated: false,
    text_finding: null, analysis_complete: true, checks_unavailable: [], policy_version: 'test', timing_ms: 1, saved: false, save_error: null,
    sender_checks: [{ code: 'shortened_link', tone: 'warning' }],
    egypt_threats: [{ id: 'test', name_en: 'Invented test scam', name_ar: 'عملية نصب للاختبار', do_en: 'Do nothing.', do_ar: 'لا تفعل شيئًا.', attack: [], source_url: '' }] }));
});
scanner.listen(0, '127.0.0.1', () => {
  createGateway({ folder, pfx, passphrase, apiKey: 'test-only', backend: `http://127.0.0.1:${scanner.address().port}` })
    .listen(8443, '0.0.0.0', () => { writeFileSync(join(folder, 'code.txt'), prefix + secret); console.log(prefix + secret); });
});

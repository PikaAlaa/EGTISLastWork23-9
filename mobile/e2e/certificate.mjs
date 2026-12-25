// A throwaway certificate for tests, made with OpenSSL. The real one is made on each PC by ETIS.exe.
import { execFileSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
const ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

/** First 12 characters of a fingerprint: 60 bits, most significant bit first (docs/design/apps-v1.md section 2). */
export function prefix(fingerprint) {
  const bits = [...fingerprint].map(byte => byte.toString(2).padStart(8, '0')).join('');
  return Array.from({ length: 12 }, (_, i) => ALPHABET[Number.parseInt(bits.slice(i * 5, i * 5 + 5), 2)]).join('');
}

export function makeCertificate(folder, passphrase = 'test-only') {
  const run = args => execFileSync('openssl', args, { cwd: folder, stdio: 'pipe', env: { ...process.env, MSYS_NO_PATHCONV: '1' } });
  run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=ETIS test', '-keyout', 'key.pem', '-out', 'cert.pem',
    '-addext', 'extendedKeyUsage=serverAuth']);
  run(['pkcs12', '-export', '-inkey', 'key.pem', '-in', 'cert.pem', '-out', 'server.pfx', '-passout', `pass:${passphrase}`,
    // Both OpenSSL and the LibreSSL on a Mac can write this, and Node can read it.
    '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES']);
  const der = new X509Certificate(readFileSync(join(folder, 'cert.pem'))).raw;
  return { pfx: readFileSync(join(folder, 'server.pfx')), passphrase, prefix: prefix(createHash('sha256').update(der).digest()) };
}

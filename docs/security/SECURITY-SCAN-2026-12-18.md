# ETIS security scan — 18 December 2026

Static and dependency scans of ETIS's own code, run in an isolated workspace (nothing was sent
to an online analysis service; Semgrep ran with locally checked-out community rules and
`--metrics=off`). Scope: `backend/app`, `evaluation`, `scripts`, `etis-frontend` (source,
proxy, service worker), `browser-extension`, `Dockerfile`, `docker/`, and the full git history
for secrets. Dynamic testing (Strix or similar) is left for the Docker LAN demo only and is not
part of this report.

## Tools

| Tool | Version | What it checked |
| --- | --- | --- |
| Bandit | 1.9.4 | Python code smells with security impact |
| Semgrep | 1.190.0, `semgrep-rules` (python, javascript, typescript, dockerfile; 575 rule files) | Python, TS/JS, Dockerfile |
| pip-audit | 2.10.1 | Known CVEs in every `requirements*.txt` used at runtime or for models |
| npm audit | npm 10 | Known CVEs in the console's npm dependencies |
| Gitleaks | 8.24.3 | Secrets in all 219 commits |

## Results and what was done

### Fixed in this change

| # | Finding | Severity | Fix |
| --- | --- | --- | --- |
| 1 | `joblib.load` / `pickle.load` of the runtime model files (`deployed_char.joblib`, `url_host_v3.joblib`, `tokenizer.pkl`) — Bandit B301, Semgrep avoid-pickle. Unpickling a replaced file runs code. | Medium | New `backend/app/engines/artifact_integrity.py`: every pickle-based model file must match a SHA-256 pinned in `ml/models/TRUSTED_ARTIFACTS.json` **before** it is unpickled; anything else is refused with `untrusted_model_artifact`. Tests: `backend/tests/test_artifact_integrity.py`. |
| 2 | `vite` 8.2.0 (dev/build tool): 7 advisories incl. GHSA-p4f5-76q4-ffq7 (network-exposed dev server RCE) | Critical (npm) | Upgraded to `vite` 8.4.4. `npm audit`: 0 vulnerabilities. ETIS never runs the dev server in production (the console is served by `server.mjs` / nginx). |
| 3 | MD5/SHA-1 objects in `malware/pe.py` — Bandit B324 | High (tool), false positive | They are file identifiers for hash-list lookups, never a security decision; now created with `usedforsecurity=False` and commented. |
| 4 | Web proxy CSP still allowed `fonts.googleapis.com` / `fonts.gstatic.com` | Low | Fonts are now bundled; CSP allows `'self'` only for fonts, styles, manifest and worker (PWA change). |

### Accepted, with reason

| Finding | Why it stays |
| --- | --- |
| `signify` 0.7.1 — PYSEC-2026-2278 / CVE-2025-70887 (fixed in 0.9.2) | Pinned by malware amendment 7: the frozen EMBER2024 `thrember` extractor needs an API removed in signify 0.9.0. ETIS uses signify only inside thrember to read embedded Authenticode bytes into one feature group; it never makes a trust decision from signify and never verifies chains, OCSP or CRLs. Only `requirements-malware.txt` (the owner-PC malware scan) installs it, not the web server. Recorded as a known risk; revisit if the extractor is re-frozen. |
| Dynamic SQL in `host/reader.py`, `host/sigma_harness.py`, `malware/hashlists.py`, `agent/queue.py` (Bandit B608, Semgrep formatted-sql) | Identifiers are checked against strict regexes (`^[A-Za-z][A-Za-z0-9_.\-]{0,127}$` / allow-lists) and double-quoted; every value is a bound parameter. No user-controlled text reaches an identifier unchecked. |
| `os.chmod(…, 0o700)` in `agent/queue.py`, `agent/state.py` (Semgrep insecure-file-permissions) | 0o700 is owner-only, i.e. the secure setting the rule wants; false positive. |
| `Dockerfile` base image digest placeholder `TO_VERIFY_python` (Semgrep source-not-pinned) | Known open item D1 of `docs/design/docker-lan-v1.md`: the digest is filled when the image is first pulled on the owner's PC. The image runs as UID 10001 (`USER 10001:10001`), so the missing-user hit is a false positive. |
| `evaluation/*` pickle loads, `xml.etree` on local EVTX, unpinned Hugging Face downloads in Colab helpers | Offline research scripts run by the team on their own files, never by the server. The repository rule "never load pickles from others" stays in force. |
| 315 Low Bandit findings | Mostly `assert` (232, used as internal invariants) and `subprocess` with fixed argument lists (no shell). |
| Gitleaks: 27 matches | All false positives: invented test values (`test-a…`, `INVENTED…` IBAN), SHA-256 file hashes in reports named `*_sha256`, and attacker tokens inside phishing URLs in the labelled datasets (`data/raw/phishtank_raw.csv`, `data/processed/dataset.csv`). **No real key, password or token is in the history.** |

### Clean

- `pip-audit`: `requirements.txt`, `requirements-runtime.txt`, `requirements-models.txt` — no
  known vulnerabilities. (`thrember` is not on PyPI and cannot be audited; it is pinned to a
  commit.)
- `npm audit` (after the vite upgrade): 0 vulnerabilities.

## Re-running

```
bandit -r backend/app evaluation scripts
semgrep scan --metrics=off --config <semgrep-rules>/python --config <semgrep-rules>/javascript backend/app etis-frontend/src browser-extension
pip-audit -r requirements-runtime.txt -r requirements.txt -r requirements-models.txt -r requirements-malware.txt
(cd etis-frontend && npm audit)
gitleaks git .
```

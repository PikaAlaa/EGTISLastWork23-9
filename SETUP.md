# ETIS local setup (Windows)

This copy implements decision-v2 from the October completion plan. It is an experimental
scanner. Routine bank messages still cause false alarms; final real-data validation is
pending. Reporting, accounts/history and Telegram remain deferred.

## Working folder

Run these commands from your cloned or extracted project folder.
If you used GitHub's **Download ZIP**, extracting it can leave a folder inside a folder with
the same name. Use the inner one, which contains `Install-ETIS.ps1`.
Open `http://127.0.0.1:5173/scan` while the local services are running.

Start: `.\Start-ETIS.ps1`.
Stop: `.\Stop-ETIS.ps1`.
Keep this folder intact: it contains the local environment, generated models and own database.
The reviewed source is being published to `PikaAlaa/EGTISLastWork23-9` at the user's
request. Fresh clones need the installation below; local secrets and databases are
excluded. The original Mido-77 checkout's origin remains protected from pushes.

## Fresh installation

Prerequisites: Python 3.12 (or uv), Node.js 22.12 or later, npm, Git if obtaining the source again.
Run from this project folder in PowerShell:

```powershell
.\Install-ETIS.ps1 -Start
```

The installer creates an isolated environment, installs runtime dependencies, migrates
its own SQLite database, seeds the supplied brand registry, builds the interface and
starts the API, web proxy and hourly feed/retention worker. It generates random local
secrets in ignored `.env`; it never prints them. It does not change Windows security
settings or create a Windows scheduled task. The worker runs only while ETIS runs.
The selected character artifact is included; TensorFlow is optional for comparison.

To rebuild data and compare all three models before starting:

```powershell
.\Install-ETIS.ps1 -TrainCandidates -Start
```

This adds training-only synthetic notification examples, trains character, BiLSTM and
LightGBM candidates, and compares all three using grouped validation only.
It never runs final tests. September artifacts and the original dataset remain intact.
Candidate outputs, private data and local databases are ignored by Git. The deployed
artifact and deployment manifest are intended release files.

## Configuration and privacy

SQLite defaults to `var/etis.db`. No previous checkout or existing PostgreSQL database
is selected automatically. To use a different database, set `DATABASE_URL` explicitly
in `.env`, back it up, then run `python scripts/initialize.py` from this environment.
Migration 002 removes raw submissions and legacy matched snippets; that step cannot
restore raw data. Protect and expire older backups separately. Migration tests cover
fresh installation and September scan records on SQLite. The full
migration path also ran on PostgreSQL 16 in Docker on 22 December 2026.

Runtime dependencies: `requirements-runtime.txt`. Training/TensorFlow:
`requirements-models.txt`. `requirements-windows.lock.txt` records the exact installed
Windows Python package versions used here. `etis-frontend/package-lock.json` locks npm.
For the same Python environment use `uv pip install --python .venv/Scripts/python.exe -r requirements-windows.lock.txt`.

Raw message text and submitted URL paths/query values are not stored in scan records
or logs. Hashes, verdicts, reason codes and version IDs are retained for 30 days by
default. Feed intelligence contains public phishing URLs as data; do not open them.
Link checking parses input and queries the local database; it never visits destinations.

The server-side proxy holds the API key and issues signed, HttpOnly, SameSite session
cookies. The browser gets no key. API authentication returns 401. Limits default to
20 API scans/minute/session and 60 proxy requests/minute/session/IP. Both services bind
to loopback locally. The proxy also validates Host and Origin. For an authorized public
deployment, configure an HTTPS reverse proxy, `ETIS_ALLOWED_HOSTS` and
`ETIS_SECURE_COOKIE=true`; neither public exposure nor TLS setup was performed here.

## Feed updates and failure behavior

The worker checks PhishTank and OpenPhish hourly. A failed, malformed or suspiciously
small refresh preserves the previous snapshot. Expiry is tracked per source (30 days
PhishTank, 7 OpenPhish, 90 manual); rollback preserves other sources. Scan retention
runs each cycle even after failed downloads. Logs are under ignored `var/`.

Manual refresh: `python data/scripts/manage_intelligence.py`.
Rollback: `python data/scripts/manage_intelligence.py --rollback SNAPSHOT_VERSION`.
Archival import, only if deliberately needed: `python data/scripts/seed_database.py --mode archive`.
Do not run archival imports over a current feed just to make its collection date fresh.

`/health/live` reports process liveness. `/health/ready` reports both engine states:
200 ready when both work, 200 degraded when one works, 503 when neither works.
Missing/stale required feeds make URL checks incomplete. HIGH can still apply if decisive
evidence was found; otherwise incomplete checking is never LOW. Database save failure
returns the verdict with `saved=false`. Text-only scans keep working without the database.

## Browser extension

1. In Edge open `edge://extensions` (in Chrome `chrome://extensions`), turn on **Developer mode**, choose **Load
   unpacked** and pick the `browser-extension` folder.
2. Copy the extension's ID. In ETIS, open Live analysis, paste it in the extension pairing box and issue a pairing secret.
3. Paste the secret in the extension's popup. Pair again after every restart of ETIS.
4. **Check current tab** checks the open page, then warns before you type on that page.
5. **Automatic protection** (off by default) does the same on every page without a click. The browser asks you to allow
   access to all sites. The extension reads field types and names, never what you type, and sends only the page address
   to ETIS on this PC. Reload pages that were already open.

After an update of ETIS, press the reload button of the extension on the extensions page.

## Verification and evaluation

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts/local_smoke.py
cd etis-frontend
npm.cmd run build
npm.cmd run lint
```

See `LOCAL-IMPLEMENTATION.md` for recorded results and unresolved acceptance criteria.
See `evaluation/README.md` for grouped data, frozen URL protocols, model comparison,
sealed SMS testing and approval gates. Numeric targets remain proposals until the
supervisor approves them. Synthetic examples never satisfy the real-message requirement.

## Network measurement on the owner's PC (23 December, once)

1. PowerShell as administrator: `powershell -ExecutionPolicy Bypass -File scripts\Export-NetworkLogs.ps1`. It copies the DNS and firewall
   logs to a new folder and changes no setting.
2. `python evaluation/network_step9_preflight.py --logs FOLDER` must print `ready`.
3. `python evaluation/network_benign_measure.py --logs FOLDER`, label the findings, then `--apply-labels`.

## Docker Compose (LAN server deployment)

The stack was built and run on Docker Desktop on 22 December 2026 (results in
`LOCAL-IMPLEMENTATION.md`); offline contract tests are `backend/tests/test_docker_lan_*.py`.

1. **Generate host `.env` secrets before starting containers:**
   ```powershell
   python scripts/initialize.py --env-only
   ```
   This populates `ETIS_DB_PASSWORD`, `ETIS_API_KEY`, `ETIS_HOST_PSEUDONYM_KEY`,
   `ETIS_MALWARE_PSEUDONYM_KEY`, `ETIS_SERVER_REF_KEY`, `ETIS_STIX_NAMESPACE`, and
   `ETIS_LAN_BIND_IP` (default `127.0.0.1`; change to the server's RFC 1918 LAN IP for LAN
   use; `0.0.0.0` and public IPs are rejected). Existing non-empty values are never
   overwritten.
2. **Place TLS server certificate and private key** in ignored `var/certs/lan-server.crt`
   and `var/certs/lan-server.key` (mounted `:ro` into `reverse-proxy`). For Windows agents, put the
   SHA-256 of the certificate in DER form (64 hex) in `.env` as `ETIS_AGENT_PRIMARY_CERT_SHA256`; each
   pairing invitation then carries it.
3. **Build and start the LAN stack:**
   ```powershell
   docker compose up --build -d
   ```
   Compose starts PostgreSQL (`database`, named volume `etis_pgdata`), one-shot migrations
   (`migrate`, running `python scripts/initialize.py --db-only`), FastAPI (`api`), the
   console server (`web`), and the pinned `nginxinc/nginx-unprivileged` TLS reverse proxy
   (`reverse-proxy`). Only `reverse-proxy` publishes a host port
   (`${ETIS_LAN_BIND_IP}:8443:8443`). All containers run as non-root with `read_only: true`.
   To enable the optional outbound feed worker, pass `--profile feeds`:
   ```powershell
   docker compose --profile feeds up -d
   ```
4. **Backup, restore, and upgrades:**
   - Back up PostgreSQL together with the `ETIS_SERVER_REF_KEY` fingerprint (and keep an
     offline copy of `.env` so `srv:` device and account histories remain continuous):
     ```powershell
     python scripts/lan_backup.py --prune-expired
     ```
   - Restore a verified backup (refuses to restore if `.env`'s `ETIS_SERVER_REF_KEY` does
     not match the backup manifest):
     ```powershell
     python scripts/lan_restore.py var/backups/etis-db-YYYYMMDDTHHMMSSZ.dump
     ```
   - Apply forward Alembic upgrades after pulling new code:
     ```powershell
     python scripts/lan_backup.py
     docker compose build
     docker compose run --rm migrate
     docker compose up -d
     ```

Stop Compose with `docker compose down`; the named `etis_pgdata` database volume remains
(never pass `-v` in production).

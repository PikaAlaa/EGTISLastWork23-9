# ETIS demo

A separate, local demo of the ETIS console filled with **invented** data. It never opens or changes the
real database.

> **DEMO DATA — INVENTED.** Every message, domain, address, number, hash and device in the demo database is
> made up. Domains use reserved names (`*.test`, `example.com`, `example.org`), addresses use the
> documentation ranges `192.0.2.0/24`, `198.51.100.0/24` and `2001:db8::/32`, and contact values are
> fictitious. No message is a real Egyptian SMS, and none may be shown or described as one. The genuine
> Egyptian SMS final-test count stays 0.

## Start and stop

From the project root, after the normal installation in `SETUP.md` (`.venv` and a built console in
`etis-frontend/dist`):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\Start-ETIS-Demo.ps1            # build the demo DB if missing, start
powershell -ExecutionPolicy Bypass -File scripts\Start-ETIS-Demo.ps1 -Reset     # rebuild the demo DB first
powershell -ExecutionPolicy Bypass -File scripts\Stop-ETIS-Demo.ps1             # stop only the demo processes
```

The start script prints the console address, **http://127.0.0.1:5180/scan**, and the two process ids.

| Option | Effect |
| --- | --- |
| `-Reset` | Delete and rebuild `var/demo/etis-demo.db`. Use it on demo day, because device-risk weights depend on how old the findings are. |
| `-NoBrowser` | Do not open the browser. |
| `-HideDraftActions` | Start with `ETIS_SHOW_DRAFT_ACTIONS=0`. By default the demo shows the recommended-action texts, all still labelled **Draft**, because none has been reviewed yet. |
| `-BackendPort`, `-WebPort` | Default 8000 and 5180. The backend stays on 8000 because the browser-extension endpoints accept only the Host `127.0.0.1:8000` (browser-extension design §2.2); stop a normal ETIS instance first. The console uses 5180, not 5173, so a demo tab is never mistaken for the normal console. |

Both processes listen on `127.0.0.1` only. Their ids go to the ignored `var/demo/processes.json`, and
`Stop-ETIS-Demo.ps1` stops only those ids (and the Python interpreter the virtual-environment launcher
started for the backend), after checking that each id still belongs to the recorded program.

## What is isolated

| Item | Demo | Normal ETIS |
| --- | --- | --- |
| Database | `var/demo/etis-demo.db` (ignored) | `DATABASE_URL`, default `var/etis.db` |
| Keys (API key, server ref key, host pseudonym key, STIX namespace) | `var/demo/demo.env` (ignored, generated once, never printed) | `.env` |
| Ports | 8000 (backend), 5180 (console) | 8000, 5173 |
| Logs | `var/demo/*.log` | `var/*.log` |

`scripts/demo_seed.py` refuses a target equal to the configured `DATABASE_URL` (from the environment, then
`.env`, then the default) and refuses an existing file unless `--reset` is given. The start script sets the
demo variables only for the processes it starts and restores the calling shell's environment afterwards.
The demo raises the console proxy's request limit with `ETIS_WEB_RATE_LIMIT=600` (default 60 per minute)
so that walking through every page quickly does not hit it.

## What the demo database holds

Built by `scripts/demo_seed.py` through the same code the product uses:

| Console page | Seeded through | Content |
| --- | --- | --- |
| Scan, Stats | `POST /analyze` | Arabic and English SMS, e-mail text and URLs; LOW, MEDIUM and HIGH verdicts with their reasons |
| Threat feed | `feeds.activate_snapshot('manual')`, `sync_feed_indicators` | six invented phishing URLs (the analyst-entered "manual" feed) |
| Indicators | scans, feed, `review_community_report` | indicators and five community reports (pending, confirmed, rejected) |
| Incidents | `record_findings` correlation, `transition_incident`, `add_incident_note`, campaigns | phishing, host, malware and network incidents; one under investigation with notes, one resolved, one campaign, one campaign suggestion from a shared reply address |
| ATT&CK | Findings' technique mappings | e.g. T1204.002, T1059.001, T1685.005, T1098.007, T1571, T1568.002, T1071.004, T1027.002 |
| Devices | `agent_devices.create_invite`/`pair`/`ingest_batch` | four invented PCs `demo-pc-a`…`d` (shown only as `srv:` references), one in each device-risk band: high, elevated, low, none |
| File scans | a `malware_scans` record shaped as `scan_files.py` writes it, `attach_device_ref`, `record_findings` | a hash-list + YARA hit and a packed-loader YARA hit on `demo-pc-a` |
| Network | a `network_windows_imports` record shaped as `import_network_windows.py` writes it | DNS tunnelling signs on `demo-pc-a`; agent batches add known-bad destination, beaconing, unusual port, DGA-like names |
| Host | a `host_imports` record shaped as `import_host.py` writes it | a remote-desktop logon from outside and a new scheduled task on `demo-pc-a`; agent batches add Office starting a shell, a cleared security log and a new administrator. Only shipped rules appear |

Check it without starting anything:

```powershell
$env:PYTHONUTF8='1'; .venv\Scripts\python.exe scripts\demo_seed.py --check   # row count of every console endpoint
```

## STIX export of the demo

The export command reads the configured database, so point it at the demo database explicitly, in a
separate shell that you close afterwards:

```powershell
$env:DATABASE_URL='sqlite:///'+((Resolve-Path var\demo\etis-demo.db).Path -replace '\\','/')
Get-Content var\demo\demo.env | ForEach-Object { if($_ -match '^(ETIS_[A-Z_]+)=(.+)$'){ Set-Item "env:$($Matches[1])" $Matches[2] } }
.venv\Scripts\python.exe data\scripts\export_stix.py --open --out var\demo\demo-bundle.json
```

Only the analyst-entered (manual feed) and other redistributable values are written; scan-derived and
hash-only values are counted, not exported (docs/design/core-v2.md §1.4).

## Smoke test and recording

See [DEMO-SCRIPT.md](DEMO-SCRIPT.md) for the five-minute walkthrough.

```powershell
node scripts\demo_smoke.mjs        # every page, AR/EN, light/dark, 1366 and 390 px, plus two live scans
node scripts\record_demo.mjs       # English and Arabic walkthrough videos in demo-output\ (ignored)
```

Both drive the installed Microsoft Edge through the DevTools protocol and need no extra packages
(Playwright is not installed on the demo machine and there is no network). They block every request to
a host other than 127.0.0.1; the console's Google Fonts import is therefore blocked and counted, and the
page falls back to local fonts.

- The smoke test writes screenshots and `smoke-report.json` to `demo-output/smoke/` and exits 0 only with
  no problems. If the demo backend had to use another port (`-BackendPort`), add `--backend-not-8000`: the
  extension status endpoint then answers 403 by design (it accepts only Host `127.0.0.1:8000`), and that
  one response is tolerated and counted.
- The recorder writes `demo-output/etis-demo-en.avi` and `etis-demo-ar.avi` (Motion-JPEG, 1366×768,
  8 fps; play with VLC or Windows Media Player) and matching `.srt` caption files. The caption bar and the
  "DEMO DATA — INVENTED" badge are drawn by the recorder only. Both tools add live scans to the demo
  database, so run `Start-ETIS-Demo.ps1 -Reset` again before presenting.

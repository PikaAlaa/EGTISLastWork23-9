# ETIS — six-minute demo script

Spoken walkthrough for the graduation demo, run on the **invented** demo database
(`scripts/Start-ETIS-Demo.ps1 -Reset`, then http://127.0.0.1:5180/scan). Say once, at the start, that
every record on screen is invented. Never describe a demo message as a real Egyptian SMS.

The same walkthrough is recorded with captions by `node scripts/record_demo.mjs` (English and Arabic,
`demo-output/etis-demo-en.avi` and `etis-demo-ar.avi`, with `.srt` caption files). Captions in the video
are shorter versions of the lines below. The Arabic captions are a first draft and belong in the Arabic
review pack before the video is shown outside the team.

Timings are cumulative targets. Keep each spoken block to the time shown; skip a "Show" item rather than
rush.

| Time | Section |
| --- | --- |
| 0:00–0:35 | 1. Problem |
| 0:35–1:25 | 2. Live scan |
| 1:25–1:55 | 2a. Egypt threat landscape |
| 1:55–2:25 | 2b. GPS check |
| 2:25–3:05 | 3. Incidents |
| 3:05–3:30 | 4. ATT&CK |
| 3:30–4:05 | 5. Devices and risk |
| 4:05–4:45 | 6. File, network and host engines |
| 4:45–5:15 | 7. STIX export |
| 5:15–5:40 | 8. Privacy |
| 5:40–6:00 | 9. Next steps |

## 1. Problem (0:00–0:35) — Scan page

**Say:** "Phishing in Egypt arrives as SMS and links, in Arabic and in English: a bank that has
'suspended your card', a parcel held for a customs fee, a prize you must claim today. Each one wants a
password, a card number or a one-time code. ETIS is a local, defensive system that checks these messages
and links, and connects what it finds with signals from the PC itself. Everything you will see is
invented demo data."

**Show:** the Scan page, the red "DEMO DATA — INVENTED" badge in the video.

## 2. Live scan (0:35–1:25) — Scan page

**Show:** paste the invented Arabic SMS (Arabic UI) or the invented English parcel SMS (English UI), choose
"mobile number" as the sender, Analyze.

- Arabic: `تنبيه من البنك: تم تعليق بطاقتك. أكّد بياناتك الآن عبر الرابط: https://secure-login.bank-alerts.test/account/verify`
- English: `URGENT: your parcel is held. Pay the customs fee now or it will be returned: https://parcel-fees.test/customs/pay`

**Say:** "The link is an inert string: ETIS never opens it. The verdict is HIGH, and it says why — the link
is on the analyst's list, and the supporting signals are listed under it. A HIGH from the text model alone
is not enough; ETIS needs corroboration for that. The checked link is shown de-fanged, `hxxps://…[.]test`, so nobody can click it."

**Show:** clear the text, paste the URL `http://192.0.2.45:8080/login/verify`, Analyze.

**Say:** "A bare link works too. This one is not on any list, but it uses a raw IP address and an
unusual port, so ETIS gives a MEDIUM pattern warning with those two reasons."

**Show:** scroll under the verdict to "Known scams in Egypt this resembles".

**Say:** "Below the verdict ETIS says which documented Egyptian scam this looks like — here, the fake bank
employee asking you to 'update your data' — with the Central Bank's advice and a link to the official
warning. This is context only: it never changes LOW, MEDIUM or HIGH."

## 2a. Egypt threat landscape (1:25–1:55) — Threat Feed page

**Say:** "ETIS's threat intelligence is about Egypt. These fifteen entries are attacks that actually
happened here, each with its official source: traffic-fine SMS in the Ministry of Interior's name, fake
Egypt Post parcels linked to the Smishing Triad group, the HoggPool crypto app, LockBit's breach of Fawry's
test environment, traffic injection at a Telecom Egypt link, and GPS jamming at Port Said and over Sinai.
Each one is linked to ATT&CK and to the ETIS check that sees it — and where ETIS has no engine, like DDoS,
it says so."

**Show:** open "Fake traffic-fine message" and point at the sources.

## 2b. GPS check (1:55–2:25) — GPS check page

**Show:** load `docs/demo/invented-gps-track.csv` (invented), mode "Ship or boat", Check track.

**Say:** "We have no GPS hardware, so this is software only. It reads a track that a phone or ship system
already recorded and finds what a real receiver cannot do — here the position jumps from Port Said to west
of Alexandria in thirty seconds, the pattern MARAD documented in 2018. Software cannot stop jamming; it
tells you which part of the track not to trust."

## 3. Incidents (2:25–3:05) — Incidents page

**Say:** "Every engine writes the same kind of finding. ETIS correlates findings into incidents through
shared indicators — the same URL, address or file hash — never through device names."

**Show:** the incident under investigation; scroll through its findings.

**Say:** "This incident started on one PC: a Word document launched PowerShell, the file scanner matched
the same file on a hash list and a YARA rule, and the PC talked to a known-bad address — which a second PC
also contacted. Each finding keeps its evidence, ATT&CK techniques and a recommended action. The actions
are still marked Draft: the team reviews the Arabic and English texts before they are shown as final.
Above the list, ETIS suggests a possible campaign because two incidents share a reply address — it only
suggests, it never merges on its own."

## 4. ATT&CK (3:05–3:30) — ATT&CK coverage page

**Say:** "These are the MITRE ATT&CK techniques our evidence supports, from a pinned, local copy of
ATT&CK 20.0 — phishing links, a malicious file, PowerShell, a new local admin, a cleared security log, a
non-standard port, DNS used as a channel."

**Show:** open one technique to see the incidents behind it.

## 5. Devices and risk (3:30–4:05) — Devices page

**Say:** "Devices appear only as server-side pseudonyms, `srv:` followed by a keyed hash. The risk score is
a fixed, explainable count of recent findings, weighted by severity and confidence, plus a bonus when
several engines agree. The demo has one PC in each band: high, elevated, low and none."

**Show:** open the high-risk device.

**Say:** "Every point traces back to a finding and its age. The score is information for a person: it
never changes a verdict and no rule reads it."

## 6. File, network and host engines (4:05–4:45) — File scans, Network, Host pages

**Say (File scans):** "Windows Defender already scans files, so this is a second opinion, not a
replacement: 5,175 pinned YARA rules whose matches become incidents with ATT&CK techniques, which free
Defender does not do. The file model did not pass its speed gate, so it does not ship. It stores no path, folder or file name — only a keyed reference — and it never deletes
or quarantines anything; it points the user to their antivirus."

**Say (Network):** "The network engine imports Windows logs that the owner exported: DNS client,
firewall and Sysmon. It flags block-listed addresses, beaconing, unusual ports, algorithm-like domains and
DNS-tunnelling signs, and it says which detections could not run instead of claiming 'nothing found'."

**Say (Host):** "The host engine reads exported Windows event logs with 14 shipped rules. Here it found a
remote-desktop logon from outside and a new scheduled task. Rules with little or no data are marked, so
silence is never shown as 'clean'."

## 7. STIX export (4:45–5:15) — Indicators page, then the bundle

**Show:** look up `hxxps://parcel-fees[.]test/customs/pay` — the lookup accepts the de-fanged form.

**Say:** "To share with a CERT or a partner, one offline command writes a STIX 2.1 bundle with TLP:AMBER
markings: incidents, indicators, sightings and ATT&CK patterns. Only values we are allowed to
redistribute are written; values from restricted feeds and scan-derived hashes are counted, not exported."

**Command (run before the talk, shown in the video):**
`python data/scripts/export_stix.py --open --out var/demo/demo-bundle.json` with the demo environment, as
described in [README.md](README.md#stix-export-of-the-demo).

## 8. Privacy (5:15–5:40) — Statistics page

**Say:** "Privacy by design: message text and URLs from scans are never stored — only hashes and reason
codes. Device and account names become keyed pseudonyms, and the server wraps them again with its own key.
Nothing is sent to an outside analysis service and no link is ever visited."

## 9. Next steps (5:40–6:00)

**Say:** "So far we measured on 28,429 real Egyptian SMS from a public Zenodo dataset and on ten real
messages from the owner, kept off GitHub. This demo used none of them. Next: the team reviews the Arabic
and English action texts, and we pilot the Windows agent on lab PCs. Thank you."

## Before the demo

1. `.\Stop-ETIS.ps1` if the normal ETIS is running (the demo backend needs port 8000).
2. `scripts\Start-ETIS-Demo.ps1 -Reset` (device-risk weights depend on the findings' age).
3. `node scripts\demo_smoke.mjs` — expect `"problems": 0`.
4. Keep the recorded videos open as a fallback if the live machine fails.

# GPS track check v1

Date: 20 December 2026. Status: shipped. Detection only.

## Why
GNSS interference is documented in Egypt: ships near Port Said and the Suez Canal since 2018
(U.S. MARAD advisories 2018-004B and 2019-013), and aircraft in the Cairo FIR, most of all over Sinai,
since October 2023 (NANSC presentations to ICAO MID). Catalog entry `EG-GNSS-INTERFERENCE`.
Neither Windows nor phones tell a user afterwards whether a recorded track was jammed or spoofed.

## Constraint: software only
The team has no GPS hardware. Radio jamming and spoofing cannot be **prevented** in software; only
antennas and receivers can do that. ETIS therefore checks a track that some device already
recorded and says which stretches not to trust. It never claims to stop an attack.

## Input
GPX, NMEA 0183 text (RMC + GGA, checksums verified) or CSV with `lat`, `lon` and optionally
`time`, `speed_kmh`. Max 5 MB and 200,000 positions. GPX with a DOCTYPE is refused before parsing.
Nothing is stored, logged or sent anywhere. `POST /gps/check` (proxy: POST only); console page "GPS check".

## Checks (`backend/app/engines/gps_track.py`)
| Code | Meaning | Strength |
|---|---|---|
| position_jump | ≥ 20 km within ≤ 60 s | strong |
| impossible_speed | above the mode limit (walk 25, vehicle 250, ship 90, aircraft 1200 km/h) | strong |
| time_backwards | timestamp decreases | strong |
| frozen_position_while_moving | same position ≥ 5 times while reported speed ≥ 10 km/h | strong |
| reported_speed_mismatch | NMEA/CSV speed differs from speed between fixes by > 60 km/h | weak |
| satellite_drop | satellites fall from ≥ 8 to < 4 | weak |
| accuracy_drop | HDOP jumps from < 5 to ≥ 10 | weak |

Status: `do_not_trust` (any strong), `check_carefully` (weak only), `consistent`, `insufficient_data`.
Positions inside the Port Said/Suez and Sinai boxes add context with the official source; being there is never a finding by itself.
The thresholds are engineering limits, not tuned on data; there is no labelled Egyptian GPS dataset, so no accuracy figure is claimed.

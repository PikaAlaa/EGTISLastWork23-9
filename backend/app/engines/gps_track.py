"""GPS track check: software-only signs of GNSS jamming or spoofing in a recorded track (20 December 2026).

Why: GNSS interference is documented around Port Said and the Suez Canal (U.S. MARAD advisories
2018-2019) and in the Cairo FIR, most of all over Sinai, since October 2023 (NANSC presentations to
ICAO MID). See docs/design/gps-track-check-v1.md and catalog entry EG-GNSS-INTERFERENCE.

What it does: reads a track that some device already recorded (GPX, NMEA 0183 text or CSV with
time/lat/lon columns) and looks for things a real receiver moving in the real world cannot do:
impossible speed, teleport jumps, time running backwards, a position frozen while the receiver
reports movement, reported speed far from the speed between fixes, and a sudden loss of satellites
or accuracy. It needs no GPS hardware and never contacts any service.

What it cannot do: it cannot stop jamming or spoofing. Radio interference can only be prevented by
antennas and receivers. Software can only *detect* that a position should not be trusted, so the
safe action is to stop relying on GPS for that stretch and use another source (paper chart, VOR,
inertial, cell or Wi-Fi location, or simply the driver's eyes).
"""
from __future__ import annotations

import csv
import io
import math
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

MAX_BYTES = 5 * 1024 * 1024
MAX_FIXES = 200_000
MAX_FINDINGS_PER_CODE = 20

# Upper speed a real platform can reach, km/h. Above it, consecutive fixes are not physically possible.
MODE_MAX_KMH = {'walk': 25.0, 'vehicle': 250.0, 'ship': 90.0, 'aircraft': 1200.0}
JUMP_KM = 20.0              # a jump this large within JUMP_SECONDS is reported as a teleport
JUMP_SECONDS = 60.0
FROZEN_MIN_FIXES = 5        # identical coordinates this many times while reported speed says moving
MOVING_KMH = 10.0
SPEED_MISMATCH_KMH = 60.0   # NMEA-reported speed vs speed between fixes
LOW_SATELLITES = 4
HIGH_HDOP = 10.0

# Context only, never a finding on its own: areas where interference is officially documented.
KNOWN_AREAS = [
    {'code': 'port_said_suez', 'lat': (29.8, 31.7), 'lon': (32.0, 32.8),
     'source': 'https://www.maritime.dot.gov/msci/2019-013-easterncentral-mediterranean-sea-and-suez-canal-gps-interference'},
    {'code': 'sinai_cairo_fir', 'lat': (27.7, 31.4), 'lon': (32.6, 34.95),
     'source': 'https://www.icao.int/sites/default/files/MID/MeetingDocs/2025/IFP-Provision-PBNSG-10/Documentation%20-%20PBN%20SG10/PPT-11.pdf'},
]


class TrackError(ValueError):
    """The input is not a track this checker can read. The message is a short code, never input text."""


def _haversine_km(a: dict, b: dict) -> float:
    r = 6371.0088
    p1, p2 = math.radians(a['lat']), math.radians(b['lat'])
    dp, dl = p2 - p1, math.radians(b['lon'] - a['lon'])
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(h)))


def _time(value: str | None) -> datetime | None:
    if not value:
        return None
    value = value.strip().replace('Z', '+00:00')
    try:
        t = datetime.fromisoformat(value)
    except ValueError:
        try:
            t = datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _valid(lat: float, lon: float) -> bool:
    return -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0 and not (lat == 0.0 and lon == 0.0)


def _fix(lat, lon, t=None, **extra) -> dict | None:
    try:
        lat, lon = float(lat), float(lon)
    except (TypeError, ValueError):
        return None
    if not (math.isfinite(lat) and math.isfinite(lon) and _valid(lat, lon)):
        return None
    return {'lat': lat, 'lon': lon, 't': t, **{k: v for k, v in extra.items() if v is not None}}


# ---- parsers ----

def _parse_gpx(text: str) -> list[dict]:
    if re.search(r'<!(DOCTYPE|ENTITY)', text, re.IGNORECASE):
        raise TrackError('gpx_doctype_not_allowed')  # blocks entity-expansion tricks before parsing
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise TrackError('gpx_unreadable') from exc
    fixes = []
    for el in root.iter():
        if el.tag.rsplit('}', 1)[-1] not in ('trkpt', 'rtept', 'wpt'):
            continue
        children = {c.tag.rsplit('}', 1)[-1]: (c.text or '') for c in el}
        sats = children.get('sat')
        hdop = children.get('hdop')
        fix = _fix(el.get('lat'), el.get('lon'), _time(children.get('time')),
                   sats=int(sats) if sats and sats.strip().isdigit() else None,
                   hdop=float(hdop) if hdop and re.fullmatch(r'\s*\d+(\.\d+)?\s*', hdop) else None)
        if fix:
            fixes.append(fix)
    return fixes


def _nmea_coord(value: str, hemi: str) -> float | None:
    if not value or '.' not in value:
        return None
    dot = value.index('.')
    try:
        deg, minutes = float(value[:dot - 2]), float(value[dot - 2:])
    except ValueError:
        return None
    out = deg + minutes / 60.0
    return -out if hemi in ('S', 'W') else out


def _nmea_checksum_ok(line: str) -> bool:
    if '*' not in line:
        return True
    body, _, given = line[1:].partition('*')
    calc = 0
    for ch in body:
        calc ^= ord(ch)
    return given[:2].upper() == f'{calc:02X}'


def _parse_nmea(text: str) -> list[dict]:
    fixes: list[dict] = []
    gga: dict = {}
    date = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith('$') or not _nmea_checksum_ok(line):
            continue
        parts = line.split('*', 1)[0].split(',')
        kind = parts[0][3:]
        if kind == 'GGA' and len(parts) > 9:
            gga = {'sats': int(parts[7]) if parts[7].isdigit() else None,
                   'hdop': float(parts[8]) if re.fullmatch(r'\d+(\.\d+)?', parts[8] or '') else None}
        elif kind == 'RMC' and len(parts) > 9:
            if parts[2] != 'A':          # 'V' = receiver itself says the fix is not valid
                fixes.append({'invalid': True})
                continue
            if len(parts[9]) == 6:
                date = parts[9]
            t = None
            if date and len(parts[1]) >= 6:
                try:
                    t = datetime.strptime(date + parts[1][:6], '%d%m%y%H%M%S').replace(tzinfo=timezone.utc)
                except ValueError:
                    t = None
            speed = float(parts[7]) * 1.852 if re.fullmatch(r'\d+(\.\d+)?', parts[7] or '') else None
            fix = _fix(_nmea_coord(parts[3], parts[4]), _nmea_coord(parts[5], parts[6]), t,
                       reported_kmh=speed, **gga)
            if fix:
                fixes.append(fix)
    return fixes


def _parse_csv(text: str) -> list[dict]:
    text = '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))
    reader = csv.DictReader(io.StringIO(text))
    names = {(n or '').strip().lower(): n for n in (reader.fieldnames or [])}
    lat = next((names[k] for k in ('lat', 'latitude') if k in names), None)
    lon = next((names[k] for k in ('lon', 'lng', 'longitude') if k in names), None)
    tcol = next((names[k] for k in ('time', 'timestamp', 'datetime') if k in names), None)
    if not lat or not lon:
        raise TrackError('csv_needs_lat_lon_columns')
    speed = next((names[k] for k in ('speed_kmh', 'speed') if k in names), None)
    fixes = []
    for row in reader:
        rep = None
        if speed and row.get(speed):
            try:
                rep = float(row[speed])
            except ValueError:
                rep = None
        fix = _fix(row.get(lat), row.get(lon), _time(row.get(tcol)) if tcol else None, reported_kmh=rep)
        if fix:
            fixes.append(fix)
    return fixes


def parse_track(content: str, fmt: str | None = None) -> list[dict]:
    if len(content.encode('utf-8')) > MAX_BYTES:
        raise TrackError('track_too_large')
    head = content.lstrip()[:200]
    fmt = fmt or ('gpx' if head.startswith('<') else 'nmea' if head.startswith('$') else 'csv')  # '#' comment lines are CSV
    parser = {'gpx': _parse_gpx, 'nmea': _parse_nmea, 'csv': _parse_csv}.get(fmt)
    if parser is None:
        raise TrackError('unknown_format')
    fixes = parser(content)
    if len(fixes) > MAX_FIXES:
        raise TrackError('too_many_fixes')
    return fixes


# ---- checks ----

def check_track(content: str, fmt: str | None = None, mode: str = 'vehicle') -> dict:
    if mode not in MODE_MAX_KMH:
        raise TrackError('unknown_mode')
    fixes = parse_track(content, fmt)
    invalid = sum(1 for f in fixes if f.get('invalid'))
    fixes = [f for f in fixes if not f.get('invalid')]
    findings: list[dict] = []
    counts: dict[str, int] = {}

    def add(code: str, index: int, **detail):
        counts[code] = counts.get(code, 0) + 1
        if counts[code] <= MAX_FINDINGS_PER_CODE:
            findings.append({'code': code, 'fix_index': index, **detail})

    limit = MODE_MAX_KMH[mode]
    frozen_run = 1
    for i in range(1, len(fixes)):
        a, b = fixes[i - 1], fixes[i]
        km = _haversine_km(a, b)
        if a['t'] and b['t']:
            seconds = (b['t'] - a['t']).total_seconds()
            if seconds < 0:
                add('time_backwards', i, seconds=round(seconds, 1))
            elif seconds > 0:
                kmh = km / (seconds / 3600.0)
                if km >= JUMP_KM and seconds <= JUMP_SECONDS:
                    add('position_jump', i, km=round(km, 2), seconds=round(seconds, 1))
                elif kmh > limit:
                    add('impossible_speed', i, kmh=round(kmh, 1), limit_kmh=limit)
                rep = b.get('reported_kmh')
                if rep is not None and seconds <= 120 and abs(rep - kmh) > SPEED_MISMATCH_KMH:
                    add('reported_speed_mismatch', i, reported_kmh=round(rep, 1), between_fixes_kmh=round(kmh, 1))
        if km < 0.001 and (b.get('reported_kmh') or 0) >= MOVING_KMH:
            frozen_run += 1
            if frozen_run == FROZEN_MIN_FIXES:
                add('frozen_position_while_moving', i, fixes=frozen_run)
        else:
            frozen_run = 1
        if (a.get('sats') or 99) >= LOW_SATELLITES * 2 and b.get('sats') is not None and b['sats'] < LOW_SATELLITES:
            add('satellite_drop', i, before=a['sats'], after=b['sats'])
        if (a.get('hdop') or 0) < HIGH_HDOP / 2 and (b.get('hdop') or 0) >= HIGH_HDOP:
            add('accuracy_drop', i, hdop=b['hdop'])

    areas = sorted({area['code'] for f in fixes for area in KNOWN_AREAS
                    if area['lat'][0] <= f['lat'] <= area['lat'][1] and area['lon'][0] <= f['lon'] <= area['lon'][1]})
    strong = {'position_jump', 'impossible_speed', 'time_backwards', 'frozen_position_while_moving'}
    if len(fixes) < 2:
        status = 'insufficient_data'
    elif any(code in strong for code in counts):
        status = 'do_not_trust'
    elif counts:
        status = 'check_carefully'
    else:
        status = 'consistent'
    return {
        'status': status, 'mode': mode, 'fixes': len(fixes), 'receiver_invalid_fixes': invalid,
        'timed_fixes': sum(1 for f in fixes if f['t']), 'counts': counts, 'findings': findings,
        'known_interference_areas': areas,
        'note': 'Detection only. Software cannot stop jamming or spoofing; stop trusting GPS for flagged stretches.',
    }

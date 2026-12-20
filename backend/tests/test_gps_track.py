"""GPS track check (all tracks are invented for tests)."""
import pytest

from app.engines.gps_track import TrackError, check_track, parse_track


def csv_track(rows):
    return 'time,lat,lon,speed_kmh\n' + '\n'.join(','.join(map(str, r)) for r in rows)


def nmea_line(body: str) -> str:
    c = 0
    for ch in body:
        c ^= ord(ch)
    return f'${body}*{c:02X}'


CAIRO_DRIVE = csv_track([
    ('2026-12-01T10:00:00Z', 30.0444, 31.2357, 40),
    ('2026-12-01T10:01:00Z', 30.0500, 31.2400, 42),
    ('2026-12-01T10:02:00Z', 30.0560, 31.2440, 41),
])


def test_normal_drive_is_consistent():
    out = check_track(CAIRO_DRIVE)
    assert out['status'] == 'consistent' and out['fixes'] == 3 and out['findings'] == []


def test_teleport_jump_is_flagged():
    track = csv_track([('2026-12-01T10:00:00Z', 30.0444, 31.2357, 40),
                       ('2026-12-01T10:00:30Z', 31.2001, 29.9187, 40)])  # Cairo -> Alexandria in 30 s
    out = check_track(track)
    assert out['status'] == 'do_not_trust' and 'position_jump' in out['counts']


def test_impossible_speed_depends_on_mode():
    track = csv_track([('2026-12-01T10:00:00Z', 30.0, 31.0, ''), ('2026-12-01T10:10:00Z', 30.6, 31.0, '')])  # ~400 km/h
    assert 'impossible_speed' in check_track(track, mode='vehicle')['counts']
    assert 'impossible_speed' not in check_track(track, mode='aircraft')['counts']


def test_time_backwards():
    track = csv_track([('2026-12-01T10:05:00Z', 30.0, 31.0, ''), ('2026-12-01T10:00:00Z', 30.001, 31.0, '')])
    assert 'time_backwards' in check_track(track)['counts']


def test_frozen_position_while_reporting_movement():
    rows = [(f'2026-12-01T10:00:{s:02d}Z', 30.0444, 31.2357, 60) for s in range(0, 60, 10)]
    assert 'frozen_position_while_moving' in check_track(csv_track(rows))['counts']


def test_nmea_with_satellite_drop_and_invalid_fix_and_known_area():
    lines = [
        nmea_line('GPGGA,100000,3115.000,N,03218.000,E,1,10,0.9,5.0,M,,M,,'),
        nmea_line('GPRMC,100000,A,3115.000,N,03218.000,E,8.0,90.0,011226,,'),
        nmea_line('GPGGA,100010,3115.010,N,03218.020,E,1,02,25.0,5.0,M,,M,,'),
        nmea_line('GPRMC,100010,A,3115.010,N,03218.020,E,8.0,90.0,011226,,'),
        nmea_line('GPRMC,100020,V,,,,,,,011226,,'),
        '$GPRMC,bad-checksum*00',
    ]
    out = check_track('\n'.join(lines))
    assert out['fixes'] == 2 and out['receiver_invalid_fixes'] == 1
    assert {'satellite_drop', 'accuracy_drop'} <= set(out['counts'])
    assert out['known_interference_areas'] == ['port_said_suez']
    assert out['status'] == 'check_carefully'


def test_gpx_parses_and_rejects_doctype():
    gpx = ('<gpx xmlns="http://www.topografix.com/GPX/1/1"><trk><trkseg>'
           '<trkpt lat="30.0444" lon="31.2357"><time>2026-12-01T10:00:00Z</time></trkpt>'
           '<trkpt lat="30.0450" lon="31.2360"><time>2026-12-01T10:00:10Z</time></trkpt>'
           '</trkseg></trk></gpx>')
    assert check_track(gpx)['status'] == 'consistent'
    with pytest.raises(TrackError):
        parse_track('<!DOCTYPE x [<!ENTITY a "b">]><gpx/>')


def test_bad_inputs():
    with pytest.raises(TrackError):
        check_track('a,b\n1,2')
    with pytest.raises(TrackError):
        check_track(CAIRO_DRIVE, mode='rocket')
    assert check_track('time,lat,lon\n')['status'] == 'insufficient_data'


def test_api_endpoint(client):
    out = client.post('/gps/check', json={'content': CAIRO_DRIVE, 'mode': 'vehicle'})
    assert out.status_code == 200 and out.json()['status'] == 'consistent'
    bad = client.post('/gps/check', json={'content': 'nothing useful'})
    assert bad.status_code == 422 and bad.json()['detail'] == 'csv_needs_lat_lon_columns'


def test_demo_track_is_flagged_and_csv_comments_are_ignored():
    from pathlib import Path
    track = (Path(__file__).resolve().parents[2] / 'docs' / 'demo' / 'invented-gps-track.csv').read_text(encoding='utf-8')
    out = check_track(track, mode='ship')
    assert out['status'] == 'do_not_trust' and 'port_said_suez' in out['known_interference_areas']

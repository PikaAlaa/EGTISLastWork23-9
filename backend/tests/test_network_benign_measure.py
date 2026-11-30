"""Owner-PC benign measurement for network.windows v1 (design network-windows-v1 §4.3-§4.5, §4.8; step 8).

All records are invented (example.com, .example, 192.0.2.0/24). The committed aggregate must
never contain domains, IPs, ports, process names, user/computer names, hashes or timestamps,
and must match the exact `--benign` input schema of `evaluation/network_gates.py`.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Iterable
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys

import pytest

from app.engines.network_windows.detections import Alert
from app.engines.network_windows.readers import ConnRecord, DnsRecord, InputFile, ReadResult
from network_windows_fixtures import (
    FIREWALL_HEADER,
    firewall_line,
    query_completed,
    query_started,
    write_evtx,
    write_firewall,
)

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("network_benign_measure", ROOT / "evaluation" / "network_benign_measure.py")
tool = importlib.util.module_from_spec(spec)
sys.modules["network_benign_measure"] = tool
spec.loader.exec_module(tool)

MARKER = "invented-marker-8841"
BAD_IP = "192.0.2.77"
GOOD_IP = "192.0.2.10"
LOCAL_IP = "192.0.2.2"
T0 = datetime(2026, 4, 1, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(*args, **kwargs):
        raise AssertionError("network access attempted")

    for name in ("socket", "create_connection", "getaddrinfo", "gethostbyname", "gethostbyaddr"):
        monkeypatch.setattr(socket, name, blocked)


def stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H-%M-%S").replace("-", ":", 2).replace("T", "T").split("T")[0] and moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def dns_rec(moment: datetime, name: str = "portal.example.com", event_id: int = 3008, answers: tuple[str, ...] = ()) -> DnsRecord:
    return DnsRecord(
        time=stamp(moment),
        source="dns_client",
        event_id=event_id,
        query_name=name,
        query_type=1,
        status=0,
        answers=answers,
        pid=1234,
        image_name=f"{MARKER}.exe",
        device_ref="hmac:" + "a" * 32,
    )


def conn_rec(moment: datetime, remote_ip: str = GOOD_IP, remote_port: int = 443, action: str = "allowed") -> ConnRecord:
    return ConnRecord(
        time=stamp(moment),
        source="firewall",
        direction="outbound",
        action=action,
        protocol="tcp",
        remote_ip=remote_ip,
        remote_local=False,
        remote_port=remote_port,
        local_port=51515,
        pid=1234,
        image_name=f"{MARKER}.exe",
        device_ref="hmac:" + "a" * 32,
    )


def make_alert(
    detection: str,
    moment: datetime,
    *,
    dest_type: str = "domain",
    dest: str = "portal.example.com",
    reasons: Iterable[str] = ("dga_like_domain",),
    details: dict | None = None,
    events: int = 1,
) -> Alert:
    ts = stamp(moment)
    return Alert(
        detection=detection,
        device_ref="hmac:" + "a" * 32,
        dest_type=dest_type,
        hour=ts[:13],
        first=ts,
        last=ts,
        reasons=set(reasons),
        events=events,
        details=dict(details or {}),
        dest=dest,
        ips={BAD_IP} if dest_type == "ip" else set(),
        sources={"dns_client"},
    )


# Device-days (§4.3) ------------------------------------------------------------------------

def test_device_days_are_whole_utc_days_inside_every_present_source() -> None:
    res = ReadResult(
        dns=[
            dns_rec(T0 + timedelta(hours=4)),
            dns_rec(T0 + timedelta(days=4, hours=2)),
        ],
        connections=[
            conn_rec(T0 + timedelta(hours=1)),
            conn_rec(T0 + timedelta(days=5)),
        ],
    )
    # Intersection: day 0 04:00 .. day 4 02:00 -> whole UTC days 1, 2, 3 (April 2, 3, 4).
    assert tool.device_days(res) == [date(2026, 4, 2), date(2026, 4, 3), date(2026, 4, 4)]


def test_device_days_with_dns_only_does_not_require_optional_firewall() -> None:
    res = ReadResult(
        dns=[
            dns_rec(T0),
            dns_rec(T0 + timedelta(days=2)),
        ]
    )
    assert tool.device_days(res) == [date(2026, 4, 1), date(2026, 4, 2)]


# Grouping & base severity (§6.1, §6.2) -----------------------------------------------------

def test_group_findings_merges_same_rule_device_destination_and_hour() -> None:
    alerts = [
        make_alert("N1", T0 + timedelta(minutes=5), dest_type="ip", dest=BAD_IP, reasons=["blocklist_ip_connection"], details={"lists": ["feodo_tracker"]}),
        make_alert("N1", T0 + timedelta(minutes=40), dest_type="ip", dest=BAD_IP, reasons=["blocklist_ip_dns_answer"], details={"lists": ["feodo_tracker"]}),
        make_alert("N5", T0 + timedelta(minutes=10), dest="x1.example.com", reasons=["dga_like_domain"]),
        make_alert("N5", T0 + timedelta(minutes=15), dest="x2.example.com", reasons=["dga_like_domain", "dga_nxdomain_burst"]),
        make_alert("N4", T0 + timedelta(minutes=20), dest="x2.example.com", reasons=["url_model_domain_high"]),
    ]
    findings = tool.group_findings(alerts)
    assert len(findings) == 4
    by_r = tool.by_rule(findings)
    assert len(by_r["N1"]) == 1 and by_r["N1"][0].events == 2 and by_r["N1"][0].base_severity == "high"
    assert [f.base_severity for f in by_r["N5"]] == ["low", "medium"]
    # Base severity for N4 without combination escalation is always low (§4.6 gate 3, §6.2).
    assert by_r["N4"][0].base_severity == "low"


# Aggregates & privacy (§4.4, §7) -----------------------------------------------------------

def _sample_corpus():
    res = ReadResult(
        dns=[
            dns_rec(T0 + timedelta(hours=2), name=f"{MARKER}.example.com"),
            dns_rec(T0 + timedelta(days=2, hours=3), name=f"{MARKER}.example.com", answers=(BAD_IP,)),
            dns_rec(T0 + timedelta(days=15, hours=1), name="portal.example.com"),
        ],
        connections=[
            conn_rec(T0 + timedelta(hours=2), remote_ip=BAD_IP, remote_port=8443),
            conn_rec(T0 + timedelta(days=2, hours=3), remote_ip=BAD_IP, remote_port=443),
            conn_rec(T0 + timedelta(days=15, hours=1), remote_ip=GOOD_IP, remote_port=443),
        ],
        files=[
            InputFile("dns_client", "a" * 64, 1024, 3),
            InputFile("firewall", "b" * 64, 2048, 3),
        ],
    )
    res.counts[("dns_client", 3008)] = 3
    res.counts[("firewall", "allowed")] = 3
    days = tool.device_days(res)
    alerts = [
        # Partial first day (outside device_days)
        make_alert("N1", T0 + timedelta(hours=2), dest_type="ip", dest=BAD_IP, reasons=["blocklist_ip_connection"], details={"lists": ["feodo_tracker"]}),
        # On device_day 2 (2026-04-03)
        make_alert("N1", T0 + timedelta(days=2, hours=3), dest_type="ip", dest=BAD_IP, reasons=["blocklist_ip_dns_answer"], details={"lists": ["feodo_tracker"]}),
        # N5 low (dga_like_domain only) on device_day 2
        make_alert("N5", T0 + timedelta(days=2, hours=4), dest=f"{MARKER}.example.com", reasons=["dga_like_domain"]),
        # N5 medium (dga_nxdomain_burst) on device_day 3
        make_alert("N5", T0 + timedelta(days=3, hours=1), dest="burst.example.com", reasons=["dga_like_domain", "dga_nxdomain_burst"]),
    ]
    findings = tool.group_findings(alerts)
    agg = tool.aggregates(
        res,
        days,
        findings,
        not_run={"N2": "inactive_in_v1"},
        url_score=lambda u: 0.12,
        popular_rank=lambda d: 10 if d == "portal.example.com" else None,
    )
    return res, days, findings, agg


def test_aggregates_count_findings_on_and_outside_device_days_and_never_leak_pii() -> None:
    res, days, findings, agg = _sample_corpus()
    assert agg["corpus"] == "one owner PC, one user's habits"
    assert agg["device_days"] == 14 and agg["meets_minimum_14"] is True
    assert agg["rules"]["N1"]["findings"] == 2
    assert agg["rules"]["N1"]["on_device_days"] == {
        "findings": 1,
        "medium_or_higher": 1,
        "labels": {"pending": 1},
        "medium_or_higher_labels": {"pending": 1},
    }
    assert agg["rules"]["N1"]["outside_device_days"] == 1
    assert agg["lists"]["feodo_tracker"]["findings"] == 2
    assert agg["rules"]["N5"]["on_device_days"] == {
        "findings": 2,
        "medium_or_higher": 1,
        "labels": {"pending": 2},
        "medium_or_higher_labels": {"pending": 1},
    }

    serialized = json.dumps(agg)
    for forbidden in (MARKER, BAD_IP, GOOD_IP, "example.com", "8443", "51515", "hmac:", "a" * 64, "b" * 64):
        assert forbidden not in serialized, f"Forbidden value {forbidden!r} leaked into aggregates"
    assert not re.search(r"\d{4}-\d{2}-\d{2}", serialized), "Dates/timestamps must never appear in aggregates"


# Labels & compatibility with network_gates.py (§4.5, §4.6) ---------------------------------

def test_apply_labels_produces_exact_input_for_network_gates() -> None:
    res, days, findings, agg = _sample_corpus()
    stored = tool.serialise_findings(findings, days)
    labels = {
        "rules": {
            "N1": {
                "groups": [
                    {"findings": [1], "label": "unexplained"},
                    {"findings": [2], "label": "suspected_malicious"},
                ],
                "security_product_confirmed": 1,
            },
            "N5": {
                "groups": [
                    {"findings": [1], "label": "benign_explained"},
                    {"findings": [2], "label": "unexplained"},
                ]
            },
        },
        "lists": {
            "feodo_tracker": {
                "groups": [
                    {"findings": [1], "label": "unexplained"},
                    {"findings": [2], "label": "suspected_malicious"},
                ],
                "security_product_confirmed": 1,
            }
        },
    }
    applied = tool.apply_labels(stored, labels)
    assert applied["rules"]["N1"] == {
        "labels": {"unexplained": 1, "suspected_malicious": 1},
        "on_device_days": {
            "labels": {"suspected_malicious": 1},
            "medium_or_higher_labels": {"suspected_malicious": 1},
        },
        "security_product_confirmed": 1,
    }
    assert applied["rules"]["N5"] == {
        "labels": {"benign_explained": 1, "unexplained": 1},
        "on_device_days": {
            "labels": {"benign_explained": 1, "unexplained": 1},
            "medium_or_higher_labels": {"unexplained": 1},
        },
    }
    assert "security_product_confirmed" not in applied["rules"]["N5"]


@pytest.mark.parametrize(
    "bad_n5",
    [
        {"label": "unknown_label"},
        {"label": None},
        {"groups": [{"findings": [1], "label": "unexplained"}]},
        {"groups": [{"findings": [1, 2], "label": "unexplained"}, {"findings": [2], "label": "unexplained"}]},
        {"label": "unexplained", "security_product_confirmed": 0},  # forbidden on non-blocklist rules
    ],
)
def test_invalid_labels_are_refused(bad_n5: dict) -> None:
    res, days, findings, _ = _sample_corpus()
    stored = tool.serialise_findings(findings, days)
    labels = {
        "rules": {
            "N1": {"label": "unexplained", "security_product_confirmed": 0},
            "N5": bad_n5,
        },
        "lists": {
            "feodo_tracker": {"label": "unexplained", "security_product_confirmed": 0},
        },
    }
    with pytest.raises(ValueError):
        tool.apply_labels(stored, labels)


def test_review_html_is_escaped_and_caps_examples_at_ten() -> None:
    res = ReadResult(
        dns=[dns_rec(T0 + timedelta(hours=i), name=f"d{i}.example.com") for i in range(15)],
    )
    alerts = [
        make_alert(
            "N5",
            T0 + timedelta(hours=i),
            dest=f"<script>{MARKER}-{i}.example.com",
            reasons=["dga_like_domain"],
        )
        for i in range(15)
    ]
    findings = tool.group_findings(alerts)
    page = tool.review_html(findings, res, days=[])
    assert page.count('class="example"') == 10
    assert f"<script>{MARKER}" not in page
    assert f"&lt;script&gt;{MARKER}" in page


def test_logs_inside_repository_or_missing_are_refused(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="logs_dir_inside_repository"):
        tool.check_logs_dir(ROOT)
    with pytest.raises(SystemExit, match="logs_dir_inside_repository"):
        tool.check_logs_dir(ROOT / "evaluation")
    with pytest.raises(SystemExit, match="logs_dir_not_found"):
        tool.check_logs_dir(tmp_path / "does_not_exist")


def test_end_to_end_on_invented_evtx_and_firewall_logs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from app.engines.network_windows import blocklists, detections, engine

    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    logs = tmp_path / "external_logs"
    logs.mkdir()
    # 16 days span -> 15 full UTC device-days (2026-01-06 .. 2026-01-20)
    day = 86400
    dga_domain = "qzxvbnmkjhgfdsa1234.example.com"
    write_evtx(
        logs / "dns.evtx",
        [
            query_started("portal.example.com", at=0, qtype=1),
            query_completed(dga_domain, at=2 * day + 120, qtype=1, status=0, results=f"{BAD_IP};"),
            query_started("portal.example.com", at=16 * day, qtype=1),
        ],
    )
    write_firewall(
        logs / "pfirewall.log",
        [
            firewall_line(date="2026-01-05", time="10:00:00", src=LOCAL_IP, dst=GOOD_IP, dport="443"),
            firewall_line(date="2026-01-07", time="10:02:05", src=LOCAL_IP, dst=BAD_IP, dport="443"),
            firewall_line(date="2026-01-21", time="10:00:00", src=LOCAL_IP, dst=GOOD_IP, dport="443"),
        ],
        header=FIREWALL_HEADER.replace("#Time Format: Local", "#Time Format: UTC"),
    )

    # Invented popular list & freeze file in repo_root
    pop_bytes = b"rank,domain\n1,example.com\n"
    pop_file = repo_root / "tranco.csv"
    pop_file.write_bytes(pop_bytes)
    freeze_file = repo_root / "FREEZE.json"
    freeze_file.write_text(
        json.dumps(
            {
                "popular_list": {
                    "sha256": hashlib.sha256(pop_bytes).hexdigest(),
                    "bytes": len(pop_bytes),
                }
            }
        ),
        encoding="utf-8",
    )

    # Invented blocklist containing BAD_IP (192.0.2.77 is RFC 5737 TEST-NET-1, treated as outside)
    bl_dir = repo_root / "data" / "external" / "network-blocklists"
    bl_dir.mkdir(parents=True)
    bl_body = f"# Last updated: 2026-03-04 14:28:39 UTC\n{BAD_IP}\n".encode("utf-8")
    (bl_dir / "feodo.txt").write_bytes(bl_body)
    lock_file = repo_root / "lock.json"
    lock_file.write_text(
        json.dumps(
            {
                "destination": "data/external/network-blocklists",
                "lists": [
                    {
                        "name": "feodo_tracker",
                        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
                        "fetched_at": "2026-03-05T00:00:00Z",
                        "file": "feodo.txt",
                        "size": len(bl_body),
                        "sha256": hashlib.sha256(bl_body).hexdigest(),
                        "rows": 1,
                        "format": "ip_lines",
                        "list_last_updated": "2026-03-04T14:28:39Z",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    out_dir = repo_root / "out"
    monkeypatch.setattr(tool, "OUT", out_dir)
    monkeypatch.setattr(tool, "POPULAR_PATH", pop_file)
    monkeypatch.setattr(tool, "FREEZE_PATH", freeze_file)
    monkeypatch.setattr(blocklists, "LOCK", lock_file)
    monkeypatch.setattr(tool, "ROOT", repo_root)
    monkeypatch.setattr(
        engine,
        "load_url_scorer",
        lambda: engine.UrlScorer(detections.N4_URL_CANDIDATE, detections.N4_THRESHOLD, lambda u: 0.05),
    )
    monkeypatch.setenv("ETIS_HOST_PSEUDONYM_KEY", "22" * 32)

    assert tool.main(["--logs", str(logs)]) == 0
    stdout_summary = json.loads(capsys.readouterr().out)
    assert stdout_summary["device_days"] == 15
    assert stdout_summary["rules_with_findings"] >= 1
    assert stdout_summary["lists_with_findings"] == 1

    pending = json.loads((out_dir / "aggregates.pending.json").read_text(encoding="utf-8"))
    pending_str = json.dumps(pending)
    assert BAD_IP not in pending_str and GOOD_IP not in pending_str and "example.com" not in pending_str
    assert pending["rules"]["N1"]["findings"] == 1
    assert pending["lists"]["feodo_tracker"]["findings"] == 1

    labels = json.loads((out_dir / "labels.json").read_text(encoding="utf-8"))
    for rule_id in labels["rules"]:
        labels["rules"][rule_id]["label"] = "benign_explained"
    for list_id in labels["lists"]:
        labels["lists"][list_id]["label"] = "benign_explained"
    (out_dir / "labels.json").write_text(json.dumps(labels), encoding="utf-8")

    assert tool.main(["--apply-labels"]) == 0
    labelled = json.loads((out_dir / "aggregates.labelled.json").read_text(encoding="utf-8"))
    assert labelled["rules"]["N1"]["labels"] == {"benign_explained": 1}
    assert labelled["rules"]["N1"]["on_device_days"]["labels"] == {"benign_explained": 1}
    assert labelled["rules"]["N1"]["on_device_days"]["medium_or_higher_labels"] == {"benign_explained": 1}
    assert labelled["lists"]["feodo_tracker"]["labels"] == {"benign_explained": 1}
    assert labelled["lists"]["feodo_tracker"]["security_product_confirmed"] == 0

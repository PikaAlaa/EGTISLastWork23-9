"""docs/review/live-scan-examples.md is reproducible on the real local POST /analyze route.

Everything is read from the document itself: each example's request JSON, every response field it
states (including probabilities, patterns and model versions), its recorded FindingRecord and its
summary-table row. The requests go through the FastAPI app (routing, validation, middleware) to an
isolated SQLite file under tmp_path. Every request value is invented; no URL is fetched.
"""
from __future__ import annotations

from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import socket

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base, get_db_session
from app.core.url_utils import lookup_keys
from app.models.blacklist import BlacklistEntry
from app.models.finding import FindingRecord
from app.models.snapshot import FeedSnapshot
from app.services.findings import seed_correlation_stoplist
from app.services.registry import populate_registry

DOC = (Path(__file__).resolve().parents[2] / "docs" / "review" / "live-scan-examples.md").read_text(encoding="utf-8")
SEEDED_URL = "https://known-phish.example.com/login"
RESERVED_HOST = re.compile(r"(^|\.)(example\.(com|net|org)|[a-z0-9-]+\.test|test)$|^192\.0\.2\.\d{1,3}$")

FIELD = re.compile(r"^  - `(?P<path>[A-Za-z_.\[\]0-9]+)`: `(?P<value>.+?)`(?: \((?P<extra>.*)\))?$")
EXTRA = re.compile(r"`(?P<key>[A-Za-z_.]+)`: `(?P<value>[^`]+)`")
RECORD = re.compile(r'`(?P<key>[a-z_]+)="(?P<value>[^"]*)"`')


def _sections() -> list[tuple[int, str]]:
    parts = re.split(r"^### Example (\d+) — ", DOC, flags=re.M)
    return [(int(parts[i]), parts[i + 1]) for i in range(1, len(parts), 2)]


def _resolve(data, path: str):
    for part in path.split("."):
        match = re.fullmatch(r"([A-Za-z_]+)(?:\[(\d+)\])?", part)
        data = data[match.group(1)]
        if match.group(2) is not None:
            data = data[int(match.group(2))]
    return data


def _summary_rows() -> dict[int, list[str]]:
    rows = {}
    for line in DOC.split("## Summary Table", 1)[1].split("\n---", 1)[0].splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if cells and cells[0].isdigit():
            rows[int(cells[0])] = cells
    return rows


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ETIS_SERVER_REF_KEY", "33" * 32)

    def no_network(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    engine = create_engine(f"sqlite:///{(tmp_path / 'live-examples.db').as_posix()}",
                           connect_args={"check_same_thread": False})
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=engine)
    db = Session()
    populate_registry(db)
    seed_correlation_stoplist(db)
    for source in ("phishtank", "openphish"):
        db.add(FeedSnapshot(version=f"invented-{source}-v1", source=source, captured_at=datetime.now(timezone.utc),
                            row_count=1, accepted=True, payload=[]))
    key = list(lookup_keys(SEEDED_URL))[0]
    db.add(BlacklistEntry(url=SEEDED_URL, url_hash=hashlib.sha256(key.encode("utf-8")).hexdigest(),
                          domain="known-phish.example.com", reputation_score=95.0, source="openphish",
                          brand_target="INVENTED", first_seen=date.today(), last_seen=date.today(), is_active=True))
    db.commit()
    from app.main import app
    app.dependency_overrides[get_db_session] = lambda: db
    try:
        with TestClient(app, raise_server_exceptions=True) as test_client:
            yield test_client, db
    finally:
        app.dependency_overrides.clear()
        db.close()
        engine.dispose()


def test_the_document_has_twelve_examples_with_invented_reserved_values():
    sections = _sections()
    assert [n for n, _ in sections] == list(range(1, 13))
    for number, body in sections:
        request = json.loads(re.search(r"```json\n(.*?)\n\s*```", body, re.S).group(1))
        if request.get("text"):
            assert request["text"].startswith("INVENTED:"), number
        for url in re.findall(r"https?://[^\s\"`)]+", body):
            host = re.sub(r"^https?://(?:[^@/]*@)?", "", url).split("/")[0].split(":")[0].lower()
            if url == "http://127.0.0.1/analyze":
                continue                                   # the local route itself
            assert RESERVED_HOST.search(host), f"Example {number}: {host} is not a reserved name or TEST-NET-1"


def test_every_documented_value_is_what_the_local_analyze_route_returns(client):
    http, db = client
    summary = _summary_rows()
    assert sorted(summary) == list(range(1, 13))
    for number, body in _sections():
        request = json.loads(re.search(r"```json\n(.*?)\n\s*```", body, re.S).group(1))
        before = {r.id for r in db.query(FindingRecord.id)}
        response = http.post("/analyze", json=request, headers={"X-ETIS-Session": f"invented-session-{number}"})
        assert response.status_code == 200, (number, response.text)
        result = response.json()

        checked = 0
        for line in body.split("- **Exact `/analyze` response fields", 1)[1].splitlines():
            match = FIELD.match(line)
            if not match:
                continue
            path = match["path"]
            assert _resolve(result, path) == json.loads(match["value"]), f"Example {number}: {path}"
            parent = path.rsplit(".", 1)[0] if "." in path else ""
            for extra in EXTRA.finditer(match["extra"] or ""):
                sibling = f"{parent}.{extra['key']}" if parent else extra["key"]
                assert _resolve(result, sibling) == json.loads(extra["value"]), f"Example {number}: {sibling}"
            checked += 1
        assert checked >= 6, f"Example {number}: too few documented fields were checked"

        new = [r for r in db.query(FindingRecord) if r.id not in before and r.engine_name == 'phishing.analyze']
        record_line = next(line for line in body.splitlines() if "Recorded `FindingRecord`" in line)
        expected = dict((m["key"], m["value"]) for m in RECORD.finditer(record_line))
        if expected:
            assert len(new) == 1, f"Example {number}: expected one finding"
            for key, value in expected.items():
                assert str(getattr(new[0], key)) == value, f"Example {number}: FindingRecord.{key}"
        else:
            assert new == [], f"Example {number}: no finding expected"

        row = summary[number]
        assert row[3] == f"`{result['verdict']}`" and row[4] == f"`{result['final_score']}`", number
        assert row[5] == f"`{result['decisive_reason']}`", number
        assert json.loads(row[6].strip("`")) == result["supporting_signals"], number
        if expected:
            assert row[7] == f"`{expected['confidence']}` (`{expected['severity']}`)", number
        else:
            assert "no finding" in row[7], number

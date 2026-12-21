"""Verify that docs/review/live-scan-examples.md matches real /analyze outputs on an isolated test DB."""
from __future__ import annotations

from datetime import date, datetime, timezone
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.core.url_utils import lookup_keys
from app.models.blacklist import BlacklistEntry
from app.models.finding import FindingRecord
from app.models.snapshot import FeedSnapshot
from app.routers.analyze import AnalyzeRequest, analyze
from app.services.findings import seed_correlation_stoplist
from app.services.registry import populate_registry

ROOT = Path(__file__).resolve().parents[2]
DOC_PATH = ROOT / "docs" / "review" / "live-scan-examples.md"

EXPECTED_EXAMPLES: list[dict[str, object]] = [
    {
        "id": 1,
        "benign": True,
        "request": {
            "text": "INVENTED: أهلاً بك، تم تأكيد موعد زيارة الفرع يوم الثلاثاء الساعة ١١ صباحاً. شكراً لتواصلك معنا.",
            "url": None,
            "sender_type": "company_name",
        },
        "verdict": "MEDIUM",
        "final_score": 20.0,
        "decisive_reason": "text_model_high_uncorroborated",
        "supporting_signals": ["text_model_high_uncorroborated"],
        "confidence": "single_signal",
    },
    {
        "id": 2,
        "benign": True,
        "request": {
            "text": "INVENTED: Reminder: Your monthly statement for October is ready to view in the mobile app. Have a great day.",
            "url": None,
            "sender_type": "company_name",
        },
        "verdict": "LOW",
        "final_score": 9.27,
        "decisive_reason": "no_warning_signs",
        "supporting_signals": [],
        "confidence": None,
    },
    {
        "id": 3,
        "benign": True,
        "request": {
            "text": "INVENTED: Please find the agenda for tomorrow's graduation project team meeting on our documentation page.",
            "url": "https://docs.example.com/agenda/meeting-notes",
            "sender_type": "unknown",
        },
        "verdict": "LOW",
        "final_score": 1.02,
        "decisive_reason": "no_warning_signs",
        "supporting_signals": [],
        "confidence": None,
    },
    {
        "id": 4,
        "benign": False,
        "request": {
            "text": "INVENTED: عاجل من البنك الأهلي: تم إيقاف حسابك البنكي مؤقتاً. يرجى إدخال الرقم السري وكود التفعيل OTP فوراً لتحديث بياناتك عبر الرابط https://verify-account.example.com/auth",
            "url": None,
            "sender_type": "mobile_number",
        },
        "verdict": "HIGH",
        "final_score": 100.0,
        "decisive_reason": "text_high_corroborated",
        "supporting_signals": ["brand_claim_from_mobile_number", "text_high_corroborated", "text_keywords"],
        "confidence": "corroborated",
    },
    {
        "id": 5,
        "benign": False,
        "request": {
            "text": "INVENTED: Urgent security alert: Your bank card has been suspended due to unusual activity. Enter your OTP, PIN and CVV immediately at https://card-verify.example.test/restore",
            "url": None,
            "sender_type": "mobile_number",
        },
        "verdict": "HIGH",
        "final_score": 93.43,
        "decisive_reason": "text_high_corroborated",
        "supporting_signals": ["text_high_corroborated"],
        "confidence": "corroborated",
    },
    {
        "id": 6,
        "benign": False,
        "request": {
            "text": "INVENTED: مبروك فودافون كاش! ربحت جائزة نقدية 10000 جنيه. أرسل الرقم السري وكود التأكيد OTP فوراً أو اتصل الآن 01000000000 قبل إيقاف المحفظة",
            "url": None,
            "sender_type": "mobile_number",
        },
        "verdict": "HIGH",
        "final_score": 90.0,
        "decisive_reason": "text_high_corroborated",
        "supporting_signals": ["text_high_corroborated"],
        "confidence": "corroborated",
    },
    {
        "id": 7,
        "benign": False,
        "request": {
            "text": "INVENTED: Subject: Final Warning — Payroll & Direct Deposit Verification. Dear employee, your corporate mailbox and payroll account will be locked in 2 hours. Confirm your password and one-time passcode at https://portal.example.test@login.verify.test/payroll",
            "url": "https://portal.example.test@login.verify.test/payroll",
            "sender_type": "unknown",
        },
        "verdict": "HIGH",
        "final_score": 90.0,
        "decisive_reason": "text_high_corroborated",
        "supporting_signals": ["text_high_corroborated", "url_patterns"],
        "confidence": "corroborated",
    },
    {
        "id": 8,
        "benign": False,
        "request": {
            "text": "INVENTED: الموضوع: إشعار شحنة معلقة — البريد المصري. عزيزي العميل، لتسليم الطرد الخاص بك يرجى سداد رسوم الجمارك وإدخال رقم البطاقة والرقم السري CVV وكود OTP عبر https://parcel-pay.example.com/checkout",
            "url": "https://parcel-pay.example.com/checkout",
            "sender_type": "unknown",
        },
        "verdict": "MEDIUM",
        "final_score": 79.0,
        "decisive_reason": "text_model_high_uncorroborated",
        "supporting_signals": ["text_model_high_uncorroborated"],
        "confidence": "single_signal",
    },
    {
        "id": 9,
        "benign": False,
        "request": {
            "text": None,
            "url": "https://known-phish.example.com/login",
            "sender_type": None,
        },
        "verdict": "HIGH",
        "final_score": 95.0,
        "decisive_reason": "blacklist_exact",
        "supporting_signals": ["blacklist_exact"],
        "confidence": "confirmed",
    },
    {
        "id": 10,
        "benign": False,
        "request": {
            "text": None,
            "url": "http://192.0.2.44:8443/webmail/login",
            "sender_type": None,
        },
        "verdict": "MEDIUM",
        "final_score": 30.0,
        "decisive_reason": "url_patterns",
        "supporting_signals": ["url_patterns"],
        "confidence": "single_signal",
    },
    {
        "id": 11,
        "benign": False,
        "request": {
            "text": None,
            "url": "https://xn--e1awd7f.example.test/account/verify",
            "sender_type": None,
        },
        "verdict": "MEDIUM",
        "final_score": 20.0,
        "decisive_reason": "url_patterns",
        "supporting_signals": ["url_patterns"],
        "confidence": "single_signal",
    },
    {
        "id": 12,
        "benign": False,
        "request": {
            "text": "INVENTED: Urgent wire transfer & credential re-authentication required today. Your corporate banking token expired; verify your password, PIN and OTP code now at http://192.0.2.99:8080/token-sync to release the supplier payment.",
            "url": None,
            "sender_type": "unknown",
        },
        "verdict": "HIGH",
        "final_score": 90.0,
        "decisive_reason": "text_high_corroborated",
        "supporting_signals": ["text_high_corroborated", "url_patterns"],
        "confidence": "corroborated",
    },
]


def test_live_scan_examples_markdown_structure_and_reserved_domains() -> None:
    assert DOC_PATH.is_file()
    doc = DOC_PATH.read_text(encoding="utf-8")
    assert doc.count("### Example ") == 12
    assert sum(1 for item in EXPECTED_EXAMPLES if item["benign"]) == 3
    for item in EXPECTED_EXAMPLES:
        assert f"### Example {item['id']} —" in doc
        req = item["request"]
        if req["text"]:
            assert req["text"].startswith("INVENTED:")
            assert req["text"] in doc
        if req["url"]:
            assert req["url"] in doc


def test_all_12_documented_examples_match_real_analyze_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ETIS_SERVER_REF_KEY", "33" * 32)
    monkeypatch.setenv("ETIS_HOST_PSEUDONYM_KEY", "11" * 32)
    monkeypatch.setenv("ETIS_MALWARE_PSEUDONYM_KEY", "22" * 32)

    db_file = tmp_path / "isolated_live_examples.db"
    test_engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=test_engine)

    today = date.today()
    now_utc = datetime.now(timezone.utc)
    seeded_url = "https://known-phish.example.com/login"
    seeded_key = list(lookup_keys(seeded_url))[0]
    seeded_hash = hashlib.sha256(seeded_key.encode("utf-8")).hexdigest()

    try:
        with TestingSession() as db:
            populate_registry(db)
            seed_correlation_stoplist(db)
            for src in ("phishtank", "openphish"):
                db.add(
                    FeedSnapshot(
                        version=f"invented-{src}-v1",
                        source=src,
                        captured_at=now_utc,
                        row_count=1,
                        accepted=True,
                        payload=[],
                    )
                )
            db.add(
                BlacklistEntry(
                    url=seeded_url,
                    url_hash=seeded_hash,
                    domain="known-phish.example.com",
                    reputation_score=95.0,
                    source="openphish",
                    brand_target="INVENTED",
                    first_seen=today,
                    last_seen=today,
                    is_active=True,
                )
            )
            db.commit()

            for item in EXPECTED_EXAMPLES:
                req_obj = AnalyzeRequest(**item["request"])
                fake_request = SimpleNamespace(
                    headers={"X-ETIS-Session": f"session-{item['id']}"},
                    client=SimpleNamespace(host="127.0.0.1"),
                )
                result = analyze.__wrapped__(fake_request, req_obj, db)
                assert result["verdict"] == item["verdict"], f"Example {item['id']} verdict mismatch"
                assert result["final_score"] == item["final_score"], f"Example {item['id']} score mismatch"
                assert result["decisive_reason"] == item["decisive_reason"], f"Example {item['id']} reason mismatch"
                assert result["supporting_signals"] == item["supporting_signals"], f"Example {item['id']} signals mismatch"
                assert result["analysis_complete"] is True

                findings = (
                    db.query(FindingRecord)
                    .filter(FindingRecord.scan_request_id == int(item["id"]))
                    .filter(FindingRecord.engine_name == "phishing.analyze")
                    .all()
                )
                if item["confidence"] is None:
                    assert findings == []
                else:
                    assert len(findings) == 1
                    assert findings[0].confidence == item["confidence"]
    finally:
        test_engine.dispose()

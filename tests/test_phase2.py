from __future__ import annotations

import socket
from pathlib import Path

from fastapi.testclient import TestClient

from app.detectors.extract import extract_entities
from app.detectors.urls import UrlAnalyzer
from app.main import app, rate_limiter

client = TestClient(app)
url_analyzer = UrlAnalyzer(Path("config/domains.yaml"))


def setup_function() -> None:
    rate_limiter.reset()
    rate_limiter.max_requests = 60


def test_at01_bank_kyc_phishing_link() -> None:
    msg = "Your SBI account will be blocked today. Update KYC: http://sbi-kyc-update.example/login"
    resp = client.post("/api/analyze", json={"text": msg})
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "Scam"
    assert data["category"] == "Phishing"
    assert data["risk_score"] == 75
    assert any(el["type"] == "url" and "sbi-kyc-update.example" in el["text"] for el in data["suspicious_elements"])


def test_entity_extraction() -> None:
    msg = (
        "Pay ₹5,000 to scammer@okaxis or email help@scam.example, "
        "call +91 9876543210, download update.apk from https://evil.example/update.apk"
    )
    ent = extract_entities(msg)
    assert any("evil.example/update.apk" in u.value for u in ent.urls)
    assert any("9876543210" in p.value for p in ent.phones)
    assert any(e.value == "help@scam.example" for e in ent.emails)
    assert any(u.value == "scammer@okaxis" for u in ent.upi_ids)
    assert any("5,000" in a.value for a in ent.amounts)
    assert any(f.value == "update.apk" for f in ent.file_names)


def test_bank_in_public_suffix_parsing() -> None:
    assert url_analyzer.get_registrable_domain("onlinesbi.sbi.bank.in") == "sbi.bank.in"
    assert url_analyzer.get_registrable_domain("hdfc.bank.in") == "hdfc.bank.in"
    assert url_analyzer.get_registrable_domain("hdfcbank.bank.in.verify-user.example") == "verify-user.example"


def test_url_checks_u01_to_u10_positive_and_negative() -> None:
    cases = [
        ("https://files.example/app.apk", "U-01", True),
        ("https://sbi.bank.in/login", "U-01", False),
        ("https://sbi-kyc-update.example/login", "U-02", True),
        ("https://onlinesbi.sbi.bank.in/login", "U-02", False),
        ("https://paytrn.example/claim", "U-03", True),
        ("https://xn--pytm-0na.example/login", "U-03", True),
        ("https://paytm.com/help", "U-03", False),
        ("https://hdfcbank.bank.in.verify-user.example/login", "U-04", True),
        ("https://hdfc.bank.in/netbanking", "U-04", False),
        ("https://bank.example@evil.example/login", "U-05", True),
        ("https://sbi.bank.in/user", "U-05", False),
        ("https://192.0.2.10/login", "U-06", True),
        ("https://sbi.bank.in/login", "U-06", False),
        ("https://bit.ly/3xyzabc", "U-07", True),
        ("https://sbi.bank.in/offers", "U-07", False),
        ("https://offer-claim.xyz/win", "U-08", True),
        ("https://sbi.bank.in/win", "U-08", False),
        ("https://a-b-c-d.example/login", "U-09", True),
        ("https://sbi.bank.in/login", "U-09", False),
        ("http://example.org/home", "U-10", True),
        ("https://example.org/home", "U-10", False),
    ]
    for url, check_id, should_fire in cases:
        items = extract_entities(url).urls
        res = url_analyzer.analyze_urls(items)
        fired = {f.id for f in res.findings}
        if should_fire:
            assert check_id in fired, f"Expected {check_id} to fire on {url}, got {fired}"
        else:
            assert check_id not in fired, f"Did not expect {check_id} on {url}, got {fired}"


def test_analysis_works_with_outbound_networking_blocked(monkeypatch) -> None:
    def _block_network(*args, **kwargs):
        raise AssertionError("Outbound network call is forbidden during analysis!")

    monkeypatch.setattr(socket, "create_connection", _block_network)
    monkeypatch.setattr(socket, "getaddrinfo", _block_network)

    resp = client.post(
        "/api/analyze",
        json={
            "text": "Update KYC at http://sbi-kyc-update.example/login or https://192.0.2.10/app.apk"
        },
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "Scam"

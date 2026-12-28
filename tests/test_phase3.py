from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_web_ui_served_with_csp() -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Scam Message Spotter" in resp.text
    assert "Remove OTPs, passwords and account numbers before pasting." in resp.text
    assert "Content-Security-Policy" in resp.headers
    assert "script-src 'self'" in resp.headers["Content-Security-Policy"]

    assert client.get("/static/styles.css").status_code == 200
    js_resp = client.get("/static/app.js")
    assert js_resp.status_code == 200
    # Ensure highlighted message uses createTextNode / textContent, never innerHTML
    assert "createTextNode" in js_resp.text
    assert "highlightedMessage.innerHTML" not in js_resp.text

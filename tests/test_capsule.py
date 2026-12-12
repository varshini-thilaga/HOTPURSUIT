"""Unit and integration tests for TaintCapsule verification and adversarial attacks."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app


def test_all_four_attacks_and_rate_limit():
    client = TestClient(app)

    # Health check endpoint
    h = client.get("/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"

    # Reset cleanly
    r = client.post("/api/reset", json={})
    assert r.status_code == 200

    # Run scam & report fraud
    r = client.post("/api/run-scam")
    assert r.status_code == 200
    r = client.post("/api/report-fraud")
    assert r.status_code == 200
    state = r.json()
    assert state["reported"] is True
    assert state["metrics"]["stolen_held_pct"] > 85.0
    assert state["metrics"]["innocent_held_hotpursuit"] == 0.0

    # 1. Rogue Bank Attack -> rejected on complaint commitment & attributed to Bank D
    r = client.post("/api/attack/rogue-bank")
    assert r.status_code == 200
    res1 = r.json()["result"]
    assert res1["accepted"] is False
    assert res1["verification"]["issuer_bank"] == "Bank D"
    assert "1930/I4C" in res1["verification"]["failure_reason"]
    c1 = {c["name"]: c for c in res1["verification"]["checks"]}
    assert c1["5. Complaint Commitment"]["passed"] is False
    assert "Bank D" in c1["5. Complaint Commitment"]["reason"]

    # 2. Replay Attack -> rejected by nonce check
    r = client.post("/api/attack/replay")
    assert r.status_code == 200
    res2 = r.json()["result"]
    assert res2["accepted"] is False
    assert "Replay detected" in res2["verification"]["failure_reason"]

    # 3. Tamper Attack -> rejected by Ed25519 signature check
    r = client.post("/api/attack/tamper")
    assert r.status_code == 200
    res3 = r.json()["result"]
    assert res3["accepted"] is False
    assert "signature verification failed" in res3["verification"]["failure_reason"].lower()

    # 4. Expired Capsule Attack -> rejected by expiry check
    r = client.post("/api/attack/expired")
    assert r.status_code == 200
    res4 = r.json()["result"]
    assert res4["accepted"] is False
    assert "expired" in res4["verification"]["failure_reason"].lower()

    # 5. Rate limit enforcement: 5 more rogue attempts from Bank D exceed max 5/hr
    last_rogue = None
    for _ in range(5):
        last_rogue = client.post("/api/attack/rogue-bank").json()["result"]
    checks_by_name = {c["name"]: c for c in last_rogue["verification"]["checks"]}
    assert checks_by_name["6. Issuer Rate Limit"]["passed"] is False
    assert "Rate limit exceeded" in checks_by_name["6. Issuer Rate Limit"]["reason"]


def test_rule_toggle_and_precheck_api():
    client = TestClient(app)
    client.post("/api/reset", json={})
    client.post("/api/run-scam")
    client.post("/api/report-fraud")

    # Toggle to FIFO
    r = client.post("/api/set-rule", json={"rule": "FIFO"})
    assert r.status_code == 200
    fifo_state = r.json()
    assert fifo_state["taint_rule"] == "FIFO"
    assert fifo_state["metrics"]["stolen_held"] == 457500.0

    # Private precheck returns count only
    pre = client.post("/api/precheck", json={"account_id": "S"}).json()
    assert pre["flagged_bank_count"] == 1
    assert "count" in pre["protocol_note"].lower()

    # Reset back to clean state
    reset_state = client.post("/api/reset", json={}).json()
    assert reset_state["scam_executed"] is False
    assert reset_state["reported"] is False
    assert reset_state["metrics"]["stolen_held"] == 0.0

"""Unit tests for the append-only SHA-256 Merkle transparency log."""

from __future__ import annotations

from app.merkle import MerkleLog, verify_merkle_proof


def test_merkle_inclusion_and_tamper_detection():
    log = MerkleLog()
    log.append("CAPSULE_ISSUED", "Bank A", "Genesis issued", {"tainted_amount": 500000.0}, timestamp=120)
    log.append("CAPSULE_VERIFIED", "Bank B", "Verified at Bank B", {"tainted_amount": 500000.0}, timestamp=121)
    log.append("HOLD_PLACED", "Bank B", "Hold on M1", {"tainted_amount": 94339.62}, timestamp=121)
    log.append("EXIT_LEAD", "Bank C", "ATM exit lead", {"tainted_amount": 47169.81}, timestamp=122)

    assert log.committed_root is not None
    assert len(log.committed_root) == 64  # SHA-256 hex

    # Every entry verifies cleanly before tampering
    for idx in range(len(log.entries)):
        ver = log.verify_inclusion(idx)
        assert ver["verified"] is True
        assert ver["status"] == "VERIFIED"
        assert ver["computed_root"] == log.committed_root

        # Independent static verification matches
        proof = log.get_proof(idx)
        entry = log.entries[idx]
        payload = {
            "index": entry["index"],
            "timestamp": entry["timestamp"],
            "event_type": entry["event_type"],
            "actor": entry["actor"],
            "summary": entry["summary"],
            "data": entry["data"],
        }
        ok, _, _ = verify_merkle_proof(payload, proof["proof"], log.committed_root)
        assert ok is True

    # Tamper with entry #2 -> verification MUST FAIL
    tampered_ver = log.tamper_entry(2)
    assert tampered_ver["verified"] is False
    assert tampered_ver["status"] == "FAILED"
    assert tampered_ver["computed_root"] != tampered_ver["committed_root"]

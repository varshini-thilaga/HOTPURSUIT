"""Append-only SHA-256 Merkle transparency log with inclusion proofs.

Every protocol event (capsule issued, verified, rejected, hold placed,
hold released, exit lead) is appended to the log. Domain separation
(0x00 for leaves, 0x01 for internal nodes) prevents second-preimage attacks.
"""

from __future__ import annotations

import hashlib
from typing import Any, Optional

from app.crypto import canonical_json


def _leaf_hash(entry_payload: dict[str, Any]) -> bytes:
    """Compute SHA-256(0x00 || canonical_json(entry_payload))."""
    return hashlib.sha256(b"\x00" + canonical_json(entry_payload)).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    """Compute SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _canonical_entry_payload(entry: dict[str, Any]) -> dict[str, Any]:
    """Extract the immutable committed fields of a log entry."""
    return {
        "index": entry["index"],
        "timestamp": entry["timestamp"],
        "event_type": entry["event_type"],
        "actor": entry["actor"],
        "summary": entry["summary"],
        "data": entry["data"],
    }


def compute_merkle_root(leaves: list[bytes]) -> Optional[bytes]:
    """Compute the binary SHA-256 Merkle root from leaf digests."""
    if not leaves:
        return None
    level = list(leaves)
    while len(level) > 1:
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            next_level.append(_node_hash(left, right))
        level = next_level
    return level[0]


def verify_merkle_proof(
    entry_payload: dict[str, Any],
    proof: list[dict[str, str]],
    expected_root_hex: str,
) -> tuple[bool, str, str]:
    """Verify an inclusion proof independently against an expected root hex.

    Returns (verified, leaf_hash_hex, computed_root_hex).
    """
    current = _leaf_hash(entry_payload)
    leaf_hex = current.hex()
    for step in proof:
        sibling = bytes.fromhex(step["hash"])
        if step["position"] == "left":
            current = _node_hash(sibling, current)
        else:
            current = _node_hash(current, sibling)
    computed_hex = current.hex()
    return (computed_hex == expected_root_hex), leaf_hex, computed_hex


class MerkleLog:
    """Append-only SHA-256 Merkle transparency log."""

    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []
        self.committed_root: Optional[str] = None
        self.tampered_indices: set[int] = set()

    def append(
        self,
        event_type: str,
        actor: str,
        summary: str,
        data: Optional[dict[str, Any]] = None,
        timestamp: int = 0,
    ) -> dict[str, Any]:
        """Append a new event, update the committed Merkle root, and return the entry."""
        idx = len(self.entries)
        entry = {
            "index": idx,
            "timestamp": int(timestamp),
            "event_type": event_type,
            "actor": actor,
            "summary": summary,
            "data": data or {},
        }
        leaf_hex = _leaf_hash(_canonical_entry_payload(entry)).hex()
        entry["committed_leaf_hash"] = leaf_hex
        self.entries.append(entry)

        leaves = [_leaf_hash(_canonical_entry_payload(e)) for e in self.entries]
        root_bytes = compute_merkle_root(leaves)
        self.committed_root = root_bytes.hex() if root_bytes else None
        return entry

    def get_proof(self, index: int) -> dict[str, Any]:
        """Build an inclusion proof for log entry at ``index``."""
        if index < 0 or index >= len(self.entries):
            raise IndexError(f"Log index {index} out of range (0..{len(self.entries) - 1})")

        leaves = [_leaf_hash(_canonical_entry_payload(e)) for e in self.entries]
        proof: list[dict[str, str]] = []
        idx = index
        level = list(leaves)

        while len(level) > 1:
            next_level: list[bytes] = []
            for i in range(0, len(level), 2):
                left = level[i]
                right = level[i + 1] if i + 1 < len(level) else level[i]
                if i == idx or i + 1 == idx:
                    if idx % 2 == 0:
                        proof.append({"hash": right.hex(), "position": "right"})
                    else:
                        proof.append({"hash": left.hex(), "position": "left"})
                next_level.append(_node_hash(left, right))
            idx //= 2
            level = next_level

        target_leaf = leaves[index].hex()
        return {
            "index": index,
            "leaf_hash": target_leaf,
            "root": self.committed_root,
            "tree_size": len(self.entries),
            "proof": proof,
        }

    def verify_inclusion(self, index: int) -> dict[str, Any]:
        """Verify entry ``index`` against the pinned ``committed_root``."""
        if index < 0 or index >= len(self.entries):
            raise IndexError(f"Log index {index} out of range")
        if self.committed_root is None:
            raise ValueError("Transparency log is empty")

        proof_obj = self.get_proof(index)
        payload = _canonical_entry_payload(self.entries[index])
        verified, leaf_hex, computed_root = verify_merkle_proof(
            payload, proof_obj["proof"], self.committed_root
        )
        tampered = index in self.tampered_indices or not verified
        return {
            "verified": verified,
            "status": "VERIFIED" if verified else "FAILED",
            "index": index,
            "leaf_hash": leaf_hex,
            "committed_leaf_hash": self.entries[index]["committed_leaf_hash"],
            "computed_root": computed_root,
            "committed_root": self.committed_root,
            "proof": proof_obj["proof"],
            "tampered": tampered,
            "reason": (
                "Inclusion proof matches committed SHA-256 Merkle root."
                if verified
                else (
                    "TAMPER DETECTED: recomputed Merkle root does not match "
                    "committed transparency log root!"
                )
            ),
        }

    def tamper_entry(self, index: int) -> dict[str, Any]:
        """Simulate post-hoc log tampering by mutating entry ``index`` without
        updating ``committed_root``. Subsequent Merkle verification will FAIL.
        """
        if index < 0 or index >= len(self.entries):
            raise IndexError(f"Log index {index} out of range")
        entry = self.entries[index]
        if "[TAMPERED" not in entry["summary"]:
            entry["summary"] = f"{entry['summary']} [TAMPERED: amount/actor altered]"
        if isinstance(entry.get("data"), dict):
            entry["data"] = {**entry["data"], "_tampered_flag": True}
            if "tainted_amount" in entry["data"]:
                entry["data"]["tainted_amount"] = round(
                    float(entry["data"]["tainted_amount"]) + 99999.0, 2
                )
        self.tampered_indices.add(index)
        return self.verify_inclusion(index)

    def to_dict(self) -> dict[str, Any]:
        """Serialize log entries and current committed root for API responses."""
        return {
            "committed_root": self.committed_root,
            "count": len(self.entries),
            "tampered_indices": sorted(self.tampered_indices),
            "entries": list(self.entries),
        }

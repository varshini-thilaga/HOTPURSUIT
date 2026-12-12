"""Taint Capsule data structures, verification reports, and mock 1930 / I4C registry.

A Taint Capsule is the minimal, signed, expiring cryptographic token passed
between banks along the path of stolen funds. It contains NO customer PII and
NO transaction graph outside the single hop.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional
import uuid

from app.crypto import (
    BankKeyPair,
    canonical_json,
    compute_complaint_commitment,
    sha3_256_hex,
)

DEFAULT_CAPSULE_TTL_SECONDS = 24 * 3600  # 24 simulated hours


@dataclass
class TaintCapsule:
    """Signed, expiring cross-bank taint propagation capsule."""

    capsule_id: str
    parent_hash: Optional[str]
    complaint_commitment: str
    issuer_bank: str
    target_bank: str
    target_account: str
    txn_ref: str
    tainted_amount: float
    issued_at: int
    expires_at: int
    nonce: str
    signatures: dict[str, Optional[str]] = field(default_factory=dict)

    def signable_dict(self) -> dict[str, Any]:
        """Return the canonical payload fields covered by the issuer's signature."""
        return {
            "capsule_id": self.capsule_id,
            "parent_hash": self.parent_hash,
            "complaint_commitment": self.complaint_commitment,
            "issuer_bank": self.issuer_bank,
            "target_bank": self.target_bank,
            "target_account": self.target_account,
            "txn_ref": self.txn_ref,
            "tainted_amount": round(float(self.tainted_amount), 2),
            "issued_at": int(self.issued_at),
            "expires_at": int(self.expires_at),
            "nonce": self.nonce,
        }

    def signable_bytes(self) -> bytes:
        """Canonical JSON bytes over all non-signature fields."""
        return canonical_json(self.signable_dict())

    def to_dict(self) -> dict[str, Any]:
        """Serialize full capsule including signatures."""
        data = self.signable_dict()
        data["signatures"] = dict(self.signatures)
        return data

    def compute_hash(self) -> str:
        """Return SHA3-256 hash of the signed capsule for parent-hash chaining."""
        return sha3_256_hex(canonical_json(self.to_dict()))

    def sign_with(self, keypair: BankKeyPair) -> "TaintCapsule":
        """Sign this capsule in-place with the issuing bank's keypair."""
        self.signatures = keypair.sign(self.signable_bytes())
        return self

    @classmethod
    def create_signed(
        cls,
        keypair: BankKeyPair,
        parent_hash: Optional[str],
        complaint_commitment: str,
        issuer_bank: str,
        target_bank: str,
        target_account: str,
        txn_ref: str,
        tainted_amount: float,
        issued_at: int,
        ttl_seconds: int = DEFAULT_CAPSULE_TTL_SECONDS,
        capsule_id: Optional[str] = None,
        nonce: Optional[str] = None,
    ) -> "TaintCapsule":
        """Construct and sign a new TaintCapsule."""
        cid = capsule_id or f"CAP-{uuid.uuid4().hex[:10].upper()}"
        c_nonce = nonce or uuid.uuid4().hex[:16]
        cap = cls(
            capsule_id=cid,
            parent_hash=parent_hash,
            complaint_commitment=complaint_commitment,
            issuer_bank=issuer_bank,
            target_bank=target_bank,
            target_account=target_account,
            txn_ref=txn_ref,
            tainted_amount=round(float(tainted_amount), 2),
            issued_at=int(issued_at),
            expires_at=int(issued_at) + int(ttl_seconds),
            nonce=c_nonce,
        )
        return cap.sign_with(keypair)


@dataclass
class CheckResult:
    """Result of one of the 6 deterministic capsule verification rules."""

    name: str
    passed: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationReport:
    """Full security inspection report for an incoming TaintCapsule."""

    accepted: bool
    capsule_id: str
    capsule_hash: str
    issuer_bank: str
    target_bank: str
    target_account: str
    tainted_amount: float
    checks: list[CheckResult]
    failure_reason: Optional[str]
    rate_limit_used: int
    rate_limit_max: int
    timestamp: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "capsule_id": self.capsule_id,
            "capsule_hash": self.capsule_hash,
            "issuer_bank": self.issuer_bank,
            "target_bank": self.target_bank,
            "target_account": self.target_account,
            "tainted_amount": self.tainted_amount,
            "checks": [c.to_dict() for c in self.checks],
            "failure_reason": self.failure_reason,
            "rate_limit_used": self.rate_limit_used,
            "rate_limit_max": self.rate_limit_max,
            "timestamp": self.timestamp,
        }


@dataclass
class ComplaintRecord:
    """Mock 1930 / I4C cybercrime complaint entry."""

    complaint_id: str
    salt: str
    complaint_commitment: str
    victim_bank: str
    victim_account: str
    initial_txn_ref: str
    reported_amount: float
    reported_at: int


class I4CRegistry:
    """Mock 1930 / I4C registry holding verified cybercrime complaints.

    Only salted SHA3-256 commitments are exposed to participating banks so
    complaint IDs and victim identities stay confidential.
    """

    def __init__(self) -> None:
        self.complaints: dict[str, ComplaintRecord] = {}
        self.commitments: dict[str, ComplaintRecord] = {}

    def register_complaint(
        self,
        complaint_id: str,
        salt: str,
        victim_bank: str,
        victim_account: str,
        initial_txn_ref: str,
        reported_amount: float,
        reported_at: int,
    ) -> ComplaintRecord:
        """Verify and register a victim's fraud complaint, returning its commitment."""
        commitment = compute_complaint_commitment(complaint_id, salt)
        record = ComplaintRecord(
            complaint_id=complaint_id,
            salt=salt,
            complaint_commitment=commitment,
            victim_bank=victim_bank,
            victim_account=victim_account,
            initial_txn_ref=initial_txn_ref,
            reported_amount=round(float(reported_amount), 2),
            reported_at=int(reported_at),
        )
        self.complaints[complaint_id] = record
        self.commitments[commitment] = record
        return record

    def is_valid_commitment(self, commitment: str) -> bool:
        """Return True iff the salted complaint commitment exists in the registry."""
        return commitment in self.commitments

    def get_by_commitment(self, commitment: str) -> Optional[ComplaintRecord]:
        """Look up metadata for a valid commitment."""
        return self.commitments.get(commitment)

"""Cryptographic primitives for HOTPURSUIT.

Uses Ed25519 for fast, deterministic digital signatures and SHA-256 / SHA3-256
for hash chaining and salted complaint commitments.

Optional post-quantum support: attempts to import ``oqs`` (liboqs-python) for
ML-DSA-65 hybrid signatures. If unavailable, falls back cleanly to Ed25519 only
and reports ``PQC: simulated (Ed25519 only)`` so the UI never overclaims.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Probe optional post-quantum ML-DSA-65 support via liboqs-python.
# Wrapped broadly so missing native liboqs shared libraries never crash startup.
_OQS_MODULE: Any = None
PQC_AVAILABLE: bool = False
PQC_ALGORITHM: str = "ML-DSA-65"
PQC_STATUS_TEXT: str = "PQC: simulated (Ed25519 only)"

try:
    import oqs as _oqs_candidate  # type: ignore

    if hasattr(_oqs_candidate, "get_enabled_sig_mechanisms"):
        if PQC_ALGORITHM in _oqs_candidate.get_enabled_sig_mechanisms():
            _OQS_MODULE = _oqs_candidate
            PQC_AVAILABLE = True
            PQC_STATUS_TEXT = "PQC: ML-DSA-65 active (hybrid Ed25519 + ML-DSA-65)"
except Exception:
    _OQS_MODULE = None
    PQC_AVAILABLE = False
    PQC_STATUS_TEXT = "PQC: simulated (Ed25519 only)"


def canonical_json(data: Any) -> bytes:
    """Serialize a Python object into deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def sha3_256_hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA3-256 digest."""
    return hashlib.sha3_256(data).hexdigest()


def compute_complaint_commitment(complaint_id: str, salt: str) -> str:
    """Compute privacy-preserving SHA3-256 commitment of complaint_id + salt."""
    payload = f"{complaint_id}:{salt}".encode("utf-8")
    return sha3_256_hex(payload)


def b64_encode(raw: bytes) -> str:
    """Encode raw bytes to URL-safe/standard base64 ASCII string."""
    return base64.b64encode(raw).decode("ascii")


def b64_decode(encoded: str) -> bytes:
    """Decode base64 ASCII string back into raw bytes."""
    return base64.b64decode(encoded.encode("ascii"))


@dataclass
class BankKeyPair:
    """Holds a bank's Ed25519 signing keypair and optional ML-DSA-65 keypair."""

    bank_id: str
    ed25519_private: Ed25519PrivateKey
    ed25519_public_b64: str
    mldsa_secret: Optional[bytes] = None
    mldsa_public_b64: Optional[str] = None

    @classmethod
    def generate(cls, bank_id: str) -> "BankKeyPair":
        """Generate a fresh keypair for a simulated bank node."""
        priv = Ed25519PrivateKey.generate()
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        mldsa_secret: Optional[bytes] = None
        mldsa_public_b64: Optional[str] = None

        if PQC_AVAILABLE and _OQS_MODULE is not None:
            try:
                with _OQS_MODULE.Signature(PQC_ALGORITHM) as signer:
                    pub = signer.generate_keypair()
                    mldsa_secret = signer.export_secret_key()
                    mldsa_public_b64 = b64_encode(pub)
            except Exception:
                mldsa_secret = None
                mldsa_public_b64 = None

        return cls(
            bank_id=bank_id,
            ed25519_private=priv,
            ed25519_public_b64=b64_encode(pub_bytes),
            mldsa_secret=mldsa_secret,
            mldsa_public_b64=mldsa_public_b64,
        )

    def public_bundle(self) -> dict[str, Optional[str]]:
        """Export only the public keys safe to publish in the Network registry."""
        return {
            "ed25519": self.ed25519_public_b64,
            "mldsa65": self.mldsa_public_b64,
        }

    def sign(self, message: bytes) -> dict[str, Optional[str]]:
        """Sign canonical message bytes using Ed25519 (and ML-DSA-65 if active)."""
        ed_sig = b64_encode(self.ed25519_private.sign(message))
        pq_sig: Optional[str] = None
        if PQC_AVAILABLE and _OQS_MODULE is not None and self.mldsa_secret is not None:
            try:
                with _OQS_MODULE.Signature(PQC_ALGORITHM, self.mldsa_secret) as signer:
                    pq_sig = b64_encode(signer.sign(message))
            except Exception:
                pq_sig = None
        return {"ed25519": ed_sig, "mldsa65": pq_sig}


def verify_signatures(
    message: bytes,
    signatures: dict[str, Optional[str]],
    public_bundle: dict[str, Optional[str]],
) -> tuple[bool, str]:
    """Verify Ed25519 (and ML-DSA-65 if active) signatures against a public bundle."""
    ed_sig_b64 = signatures.get("ed25519")
    ed_pub_b64 = public_bundle.get("ed25519")
    if not ed_sig_b64 or not ed_pub_b64:
        return False, "Missing Ed25519 signature or issuer public key"

    try:
        pub = Ed25519PublicKey.from_public_bytes(b64_decode(ed_pub_b64))
        pub.verify(b64_decode(ed_sig_b64), message)
    except (InvalidSignature, ValueError, TypeError) as exc:
        return False, f"Ed25519 signature verification failed ({type(exc).__name__})"

    if PQC_AVAILABLE and _OQS_MODULE is not None:
        pq_pub_b64 = public_bundle.get("mldsa65")
        pq_sig_b64 = signatures.get("mldsa65")
        if pq_pub_b64 and pq_sig_b64:
            try:
                with _OQS_MODULE.Signature(PQC_ALGORITHM) as verifier:
                    ok = verifier.verify(message, b64_decode(pq_sig_b64), b64_decode(pq_pub_b64))
                    if not ok:
                        return False, "ML-DSA-65 signature verification failed"
            except Exception as exc:
                return False, f"ML-DSA-65 verification error: {exc}"

    return True, "Valid Ed25519 signature" + (" + ML-DSA-65" if PQC_AVAILABLE else "")

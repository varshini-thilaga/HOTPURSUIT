"""Simulated instant-payment rail, public key registry, and capsule router.

Banks NEVER read each other's ledgers. Cross-bank communication occurs only
through settled payments, public key lookup, salted complaint commitments in
the mock I4C registry, and signed TaintCapsules verified across all 6 checks.
"""

from __future__ import annotations

from collections import deque
from typing import Any, Optional

from app.bank import BankNode
from app.capsule import (
    CheckResult,
    I4CRegistry,
    TaintCapsule,
    VerificationReport,
)
from app.crypto import sha3_256_hex, verify_signatures
from app.merkle import MerkleLog
from app.taint import TaintRule


class Network:
    """Instant-payment rail, PKI registry, I4C commitment board, and Merkle log."""

    def __init__(
        self,
        rate_limit_max: int = 5,
        rate_limit_window_sec: int = 3600,
    ) -> None:
        self.banks: dict[str, BankNode] = {}
        self.public_keys: dict[str, dict[str, Optional[str]]] = {}
        self.i4c_registry = I4CRegistry()
        self.merkle_log = MerkleLog()
        self.accepted_capsules_by_hash: dict[str, TaintCapsule] = {}
        self.verification_reports: list[dict[str, Any]] = []
        self.rate_limit_max = rate_limit_max
        self.rate_limit_window_sec = rate_limit_window_sec
        self.genesis_attempts: dict[str, list[int]] = {}
        self._counted_capsule_ids: set[str] = set()

    def register_bank(self, bank: BankNode) -> None:
        """Register a BankNode and publish only its public keys."""
        self.banks[bank.bank_id] = bank
        self.public_keys[bank.bank_id] = bank.keypair.public_bundle()

    def route_payment(
        self,
        from_bank: str,
        from_account: str,
        to_bank: str,
        to_account: str,
        amount: float,
        timestamp: int,
        txn_ref: str,
        is_exit: bool = False,
        exit_type: Optional[str] = None,
    ) -> dict[str, Any]:
        """Settle an instant payment between two accounts (cross-bank, intra-bank, or exit)."""
        sender = self.banks[from_bank]
        outflow = sender.send_transfer(
            from_account=from_account,
            to_bank=to_bank,
            to_account=to_account,
            amount=amount,
            timestamp=timestamp,
            txn_ref=txn_ref,
            is_exit=is_exit,
            exit_type=exit_type,
        )
        if not is_exit:
            receiver = self.banks[to_bank]
            receiver.receive_transfer(
                account_id=to_account,
                amount=amount,
                timestamp=timestamp,
                txn_ref=txn_ref,
            )
        return outflow.to_dict()

    def register_accepted_capsule(self, capsule: TaintCapsule) -> None:
        """Record an accepted capsule hash in the network chain index (no PII)."""
        self.accepted_capsules_by_hash[capsule.compute_hash()] = capsule

    def get_lineage_hashes(self, capsule: TaintCapsule) -> list[str]:
        """Walk parent_hash links back to genesis, returning [genesis_hash, ..., current_hash]."""
        chain: list[str] = []
        seen: set[str] = set()
        curr_hash = capsule.compute_hash()
        chain.append(curr_hash)
        seen.add(curr_hash)

        parent_h = capsule.parent_hash
        while parent_h and parent_h not in seen:
            seen.add(parent_h)
            chain.append(parent_h)
            parent_cap = self.accepted_capsules_by_hash.get(parent_h)
            parent_h = parent_cap.parent_hash if parent_cap else None

        chain.reverse()
        return chain

    def get_lineage_capsule_ids(self, capsule: TaintCapsule) -> list[str]:
        """Return ordered capsule IDs from genesis to ``capsule``."""
        ids: list[str] = [capsule.capsule_id]
        seen: set[str] = {capsule.compute_hash()}
        parent_h = capsule.parent_hash
        while parent_h and parent_h not in seen:
            seen.add(parent_h)
            parent_cap = self.accepted_capsules_by_hash.get(parent_h)
            if parent_cap is None:
                break
            ids.append(parent_cap.capsule_id)
            parent_h = parent_cap.parent_hash
        ids.reverse()
        return ids

    def _record_genesis_attempt(self, issuer_bank: str, capsule_id: str, timestamp: int) -> tuple[int, bool]:
        """Track genesis attempts in the sliding 1-hour simulated window."""
        attempts = self.genesis_attempts.setdefault(issuer_bank, [])
        if capsule_id not in self._counted_capsule_ids:
            self._counted_capsule_ids.add(capsule_id)
            attempts.append(timestamp)
        cutoff = timestamp - self.rate_limit_window_sec
        attempts[:] = [t for t in attempts if t >= cutoff]
        used = len(attempts)
        return used, used <= self.rate_limit_max

    def get_rate_limit_usage(self, bank_id: str, current_time: int) -> int:
        """Return genesis capsule count in the last simulated hour for ``bank_id``."""
        cutoff = current_time - self.rate_limit_window_sec
        attempts = [t for t in self.genesis_attempts.get(bank_id, []) if t >= cutoff]
        return len(attempts)

    def verify_capsule(
        self,
        capsule: TaintCapsule,
        receiving_bank: BankNode,
        current_time: int,
    ) -> VerificationReport:
        """Execute all 6 deterministic verification checks on an incoming capsule."""
        checks: list[CheckResult] = []
        cap_hash = capsule.compute_hash()

        # 1. Issuer signature valid against public key registry
        pub_bundle = self.public_keys.get(capsule.issuer_bank)
        if pub_bundle is None:
            sig_ok, sig_reason = False, f"Unknown issuer bank '{capsule.issuer_bank}'"
        else:
            sig_ok, sig_reason = verify_signatures(
                capsule.signable_bytes(), capsule.signatures, pub_bundle
            )
        checks.append(CheckResult("1. Issuer Signature", sig_ok, sig_reason))

        # 5 (needed for genesis authority check too): Complaint commitment in registry
        complaint_rec = self.i4c_registry.get_by_commitment(capsule.complaint_commitment)
        commitment_ok = complaint_rec is not None

        # 2. Parent hash chain valid
        if capsule.parent_hash is None:
            if not commitment_ok:
                chain_ok = False
                chain_reason = (
                    "Genesis capsule lacks a valid 1930/I4C complaint record to authorize root"
                )
            elif complaint_rec is not None and capsule.issuer_bank != complaint_rec.victim_bank:
                chain_ok = False
                chain_reason = (
                    f"Unauthorized genesis issuer: {capsule.issuer_bank} is not victim's bank "
                    f"({complaint_rec.victim_bank})"
                )
            else:
                chain_ok = True
                chain_reason = "Genesis root authorized by verified 1930/I4C complaint"
        else:
            parent = self.accepted_capsules_by_hash.get(capsule.parent_hash)
            if parent is None:
                chain_ok = False
                chain_reason = f"Unknown parent_hash {capsule.parent_hash[:12]}..."
            elif parent.target_bank != capsule.issuer_bank:
                chain_ok = False
                chain_reason = (
                    f"Broken custody chain: parent targeted {parent.target_bank}, "
                    f"but child issued by {capsule.issuer_bank}"
                )
            elif parent.complaint_commitment != capsule.complaint_commitment:
                chain_ok = False
                chain_reason = "Complaint commitment mismatch against parent capsule"
            else:
                chain_ok = True
                chain_reason = (
                    f"Valid parent_hash link -> {parent.capsule_id} ({parent.issuer_bank})"
                )
        checks.append(CheckResult("2. Parent Hash Chain", chain_ok, chain_reason))

        # 3. Not expired
        if current_time > capsule.expires_at:
            exp_ok = False
            exp_reason = (
                f"Capsule expired (expires_at={capsule.expires_at}s < current_time={current_time}s)"
            )
        elif capsule.expires_at < capsule.issued_at:
            exp_ok = False
            exp_reason = "Invalid expiry window (expires_at < issued_at)"
        else:
            remaining_h = round((capsule.expires_at - current_time) / 3600, 2)
            exp_ok = True
            exp_reason = f"Valid TTL ({remaining_h}h simulated remaining)"
        checks.append(CheckResult("3. Expiry Window", exp_ok, exp_reason))

        # 4. Nonce not seen before (replay protection)
        if capsule.nonce in receiving_bank.seen_nonces:
            nonce_ok = False
            nonce_reason = f"Replay detected: nonce '{capsule.nonce}' already consumed at {receiving_bank.bank_id}"
        else:
            nonce_ok = True
            nonce_reason = f"Fresh nonce '{capsule.nonce}'"
        checks.append(CheckResult("4. Replay / Nonce", nonce_ok, nonce_reason))

        # 5. Complaint commitment matches mock 1930 / I4C registry
        if commitment_ok:
            comp_reason = f"Commitment {capsule.complaint_commitment[:12]}... matches 1930/I4C registry"
        else:
            comp_reason = (
                f"Invalid complaint commitment {capsule.complaint_commitment[:12]}... "
                f"(not in 1930/I4C registry; attributed to {capsule.issuer_bank})"
            )
        checks.append(CheckResult("5. Complaint Commitment", commitment_ok, comp_reason))

        # 6. Issuer rate limit not exceeded (max 5 genesis capsules per simulated hour)
        if capsule.parent_hash is None:
            rate_used, rate_ok = self._record_genesis_attempt(
                capsule.issuer_bank, capsule.capsule_id, current_time
            )
            if rate_ok:
                rate_reason = f"{capsule.issuer_bank} genesis quota {rate_used}/{self.rate_limit_max} per simulated hour"
            else:
                rate_reason = (
                    f"Rate limit exceeded: {capsule.issuer_bank} sent {rate_used}/{self.rate_limit_max} "
                    f"genesis capsules in 1h"
                )
        else:
            rate_used = self.get_rate_limit_usage(capsule.issuer_bank, current_time)
            rate_ok = True
            rate_reason = f"Child capsule inherits verified genesis quota ({rate_used}/{self.rate_limit_max})"
        checks.append(CheckResult("6. Issuer Rate Limit", rate_ok, rate_reason))

        accepted = all(c.passed for c in checks)
        first_fail = next((c.reason for c in checks if not c.passed), None)

        report = VerificationReport(
            accepted=accepted,
            capsule_id=capsule.capsule_id,
            capsule_hash=cap_hash,
            issuer_bank=capsule.issuer_bank,
            target_bank=capsule.target_bank,
            target_account=capsule.target_account,
            tainted_amount=capsule.tainted_amount,
            checks=checks,
            failure_reason=first_fail,
            rate_limit_used=rate_used,
            rate_limit_max=self.rate_limit_max,
            timestamp=current_time,
        )
        self.verification_reports.append(report.to_dict())
        return report

    def propagate_from_genesis(
        self,
        genesis_capsule: TaintCapsule,
        taint_rule: TaintRule,
        start_time: int,
        per_hop_seconds: int = 1,
    ) -> dict[str, Any]:
        """Deliver a genesis capsule and propagate child capsules across banks in BFS waves.

        Returns an ordered trace of hops for deterministic visualization and auditing.
        """
        self.merkle_log.append(
            event_type="CAPSULE_ISSUED",
            actor=genesis_capsule.issuer_bank,
            summary=(
                f"{genesis_capsule.issuer_bank} issued genesis capsule {genesis_capsule.capsule_id} "
                f"-> {genesis_capsule.target_bank}/{genesis_capsule.target_account} "
                f"(INR {genesis_capsule.tainted_amount:,.2f})"
            ),
            data=genesis_capsule.to_dict(),
            timestamp=start_time,
        )

        hops: list[dict[str, Any]] = []
        queue: deque[tuple[TaintCapsule, int, int]] = deque([(genesis_capsule, 1, start_time + per_hop_seconds)])
        max_time = start_time

        while queue:
            cap, depth, hop_time = queue.popleft()
            max_time = max(max_time, hop_time)
            target_bank = self.banks.get(cap.target_bank)
            if target_bank is None:
                continue

            res = target_bank.receive_capsule(
                capsule=cap,
                network=self,
                taint_rule=taint_rule,
                current_time=hop_time,
                hop_time=hop_time,
            )

            hops.append(
                {
                    "hop_index": len(hops),
                    "depth": depth,
                    "timestamp": hop_time,
                    "capsule": cap.to_dict(),
                    "accepted": res["accepted"],
                    "verification": res["verification"],
                    "lien": res["lien"],
                    "explanation": res["explanation"],
                    "exit_leads": res["exit_leads"],
                    "cycle_detected": res["cycle_detected"],
                }
            )

            for child in res["child_capsules"]:
                queue.append((child, depth + 1, hop_time + per_hop_seconds))

        return {
            "start_time": start_time,
            "end_time": max_time,
            "duration_seconds": max(1, max_time - start_time),
            "hops": hops,
        }

    # --- Optional stretch helpers (privacy pre-check + heuristic suggestions) ---

    def private_beneficiary_precheck(self, account_id: str) -> dict[str, Any]:
        """Simplified stand-in for ECDH-PSI-cardinality.

        Hashes the account identifier with SHA3-256 and returns ONLY the count
        of banks holding an active taint lien on that hashed ID—no identities,
        no balances, and no bank names are disclosed.
        """
        hashed_id = sha3_256_hex(f"HOTPURSUIT-PSI:{account_id}".encode("utf-8"))
        flagged_count = 0
        for bank in self.banks.values():
            for acc in bank.list_accounts():
                acc_hash = sha3_256_hex(f"HOTPURSUIT-PSI:{acc.id}".encode("utf-8"))
                if acc_hash == hashed_id and acc.active_held_amount() > 0:
                    flagged_count += 1
                    break
        return {
            "query_hash": hashed_id[:16] + "...",
            "flagged_bank_count": flagged_count,
            "protocol_note": (
                "Simplified stand-in for ECDH-PSI-cardinality: returns ONLY a count "
                "from hashed identifiers without disclosing bank names or balances."
            ),
        }

    def compute_graph_suggestions(self) -> dict[str, Any]:
        """Heuristic ranking of unflagged/partially-touched accounts for human review.

        Strictly advisory: ML/heuristics ONLY suggest where humans look and
        NEVER trigger automated holds.
        """
        suggestions: list[dict[str, Any]] = []
        for bank in self.banks.values():
            for acc in bank.list_accounts():
                # Flag accounts with zero active lien that sit adjacent to tainted flows,
                # or accounts with residual unheld activity / high velocity.
                held = acc.active_held_amount()
                inflow_total = sum(l.amount for l in acc.lots if not l.source_txn.startswith("PRE_EXISTING"))
                outflow_total = sum(o.amount for o in acc.outflows)
                if held == 0 and (inflow_total > 0 or outflow_total > 0):
                    velocity_score = round(min(0.99, (outflow_total / max(1.0, inflow_total)) * 0.85), 2)
                    reason = (
                        "Pass-through mule pattern: 100% of inflow forwarded before report"
                        if outflow_total >= inflow_total and inflow_total > 0
                        else "Connected account with unheld activity"
                    )
                    suggestions.append(
                        {
                            "account_id": acc.id,
                            "owner": acc.owner,
                            "bank_id": bank.bank_id,
                            "score": velocity_score,
                            "reason": reason,
                        }
                    )
                elif acc.is_innocent and held > 0:
                    suggestions.append(
                        {
                            "account_id": acc.id,
                            "owner": acc.owner,
                            "bank_id": bank.bank_id,
                            "score": 0.42,
                            "reason": "Merchant/shopkeeper counterparty: human analyst verify invoice",
                        }
                    )
        suggestions.sort(key=lambda s: s["score"], reverse=True)
        return {
            "advisory_only": True,
            "banner": "Suggestion only, never triggers holds — ML only suggests where humans look.",
            "suggestions": suggestions[:5],
        }

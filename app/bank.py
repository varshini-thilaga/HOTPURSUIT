"""BankNode model with private ledger, lots, and Temenos-style core-banking APIs.

Banks NEVER read each other's ledgers. All cross-bank coordination passes
through signed TaintCapsules over the simulated instant-payment Network.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any, Optional
import uuid

from app.capsule import DEFAULT_CAPSULE_TTL_SECONDS, TaintCapsule
from app.crypto import BankKeyPair
from app.taint import (
    Lot,
    OutflowRecord,
    TaintExplanation,
    TaintRule,
    compute_account_taint,
)

if TYPE_CHECKING:
    from app.network import Network


@dataclass
class Lien:
    """Time-boxed proportional hold placed on tainted funds inside an account."""

    lien_id: str
    account_id: str
    bank_id: str
    amount: float
    reason: str
    capsule_id: str
    created_at: int
    expires_at: int
    confirmed: bool = False
    active: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ExitLead:
    """Actionable law-enforcement lead recorded when tainted funds hit an exit point."""

    lead_id: str
    bank_id: str
    from_account: str
    exit_target: str
    exit_type: str
    txn_ref: str
    tainted_amount: float
    timestamp: int
    capsule_id: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Account:
    """Customer account stored inside a single BankNode's private ledger."""

    id: str
    owner: str
    bank_id: str
    balance: float = 0.0
    is_innocent: bool = False
    lots: list[Lot] = field(default_factory=list)
    outflows: list[OutflowRecord] = field(default_factory=list)
    liens: list[Lien] = field(default_factory=list)
    explanations: list[TaintExplanation] = field(default_factory=list)

    def active_held_amount(self) -> float:
        """Total currently active lien amount on this account."""
        return round(sum(l.amount for l in self.liens if l.active), 2)

    def free_balance(self) -> float:
        """Balance remaining freely spendable (never frozen unless tainted)."""
        return round(max(0.0, self.balance - self.active_held_amount()), 2)

    def to_dict(self) -> dict[str, Any]:
        held = self.active_held_amount()
        return {
            "id": self.id,
            "owner": self.owner,
            "bank_id": self.bank_id,
            "balance": round(float(self.balance), 2),
            "held_amount": held,
            "free_balance": self.free_balance(),
            "is_innocent": self.is_innocent,
            "lots": [l.to_dict() for l in self.lots],
            "outflows": [o.to_dict() for o in self.outflows],
            "liens": [l.to_dict() for l in self.liens],
            "explanations": [e.to_dict() for e in self.explanations],
        }


class BankNode:
    """Simulated bank with its own signing keys, private ledger, and core-banking API."""

    def __init__(self, bank_id: str, name: str, color: str) -> None:
        self.bank_id = bank_id
        self.name = name
        self.color = color
        self.keypair = BankKeyPair.generate(bank_id)
        self._accounts: dict[str, Account] = {}
        self.seen_nonces: set[str] = set()
        self.accepted_capsules: dict[str, TaintCapsule] = {}
        self.exit_leads: list[ExitLead] = []
        self._seq_counter: int = 0
        # Maps (account_id, complaint_commitment) -> set of capsule hashes processed/emitted
        self._lineage_seen: dict[tuple[str, str], set[str]] = {}

    def _next_seq(self) -> int:
        self._seq_counter += 1
        return self._seq_counter

    # --- Core-banking mock endpoints (Temenos-style) ---

    def create_account(
        self,
        account_id: str,
        owner: str,
        initial_balance: float = 0.0,
        timestamp: int = -3600,
        is_innocent: bool = False,
    ) -> Account:
        """Open an account on this bank's ledger with optional pre-existing clean balance."""
        acc = Account(
            id=account_id,
            owner=owner,
            bank_id=self.bank_id,
            balance=round(float(initial_balance), 2),
            is_innocent=is_innocent,
        )
        if initial_balance > 0:
            acc.lots.append(
                Lot(
                    lot_id=f"LOT-{account_id}-0",
                    amount=round(float(initial_balance), 2),
                    tainted_amount=0.0,
                    timestamp=int(timestamp),
                    source_txn=f"PRE_EXISTING_{account_id}",
                    seq=self._next_seq(),
                )
            )
        self._accounts[account_id] = acc
        return acc

    def get_account(self, account_id: str) -> Account:
        """Fetch an account from this bank's own private ledger."""
        if account_id not in self._accounts:
            raise KeyError(f"Account '{account_id}' not found at {self.bank_id}")
        return self._accounts[account_id]

    def list_accounts(self) -> list[Account]:
        """Return all accounts held at this bank."""
        return list(self._accounts.values())

    def get_outflows(self, account_id: str) -> list[OutflowRecord]:
        """Mock core-banking endpoint: GET /accounts/{id}/outflows."""
        return list(self.get_account(account_id).outflows)

    def place_lien(
        self,
        account_id: str,
        amount: float,
        reason: str,
        capsule_id: str = "MANUAL",
        created_at: int = 0,
        expires_at: int = DEFAULT_CAPSULE_TTL_SECONDS,
    ) -> Optional[Lien]:
        """Mock core-banking endpoint: POST /accounts/{id}/liens.

        Places a time-boxed lien capped strictly at the account's current balance
        minus any existing active liens (never over-freezes).
        """
        acc = self.get_account(account_id)
        # Replace/refresh an existing active lien from the same capsule if re-evaluated,
        # or place a new lien capped at available unheld balance.
        existing_for_capsule = next(
            (l for l in acc.liens if l.active and l.capsule_id == capsule_id), None
        )
        if existing_for_capsule is not None:
            existing_for_capsule.amount = round(min(float(amount), acc.balance), 2)
            existing_for_capsule.reason = reason
            return existing_for_capsule

        available_to_hold = acc.free_balance()
        hold_amt = round(min(float(amount), available_to_hold), 2)
        if hold_amt <= 0:
            return None

        lien = Lien(
            lien_id=f"LIEN-{uuid.uuid4().hex[:8].upper()}",
            account_id=account_id,
            bank_id=self.bank_id,
            amount=hold_amt,
            reason=reason,
            capsule_id=capsule_id,
            created_at=int(created_at),
            expires_at=int(expires_at),
        )
        acc.liens.append(lien)
        return lien

    def release_lien(self, account_id: str, lien_id: str, reason: str = "released") -> bool:
        """Mock core-banking endpoint: DELETE /accounts/{id}/liens/{lien_id}."""
        acc = self.get_account(account_id)
        for lien in acc.liens:
            if lien.lien_id == lien_id and lien.active:
                lien.active = False
                lien.reason = f"{lien.reason} ({reason})"
                return True
        return False

    def confirm_lien(self, account_id: str, lien_id: str) -> bool:
        """Mark a time-boxed lien as court/LEA confirmed so it does not auto-expire."""
        acc = self.get_account(account_id)
        for lien in acc.liens:
            if lien.lien_id == lien_id and lien.active:
                lien.confirmed = True
                return True
        return False

    def expire_liens(self, current_time: int) -> list[Lien]:
        """Auto-expire unconfirmed liens whose capsule expiry has passed."""
        expired: list[Lien] = []
        for acc in self._accounts.values():
            for lien in acc.liens:
                if lien.active and not lien.confirmed and current_time > lien.expires_at:
                    lien.active = False
                    expired.append(lien)
        return expired

    def receive_transfer(
        self,
        account_id: str,
        amount: float,
        timestamp: int,
        txn_ref: str,
    ) -> Lot:
        """Settle an incoming credit onto the private ledger as a new Lot."""
        acc = self.get_account(account_id)
        amt = round(float(amount), 2)
        acc.balance = round(acc.balance + amt, 2)
        lot = Lot(
            lot_id=f"LOT-{account_id}-{len(acc.lots)}",
            amount=amt,
            tainted_amount=0.0,
            timestamp=int(timestamp),
            source_txn=txn_ref,
            seq=self._next_seq(),
        )
        acc.lots.append(lot)
        return lot

    def send_transfer(
        self,
        from_account: str,
        to_bank: str,
        to_account: str,
        amount: float,
        timestamp: int,
        txn_ref: str,
        is_exit: bool = False,
        exit_type: Optional[str] = None,
    ) -> OutflowRecord:
        """Debit an outgoing transfer if free (unheld) balance suffices."""
        acc = self.get_account(from_account)
        amt = round(float(amount), 2)
        if acc.free_balance() + 1e-6 < amt:
            raise ValueError(
                f"Insufficient free balance on {from_account}: free={acc.free_balance()}, requested={amt}"
            )
        acc.balance = round(acc.balance - amt, 2)
        rec = OutflowRecord(
            txn_id=txn_ref,
            from_bank=self.bank_id,
            from_account=from_account,
            to_bank=to_bank,
            to_account=to_account,
            amount=amt,
            timestamp=int(timestamp),
            is_exit=is_exit,
            exit_type=exit_type,
            seq=self._next_seq(),
        )
        acc.outflows.append(rec)
        return rec

    # --- Taint Capsule protocol ---

    def issue_genesis_capsule(
        self,
        complaint_commitment: str,
        target_bank: str,
        target_account: str,
        txn_ref: str,
        tainted_amount: float,
        issued_at: int,
        ttl_seconds: int = DEFAULT_CAPSULE_TTL_SECONDS,
    ) -> TaintCapsule:
        """Issue and sign a root (genesis) TaintCapsule after complaint verification."""
        return TaintCapsule.create_signed(
            keypair=self.keypair,
            parent_hash=None,
            complaint_commitment=complaint_commitment,
            issuer_bank=self.bank_id,
            target_bank=target_bank,
            target_account=target_account,
            txn_ref=txn_ref,
            tainted_amount=tainted_amount,
            issued_at=issued_at,
            ttl_seconds=ttl_seconds,
        )

    def receive_capsule(
        self,
        capsule: TaintCapsule,
        network: "Network",
        taint_rule: TaintRule,
        current_time: int,
        hop_time: Optional[int] = None,
    ) -> dict[str, Any]:
        """Verify an incoming TaintCapsule, apply taint rules, place lien, and emit child capsules."""
        event_time = int(hop_time if hop_time is not None else current_time)
        report = network.verify_capsule(capsule, self, current_time=event_time)

        if not report.accepted:
            network.merkle_log.append(
                event_type="CAPSULE_REJECTED",
                actor=self.bank_id,
                summary=(
                    f"{self.bank_id} REJECTED capsule {capsule.capsule_id} "
                    f"from {capsule.issuer_bank}: {report.failure_reason}"
                ),
                data={
                    "capsule_id": capsule.capsule_id,
                    "issuer_bank": capsule.issuer_bank,
                    "target_bank": capsule.target_bank,
                    "target_account": capsule.target_account,
                    "tainted_amount": capsule.tainted_amount,
                    "failure_reason": report.failure_reason,
                    "rate_limit": f"{report.rate_limit_used}/{report.rate_limit_max}",
                    "checks": [c.to_dict() for c in report.checks],
                },
                timestamp=event_time,
            )
            return {
                "accepted": False,
                "verification": report.to_dict(),
                "child_capsules": [],
                "lien": None,
                "explanation": None,
                "exit_leads": [],
                "cycle_detected": False,
            }

        # Mark nonce consumed & register accepted capsule hash
        self.seen_nonces.add(capsule.nonce)
        cap_hash = capsule.compute_hash()
        self.accepted_capsules[cap_hash] = capsule
        network.register_accepted_capsule(capsule)

        network.merkle_log.append(
            event_type="CAPSULE_VERIFIED",
            actor=self.bank_id,
            summary=(
                f"{self.bank_id} verified capsule {capsule.capsule_id} "
                f"for {capsule.target_account} (INR {capsule.tainted_amount:,.2f})"
            ),
            data={
                "capsule_id": capsule.capsule_id,
                "capsule_hash": cap_hash,
                "issuer_bank": capsule.issuer_bank,
                "target_bank": capsule.target_bank,
                "target_account": capsule.target_account,
                "tainted_amount": capsule.tainted_amount,
                "txn_ref": capsule.txn_ref,
            },
            timestamp=event_time,
        )

        # Cycle detection through parent_hash ancestry
        lineage = network.get_lineage_hashes(capsule)
        key = (capsule.target_account, capsule.complaint_commitment)
        seen_for_acct = self._lineage_seen.setdefault(key, set())
        if any(anc in seen_for_acct for anc in lineage[:-1]):
            network.merkle_log.append(
                event_type="CYCLE_DETECTED",
                actor=self.bank_id,
                summary=(
                    f"{self.bank_id} halted cycle on {capsule.target_account} "
                    f"(parent_hash chain revisited prior capsule)"
                ),
                data={
                    "capsule_id": capsule.capsule_id,
                    "target_account": capsule.target_account,
                    "lineage": lineage,
                },
                timestamp=event_time,
            )
            return {
                "accepted": True,
                "verification": report.to_dict(),
                "child_capsules": [],
                "lien": None,
                "explanation": None,
                "exit_leads": [],
                "cycle_detected": True,
            }
        seen_for_acct.add(cap_hash)

        # (a) Credit taint onto the matching inflow lot
        acc = self.get_account(capsule.target_account)
        matched_lot = next((l for l in acc.lots if l.source_txn == capsule.txn_ref), None)
        if matched_lot is not None:
            matched_lot.tainted_amount = round(
                min(matched_lot.amount, matched_lot.tainted_amount + capsule.tainted_amount),
                2,
            )
        else:
            # Fallback if capsule arrived for a lot without matching txn_ref
            if acc.lots:
                acc.lots[-1].tainted_amount = round(
                    min(acc.lots[-1].amount, acc.lots[-1].tainted_amount + capsule.tainted_amount),
                    2,
                )

        # (b) Recompute deterministic taint across all outflows in the window
        capsule_chain = network.get_lineage_capsule_ids(capsule)
        held_amt, outflow_breakdown, explanation = compute_account_taint(
            account_id=acc.id,
            bank_id=self.bank_id,
            lots=acc.lots,
            outflows=acc.outflows,
            rule=taint_rule,
            capsule_id=capsule.capsule_id,
            capsule_chain=capsule_chain,
            window_end=capsule.expires_at,
        )
        acc.explanations.append(explanation)

        # (c) Place proportional, time-boxed lien ONLY on remaining tainted amount
        lien = None
        if held_amt > 0:
            lien = self.place_lien(
                account_id=acc.id,
                amount=held_amt,
                reason=f"HOTPURSUIT {taint_rule.value} taint hold ({capsule.capsule_id})",
                capsule_id=capsule.capsule_id,
                created_at=event_time,
                expires_at=capsule.expires_at,
            )
            if lien is not None:
                network.merkle_log.append(
                    event_type="HOLD_PLACED",
                    actor=self.bank_id,
                    summary=(
                        f"{self.bank_id} placed {taint_rule.value} lien of "
                        f"INR {lien.amount:,.2f} on {acc.id} "
                        f"(free clean balance: INR {acc.free_balance():,.2f})"
                    ),
                    data={
                        "lien_id": lien.lien_id,
                        "account_id": acc.id,
                        "tainted_amount": lien.amount,
                        "free_balance": acc.free_balance(),
                        "rule": taint_rule.value,
                        "capsule_id": capsule.capsule_id,
                        "expires_at": lien.expires_at,
                    },
                    timestamp=event_time,
                )

        # (d) Issue child capsules for downstream outflows, or (e) record exit leads
        child_capsules: list[TaintCapsule] = []
        new_exit_leads: list[ExitLead] = []

        for out in outflow_breakdown:
            out_taint = round(float(out["tainted_amount"]), 2)
            if out_taint <= 0:
                continue

            if out["is_exit"]:
                lead = ExitLead(
                    lead_id=f"LEAD-{uuid.uuid4().hex[:8].upper()}",
                    bank_id=self.bank_id,
                    from_account=acc.id,
                    exit_target=out["to_account"],
                    exit_type=out["exit_type"] or "EXTERNAL_EXIT",
                    txn_ref=out["txn_id"],
                    tainted_amount=out_taint,
                    timestamp=out["timestamp"],
                    capsule_id=capsule.capsule_id,
                )
                self.exit_leads.append(lead)
                new_exit_leads.append(lead)
                network.merkle_log.append(
                    event_type="EXIT_LEAD",
                    actor=self.bank_id,
                    summary=(
                        f"{self.bank_id} flagged EXIT LEAD at {lead.exit_target} "
                        f"({lead.exit_type}): INR {lead.tainted_amount:,.2f} tainted"
                    ),
                    data=lead.to_dict(),
                    timestamp=event_time,
                )
            else:
                child = TaintCapsule.create_signed(
                    keypair=self.keypair,
                    parent_hash=cap_hash,
                    complaint_commitment=capsule.complaint_commitment,
                    issuer_bank=self.bank_id,
                    target_bank=out["to_bank"],
                    target_account=out["to_account"],
                    txn_ref=out["txn_id"],
                    tainted_amount=out_taint,
                    issued_at=event_time,
                    ttl_seconds=max(1, capsule.expires_at - event_time),
                )
                child_capsules.append(child)
                network.merkle_log.append(
                    event_type="CAPSULE_ISSUED",
                    actor=self.bank_id,
                    summary=(
                        f"{self.bank_id} issued child capsule {child.capsule_id} -> "
                        f"{child.target_bank}/{child.target_account} (INR {child.tainted_amount:,.2f})"
                    ),
                    data={
                        "capsule_id": child.capsule_id,
                        "parent_hash": cap_hash,
                        "issuer_bank": child.issuer_bank,
                        "target_bank": child.target_bank,
                        "target_account": child.target_account,
                        "tainted_amount": child.tainted_amount,
                        "txn_ref": child.txn_ref,
                    },
                    timestamp=event_time,
                )

        return {
            "accepted": True,
            "verification": report.to_dict(),
            "child_capsules": child_capsules,
            "lien": lien.to_dict() if lien else None,
            "explanation": explanation.to_dict(),
            "exit_leads": [l.to_dict() for l in new_exit_leads],
            "cycle_detected": False,
        }

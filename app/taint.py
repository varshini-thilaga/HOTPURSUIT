"""Deterministic taint propagation engine (HAIRCUT & FIFO modes).

Uses fixed-point Decimal arithmetic (2 decimal places / paise precision) with
remainder-preserving lot updates so conservation of tainted funds holds
identically: ``held + forwarded + exited == tainted_in``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from decimal import Decimal, ROUND_HALF_UP
from enum import Enum
from typing import Any, Optional

PENNY = Decimal("0.01")


def to_dec(val: float | int | Decimal | str) -> Decimal:
    """Convert numeric value to quantized 2-decimal Decimal."""
    return Decimal(str(val)).quantize(PENNY, rounding=ROUND_HALF_UP)


def q2(val: Decimal) -> Decimal:
    """Quantize a Decimal to 2 decimal places."""
    return val.quantize(PENNY, rounding=ROUND_HALF_UP)


class TaintRule(str, Enum):
    """Supported deterministic taint attribution rules."""

    HAIRCUT = "HAIRCUT"
    FIFO = "FIFO"


@dataclass
class Lot:
    """An individual inflow lot inside a bank account."""

    lot_id: str
    amount: float
    tainted_amount: float
    timestamp: int
    source_txn: str
    seq: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "lot_id": self.lot_id,
            "amount": round(float(self.amount), 2),
            "tainted_amount": round(float(self.tainted_amount), 2),
            "timestamp": int(self.timestamp),
            "source_txn": self.source_txn,
        }


@dataclass
class OutflowRecord:
    """A settled outflow recorded on a bank account."""

    txn_id: str
    from_bank: str
    from_account: str
    to_bank: str
    to_account: str
    amount: float
    timestamp: int
    is_exit: bool = False
    exit_type: Optional[str] = None
    seq: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class _WorkingLot:
    lot_id: str
    timestamp: int
    source_txn: str
    seq: int
    orig_amount: Decimal
    rem_amount: Decimal
    orig_tainted: Decimal
    rem_tainted: Decimal


@dataclass
class TaintExplanation:
    """Audit-ready deterministic explanation produced for every hold."""

    rule: str
    account_id: str
    bank_id: str
    capsule_id: str
    capsule_chain: list[str]
    inputs: dict[str, Any]
    formula: str
    tainted_in: float
    held_amount: float
    forwarded_taint: float
    exited_taint: float
    untainted_free: float
    outflows_breakdown: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _reduce_lots_proportionally(
    active_lots: list[_WorkingLot],
    total_to_deduct: Decimal,
    taint_to_deduct: Decimal,
    total_bal: Decimal,
    tainted_bal: Decimal,
) -> None:
    """Proportionally shrink each active lot's amount and taint without rounding drift."""
    if not active_lots or total_bal <= 0:
        return

    if total_to_deduct > 0:
        deducted_sum = Decimal("0.00")
        amt_deltas: list[Decimal] = []
        for lot in active_lots:
            d = min(lot.rem_amount, q2(lot.rem_amount * total_to_deduct / total_bal))
            amt_deltas.append(d)
            deducted_sum += d
        residual = total_to_deduct - deducted_sum
        if residual != 0:
            # Assign rounding residual to the lot with largest remaining amount
            best_idx = max(range(len(active_lots)), key=lambda i: active_lots[i].rem_amount)
            amt_deltas[best_idx] = max(Decimal("0.00"), amt_deltas[best_idx] + residual)
        for lot, d in zip(active_lots, amt_deltas):
            lot.rem_amount -= d

    if taint_to_deduct > 0 and tainted_bal > 0:
        taint_sum = Decimal("0.00")
        t_deltas: list[Decimal] = []
        for lot in active_lots:
            dt = min(lot.rem_tainted, q2(lot.rem_tainted * taint_to_deduct / tainted_bal))
            t_deltas.append(dt)
            taint_sum += dt
        t_residual = taint_to_deduct - taint_sum
        if t_residual != 0:
            best_idx = max(range(len(active_lots)), key=lambda i: active_lots[i].rem_tainted)
            t_deltas[best_idx] = min(
                active_lots[best_idx].rem_tainted,
                max(Decimal("0.00"), t_deltas[best_idx] + t_residual),
            )
        for lot, dt in zip(active_lots, t_deltas):
            lot.rem_tainted -= dt


def compute_account_taint(
    account_id: str,
    bank_id: str,
    lots: list[Lot],
    outflows: list[OutflowRecord],
    rule: TaintRule,
    capsule_id: str,
    capsule_chain: list[str],
    window_end: Optional[int] = None,
) -> tuple[float, list[dict[str, Any]], TaintExplanation]:
    """Deterministically replay an account's lots and outflows to compute:

    1. Remaining tainted balance still sitting in the account (to hold via lien).
    2. Exact tainted amount attributable to each subsequent outflow.
    3. A full human-readable TaintExplanation record with numbers and formula.
    """
    sorted_lots = sorted(lots, key=lambda l: (l.timestamp, l.seq))
    filtered_outflows = [
        o for o in outflows if window_end is None or o.timestamp <= window_end
    ]
    sorted_outflows = sorted(filtered_outflows, key=lambda o: (o.timestamp, o.seq))

    lot_idx = 0
    active: list[_WorkingLot] = []
    outflow_results: list[dict[str, Any]] = []
    formula_steps: list[str] = []

    forwarded_total = Decimal("0.00")
    exited_total = Decimal("0.00")

    def activate_up_to(ts: int) -> None:
        nonlocal lot_idx
        while lot_idx < len(sorted_lots) and sorted_lots[lot_idx].timestamp <= ts:
            src = sorted_lots[lot_idx]
            amt = to_dec(src.amount)
            taint = min(amt, to_dec(src.tainted_amount))
            active.append(
                _WorkingLot(
                    lot_id=src.lot_id,
                    timestamp=src.timestamp,
                    source_txn=src.source_txn,
                    seq=src.seq,
                    orig_amount=amt,
                    rem_amount=amt,
                    orig_tainted=taint,
                    rem_tainted=taint,
                )
            )
            lot_idx += 1

    for out in sorted_outflows:
        activate_up_to(out.timestamp)
        out_amt = to_dec(out.amount)
        total_bal = sum((l.rem_amount for l in active), Decimal("0.00"))
        tainted_bal = sum((l.rem_tainted for l in active), Decimal("0.00"))

        if rule == TaintRule.HAIRCUT:
            if total_bal <= 0 or tainted_bal <= 0 or out_amt <= 0:
                out_taint = Decimal("0.00")
            else:
                out_taint = min(tainted_bal, q2(out_amt * tainted_bal / total_bal))
                formula_steps.append(
                    f"t={out.timestamp}s {out.txn_id} ({out.to_account}): "
                    f"{out_amt} * ({tainted_bal}/{total_bal}) = {out_taint}"
                )
            _reduce_lots_proportionally(active, min(out_amt, total_bal), out_taint, total_bal, tainted_bal)
        else:  # FIFO
            need = min(out_amt, total_bal)
            out_taint = Decimal("0.00")
            consumed_desc: list[str] = []
            for lot in active:
                if need <= 0:
                    break
                if lot.rem_amount <= 0:
                    continue
                take = min(need, lot.rem_amount)
                if take == lot.rem_amount:
                    take_taint = lot.rem_tainted
                else:
                    take_taint = min(lot.rem_tainted, q2(lot.rem_tainted * take / lot.rem_amount))
                lot.rem_amount -= take
                lot.rem_tainted -= take_taint
                need -= take
                out_taint += take_taint
                consumed_desc.append(f"{take} from {lot.lot_id} (taint={take_taint})")
            if out_taint > 0 or consumed_desc:
                formula_steps.append(
                    f"t={out.timestamp}s {out.txn_id} ({out.to_account}): "
                    f"FIFO[{' + '.join(consumed_desc)}] = {out_taint}"
                )

        if out.is_exit:
            exited_total += out_taint
        else:
            forwarded_total += out_taint

        outflow_results.append(
            {
                "txn_id": out.txn_id,
                "from_bank": out.from_bank,
                "from_account": out.from_account,
                "to_bank": out.to_bank,
                "to_account": out.to_account,
                "amount": float(out_amt),
                "tainted_amount": float(out_taint),
                "untainted_amount": float(out_amt - out_taint),
                "timestamp": out.timestamp,
                "is_exit": out.is_exit,
                "exit_type": out.exit_type,
            }
        )

    # Activate any remaining lots after the last outflow
    while lot_idx < len(sorted_lots):
        src = sorted_lots[lot_idx]
        amt = to_dec(src.amount)
        taint = min(amt, to_dec(src.tainted_amount))
        active.append(
            _WorkingLot(
                lot_id=src.lot_id,
                timestamp=src.timestamp,
                source_txn=src.source_txn,
                seq=src.seq,
                orig_amount=amt,
                rem_amount=amt,
                orig_tainted=taint,
                rem_tainted=taint,
            )
        )
        lot_idx += 1

    remaining_bal = sum((l.rem_amount for l in active), Decimal("0.00"))
    remaining_taint = sum((l.rem_tainted for l in active), Decimal("0.00"))
    untainted_free = max(Decimal("0.00"), remaining_bal - remaining_taint)
    tainted_in_total = sum((min(to_dec(l.amount), to_dec(l.tainted_amount)) for l in sorted_lots), Decimal("0.00"))
    gross_in_total = sum((to_dec(l.amount) for l in sorted_lots), Decimal("0.00"))

    if rule == TaintRule.HAIRCUT:
        if formula_steps:
            formula_summary = (
                "HAIRCUT: outflow_taint = outflow * (tainted_bal / total_bal); "
                + "; ".join(formula_steps)
                + f"; held = {remaining_taint} (free clean = {untainted_free})"
            )
        else:
            ratio_pct = (
                q2(tainted_in_total * Decimal("100") / gross_in_total)
                if gross_in_total > 0
                else Decimal("0.00")
            )
            formula_summary = (
                f"HAIRCUT: no outflows; remaining tainted = {tainted_in_total} / {gross_in_total} "
                f"({ratio_pct}% tainted), free clean = {untainted_free}"
            )
    else:
        if formula_steps:
            formula_summary = (
                "FIFO: oldest lots consumed first; "
                + "; ".join(formula_steps)
                + f"; held = {remaining_taint} (free clean = {untainted_free})"
            )
        else:
            formula_summary = (
                f"FIFO: no outflows; held tainted = {remaining_taint}, free clean = {untainted_free}"
            )

    explanation = TaintExplanation(
        rule=rule.value,
        account_id=account_id,
        bank_id=bank_id,
        capsule_id=capsule_id,
        capsule_chain=list(capsule_chain),
        inputs={
            "initial_lots": [l.to_dict() for l in sorted_lots],
            "gross_inflows": float(gross_in_total),
            "tainted_inflows": float(tainted_in_total),
            "remaining_balance": float(remaining_bal),
        },
        formula=formula_summary,
        tainted_in=float(tainted_in_total),
        held_amount=float(remaining_taint),
        forwarded_taint=float(forwarded_total),
        exited_taint=float(exited_total),
        untainted_free=float(untainted_free),
        outflows_breakdown=outflow_results,
    )

    return float(remaining_taint), outflow_results, explanation

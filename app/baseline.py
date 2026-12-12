"""Honest comparison baseline: Manual inter-bank relay vs HOTPURSUIT.

Both strategies run on the exact same scenario and deterministic taint engine.
The manual baseline models legacy portal/email freeze requests with a
configurable per-hop human delay (default: 60 simulated minutes per hop +
12-minute intake, totaling 4h 12m across 4 relay stages), during which
post-layering mule cashout attempts can execute before the freeze arrives.
Manual legacy freezes also lock the *entire account balance* rather than only
the tainted share.
"""

from __future__ import annotations

from typing import Any

from app.scenario import build_network_for_scenario, execute_scam_transactions
from app.taint import TaintRule, compute_account_taint


def format_sim_duration(seconds: int) -> str:
    """Format simulated seconds into human-readable duration (e.g. '4h 12m' or '3s')."""
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds}s"
    minutes, rem_s = divmod(seconds, 60)
    hours, rem_m = divmod(minutes, 60)
    if hours > 0:
        return f"{hours}h {rem_m}m" if rem_s == 0 else f"{hours}h {rem_m}m {rem_s}s"
    return f"{rem_m}m" if rem_s == 0 else f"{rem_m}m {rem_s}s"


def run_manual_baseline(
    scenario_id: str = "digital_arrest",
    taint_rule: TaintRule = TaintRule.HAIRCUT,
    per_hop_delay_minutes: int = 60,
    intake_delay_minutes: int = 12,
) -> dict[str, Any]:
    """Simulate the legacy manual freeze relay on ``scenario_id`` using the same taint engine."""
    network, scenario = build_network_for_scenario(scenario_id)
    execute_scam_transactions(network, scenario)

    report_cfg = scenario["report"]
    reported_at = int(report_cfg["reported_at"])
    stolen_total = float(report_cfg["stolen_amount"])

    intake_sec = int(intake_delay_minutes) * 60
    hop_sec = int(per_hop_delay_minutes) * 60

    # Determine hop depth of every account via BFS on the settled scenario transactions
    # (simulating manual subpoena/email tracing one bank hop at a time).
    adj: dict[str, list[dict[str, Any]]] = {}
    for txn in scenario["transactions"]:
        if not txn.get("is_exit", False):
            adj.setdefault(txn["from_account"], []).append(txn)

    # Start tracing from the initial mule account M1 (depth 1)
    account_depth: dict[str, tuple[int, str, str]] = {}  # acc -> (depth, bank, incoming_txn_ref)
    queue: list[tuple[str, int, str, str]] = [
        (report_cfg["target_account"], 1, report_cfg["target_bank"], report_cfg["initial_txn_ref"])
    ]
    while queue:
        acc_id, depth, bank_id, txn_ref = queue.pop(0)
        if acc_id in account_depth:
            continue
        account_depth[acc_id] = (depth, bank_id, txn_ref)
        for edge in adj.get(acc_id, []):
            queue.append((edge["to_account"], depth + 1, edge["to_bank"], edge["txn_id"]))

    max_depth = max((d for d, _, _ in account_depth.values()), default=1)
    # 4 relay stages with 60m/hop + 12m intake = 4h 12m when defaults are used
    total_stages = max_depth + 1
    total_manual_duration = intake_sec + total_stages * hop_sec

    # Schedule post-layering mule cashouts and manual freeze arrivals chronologically
    cashouts = sorted(scenario.get("post_report_cashouts", []), key=lambda c: c["timestamp"])
    freeze_events = sorted(
        [
            {
                "account_id": acc_id,
                "bank_id": bank_id,
                "depth": depth,
                "txn_ref": txn_ref,
                "timestamp": reported_at + intake_sec + depth * hop_sec,
            }
            for acc_id, (depth, bank_id, txn_ref) in account_depth.items()
        ],
        key=lambda e: (e["timestamp"], e["depth"]),
    )

    # Credit initial taint on M1's lot so the deterministic engine evaluates all hops cleanly
    m1_bank = network.banks[report_cfg["target_bank"]]
    m1_acc = m1_bank.get_account(report_cfg["target_account"])
    for lot in m1_acc.lots:
        if lot.source_txn == report_cfg["initial_txn_ref"]:
            lot.tainted_amount = min(lot.amount, stolen_total)

    # Propagate taint map across accounts (before sweeps) to track true stolen attribution
    tainted_by_account: dict[str, float] = {report_cfg["target_account"]: stolen_total}
    for depth_level in range(1, max_depth + 1):
        for acc_id, (d, bank_id, _) in account_depth.items():
            if d != depth_level:
                continue
            bank = network.banks[bank_id]
            acc = bank.get_account(acc_id)
            _, breakdown, _ = compute_account_taint(
                account_id=acc.id,
                bank_id=bank_id,
                lots=acc.lots,
                outflows=acc.outflows,
                rule=taint_rule,
                capsule_id="MANUAL-TRACE",
                capsule_chain=["MANUAL"],
            )
            for out in breakdown:
                if not out["is_exit"] and out["tainted_amount"] > 0:
                    dest_bank = network.banks[out["to_bank"]]
                    dest_acc = dest_bank.get_account(out["to_account"])
                    for lot in dest_acc.lots:
                        if lot.source_txn == out["txn_id"]:
                            lot.tainted_amount = round(
                                min(lot.amount, lot.tainted_amount + out["tainted_amount"]), 2
                            )
                    tainted_by_account[dest_acc.id] = round(
                        tainted_by_account.get(dest_acc.id, 0.0) + out["tainted_amount"], 2
                    )

    # Interleave cashouts and manual freeze arrivals in chronological order
    frozen_accounts: set[str] = set()
    drained_cashouts: list[dict[str, Any]] = []
    blocked_cashouts: list[dict[str, Any]] = []

    timeline: list[tuple[int, int, str, dict[str, Any]]] = []
    for c in cashouts:
        timeline.append((int(c["timestamp"]), 0, "cashout", c))
    for f in freeze_events:
        timeline.append((int(f["timestamp"]), 1, "freeze", f))
    timeline.sort(key=lambda item: (item[0], item[1]))

    manual_stolen_held = 0.0
    manual_innocent_held = 0.0
    manual_total_frozen = 0.0
    freeze_details: list[dict[str, Any]] = []

    for ts, _, kind, payload in timeline:
        if kind == "cashout":
            acc_id = payload["from_account"]
            bank = network.banks[payload["from_bank"]]
            acc = bank.get_account(acc_id)
            if acc_id in frozen_accounts or acc.free_balance() < payload["amount"]:
                blocked_cashouts.append(payload)
            else:
                network.route_payment(
                    from_bank=payload["from_bank"],
                    from_account=acc_id,
                    to_bank="EXIT",
                    to_account=payload["to_account"],
                    amount=payload["amount"],
                    timestamp=ts,
                    txn_ref=payload["txn_id"],
                    is_exit=True,
                    exit_type=payload.get("exit_type", "ATM_CASHOUT"),
                )
                drained_cashouts.append(payload)
        else:
            acc_id = payload["account_id"]
            bank = network.banks[payload["bank_id"]]
            acc = bank.get_account(acc_id)
            frozen_accounts.add(acc_id)
            rem_taint, _, _ = compute_account_taint(
                account_id=acc.id,
                bank_id=bank.bank_id,
                lots=acc.lots,
                outflows=acc.outflows,
                rule=taint_rule,
                capsule_id="MANUAL-BASELINE",
                capsule_chain=["MANUAL"],
            )
            # Legacy manual baseline places a blanket "freeze whole account" hold
            whole_bal = round(acc.balance, 2)
            if whole_bal > 0:
                bank.place_lien(
                    account_id=acc.id,
                    amount=whole_bal,
                    reason="Manual legacy blanket account freeze",
                    capsule_id="MANUAL",
                    created_at=ts,
                    expires_at=ts + 86400,
                )
            innocent_part = round(max(0.0, whole_bal - rem_taint), 2)
            manual_stolen_held = round(manual_stolen_held + rem_taint, 2)
            manual_innocent_held = round(manual_innocent_held + innocent_part, 2)
            manual_total_frozen = round(manual_total_frozen + whole_bal, 2)
            freeze_details.append(
                {
                    "account_id": acc.id,
                    "bank_id": bank.bank_id,
                    "depth": payload["depth"],
                    "arrived_at": ts,
                    "arrived_label": format_sim_duration(ts - reported_at),
                    "stolen_held": rem_taint,
                    "innocent_frozen": innocent_part,
                    "whole_balance_frozen": whole_bal,
                }
            )

    pct_held = round((manual_stolen_held / stolen_total) * 100, 1) if stolen_total > 0 else 0.0

    return {
        "rule": taint_rule.value,
        "per_hop_delay_minutes": per_hop_delay_minutes,
        "intake_delay_minutes": intake_delay_minutes,
        "duration_seconds": total_manual_duration,
        "duration_label": format_sim_duration(total_manual_duration),
        "stolen_total": stolen_total,
        "stolen_held": manual_stolen_held,
        "funds_held_pct": pct_held,
        "innocent_funds_held": manual_innocent_held,
        "total_frozen_balance": manual_total_frozen,
        "drained_before_freeze": len(drained_cashouts),
        "blocked_cashouts": len(blocked_cashouts),
        "freeze_details": freeze_details,
    }

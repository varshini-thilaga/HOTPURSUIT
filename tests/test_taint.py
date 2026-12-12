"""Unit tests for the deterministic taint engine, conservation, replay idempotence, and cycles."""

from __future__ import annotations

import copy

from app.bank import BankNode
from app.baseline import run_manual_baseline
from app.network import Network
from app.scenario import build_network_for_scenario, execute_scam_transactions
from app.taint import TaintRule


def _run_seed_pursuit(rule: TaintRule):
    network, scenario = build_network_for_scenario("digital_arrest")
    execute_scam_transactions(network, scenario)
    rep = scenario["report"]
    rec = network.i4c_registry.register_complaint(
        complaint_id=rep["complaint_id"],
        salt=rep["salt"],
        victim_bank=rep["victim_bank"],
        victim_account=rep["victim_account"],
        initial_txn_ref=rep["initial_txn_ref"],
        reported_amount=rep["stolen_amount"],
        reported_at=rep["reported_at"],
    )
    genesis = network.banks[rep["victim_bank"]].issue_genesis_capsule(
        complaint_commitment=rec.complaint_commitment,
        target_bank=rep["target_bank"],
        target_account=rep["target_account"],
        txn_ref=rep["initial_txn_ref"],
        tainted_amount=rep["stolen_amount"],
        issued_at=rep["reported_at"],
    )
    prop = network.propagate_from_genesis(genesis, rule, start_time=rep["reported_at"])
    return network, scenario, prop, genesis


def test_conservation_and_numbers_haircut():
    network, _, prop, _ = _run_seed_pursuit(TaintRule.HAIRCUT)

    # Check conservation at every single account explanation: held + forwarded + exited == tainted_in
    for bank in network.banks.values():
        for acc in bank.list_accounts():
            for exp in acc.explanations:
                total_accounted = round(exp.held_amount + exp.forwarded_taint + exp.exited_taint, 2)
                assert abs(total_accounted - exp.tainted_in) <= 0.02

    # Global conservation across all held liens + exit leads == 500,000.00 INR
    total_held = sum(acc.active_held_amount() for b in network.banks.values() for acc in b.list_accounts())
    total_exited = sum(lead.tainted_amount for b in network.banks.values() for lead in b.exit_leads)
    assert round(total_held + total_exited, 2) == 500000.00

    # Verify exact expected Haircut amounts on key accounts
    m1 = network.banks["Bank B"].get_account("M1")
    s = network.banks["Bank C"].get_account("S")
    m2 = network.banks["Bank C"].get_account("M2")
    m5 = network.banks["Bank E"].get_account("M5")
    m6 = network.banks["Bank E"].get_account("M6")
    m7 = network.banks["Bank D"].get_account("M7")

    assert m1.active_held_amount() == 94339.62
    assert m1.free_balance() == 5660.38  # M1's proportional clean share stays free

    # Shopkeeper S received 80,000 (only 75,471.70 tainted in Haircut) + 50,000 pre-existing clean
    assert s.active_held_amount() == 75471.70
    assert s.free_balance() == 54528.30

    assert m2.active_held_amount() == 28301.89
    assert m5.active_held_amount() == 113207.55
    assert round(m6.active_held_amount() + m7.active_held_amount(), 2) == 141509.43

    # ATM exit lead flagged
    c_leads = network.banks["Bank C"].exit_leads
    assert len(c_leads) == 1
    assert c_leads[0].exit_target == "ATM"
    assert c_leads[0].tainted_amount == 47169.81
    assert len(prop["hops"]) >= 6


def test_conservation_and_numbers_fifo():
    network, _, _, _ = _run_seed_pursuit(TaintRule.FIFO)

    for bank in network.banks.values():
        for acc in bank.list_accounts():
            for exp in acc.explanations:
                total_accounted = round(exp.held_amount + exp.forwarded_taint + exp.exited_taint, 2)
                assert abs(total_accounted - exp.tainted_in) <= 0.02

    total_held = sum(acc.active_held_amount() for b in network.banks.values() for acc in b.list_accounts())
    total_exited = sum(lead.tainted_amount for b in network.banks.values() for lead in b.exit_leads)
    assert round(total_held + total_exited, 2) == 500000.00

    # FIFO: M1's 30k clean lot goes first into M1->M2 (so M2 gets 170k tainted of 200k)
    m1 = network.banks["Bank B"].get_account("M1")
    m2 = network.banks["Bank C"].get_account("M2")
    s = network.banks["Bank C"].get_account("S")
    m5 = network.banks["Bank E"].get_account("M5")
    m6 = network.banks["Bank E"].get_account("M6")
    m7 = network.banks["Bank D"].get_account("M7")

    assert m1.active_held_amount() == 100000.00
    assert m2.active_held_amount() == 25500.00
    assert s.active_held_amount() == 80000.00
    assert s.free_balance() == 50000.00  # S's 50k pre-existing stays free
    assert m5.active_held_amount() == 102000.00
    assert m6.active_held_amount() == 75000.00
    assert m7.active_held_amount() == 75000.00
    assert network.banks["Bank C"].exit_leads[0].tainted_amount == 42500.00


def test_idempotence_on_replay():
    network, _, _, genesis = _run_seed_pursuit(TaintRule.HAIRCUT)
    m1_before = network.banks["Bank B"].get_account("M1").active_held_amount()

    # Re-deliver the exact same genesis capsule -> must be rejected and NOT alter held amounts
    res = network.banks["Bank B"].receive_capsule(
        copy.deepcopy(genesis), network, TaintRule.HAIRCUT, current_time=125
    )
    assert res["accepted"] is False
    assert "Replay detected" in res["verification"]["failure_reason"]
    m1_after = network.banks["Bank B"].get_account("M1").active_held_amount()
    assert m1_after == m1_before


def test_cycle_detection_and_lien_expiry():
    net = Network()
    bank_a = BankNode("Bank A", "Bank A", "#38bdf8")
    bank_b = BankNode("Bank B", "Bank B", "#a78bfa")
    net.register_bank(bank_a)
    net.register_bank(bank_b)

    bank_a.create_account("V", "Victim", initial_balance=100000.0)
    bank_a.create_account("A1", "Account A1", initial_balance=0.0)
    bank_b.create_account("B1", "Account B1", initial_balance=0.0)

    # Create a payment cycle: V -> A1 -> B1 -> A1
    net.route_payment("Bank A", "V", "Bank A", "A1", 50000.0, timestamp=0, txn_ref="T0")
    net.route_payment("Bank A", "A1", "Bank B", "B1", 50000.0, timestamp=10, txn_ref="T1")
    net.route_payment("Bank B", "B1", "Bank A", "A1", 50000.0, timestamp=20, txn_ref="T2")

    rec = net.i4c_registry.register_complaint("C-CYC", "s", "Bank A", "V", "T0", 50000.0, 30)
    genesis = bank_a.issue_genesis_capsule(rec.complaint_commitment, "Bank A", "A1", "T0", 50000.0, issued_at=30)
    prop = net.propagate_from_genesis(genesis, TaintRule.HAIRCUT, start_time=30)

    # Must terminate cleanly with cycle_detected=True when B1 loops back to A1
    assert any(h["cycle_detected"] for h in prop["hops"])

    # Test lien auto-expiry after 24 simulated hours unless confirmed
    bank_a.place_lien("A1", 1000.0, "test ttl", capsule_id="CAP-TTL", created_at=30, expires_at=100)
    assert bank_a.get_account("A1").active_held_amount() == 1000.0
    expired = bank_a.expire_liens(current_time=101)
    assert len(expired) == 1
    assert bank_a.get_account("A1").active_held_amount() == 0.0


def test_manual_baseline_loses_race():
    baseline_h = run_manual_baseline("digital_arrest", TaintRule.HAIRCUT, per_hop_delay_minutes=60)
    assert baseline_h["duration_label"] == "4h 12m"
    assert baseline_h["funds_held_pct"] < 25.0  # Much lower than HOTPURSUIT's ~90.6%
    assert baseline_h["innocent_funds_held"] > 0  # Blanket freeze locks Shopkeeper S's clean money

"""FastAPI backend and in-memory simulation controller for HOTPURSUIT."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
import copy
import uuid

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.baseline import format_sim_duration, run_manual_baseline
from app.capsule import TaintCapsule
from app.crypto import PQC_AVAILABLE, PQC_STATUS_TEXT, compute_complaint_commitment
from app.network import Network
from app.scenario import (
    SCENARIOS,
    build_network_for_scenario,
    execute_scam_transactions,
)
from app.taint import TaintRule

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

THREAT_MODEL_TABLE: list[dict[str, str]] = [
    {
        "threat": "Rogue Bank Forgery",
        "attack_vector": "Malicious bank issues fake genesis capsule to freeze competitor's customer",
        "control": "Salted SHA3-256 1930/I4C commitment check + Victim-bank genesis check + 5/hr rate limit",
        "outcome": "Rejected & attributed to rogue issuer in Merkle log",
    },
    {
        "threat": "Capsule Replay",
        "attack_vector": "Attacker re-submits an authentic previously accepted capsule",
        "control": "Per-bank monotonic/seen nonce cache",
        "outcome": "Rejected on Check 4 (Replay / Nonce)",
    },
    {
        "threat": "Payload Tampering",
        "attack_vector": "MitM modifies tainted_amount or target_account after signing",
        "control": "Ed25519 (and optional ML-DSA-65) over canonical JSON fields",
        "outcome": "Rejected on Check 1 (Issuer Signature)",
    },
    {
        "threat": "Stale / Expired Freeze",
        "attack_vector": "Old capsule re-injected after 24h TTL window",
        "control": "Bounded expires_at TTL check + auto-expiring unconfirmed liens",
        "outcome": "Rejected on Check 3 (Expiry Window)",
    },
    {
        "threat": "Cross-Bank Privacy Leak",
        "attack_vector": "Receiving bank tries to inspect sender's customer graph",
        "control": "Ledger isolation (BankNode private state) + single-hop capsule only",
        "outcome": "Zero customer graph or PII disclosed",
    },
    {
        "threat": "Audit Log Tampering",
        "attack_vector": "Operator alters historical hold/rejection event post-hoc",
        "control": "Append-only SHA-256 Merkle tree with pinned root & inclusion proofs",
        "outcome": "Inclusion proof verification immediately FAILS",
    },
]


@dataclass
class SimulationState:
    """Single-process in-memory simulation state."""

    scenario_id: str = "digital_arrest"
    taint_rule: TaintRule = TaintRule.HAIRCUT
    network: Network = field(default_factory=Network)
    scenario: dict[str, Any] = field(default_factory=dict)
    scam_executed: bool = False
    reported: bool = False
    sim_time: int = 0
    settled_txns: list[dict[str, Any]] = field(default_factory=list)
    propagation_result: Optional[dict[str, Any]] = None
    baseline_result: Optional[dict[str, Any]] = None
    last_valid_capsule: Optional[TaintCapsule] = None
    last_replay_source: Optional[TaintCapsule] = None

    def reset(self, scenario_id: Optional[str] = None, taint_rule: Optional[TaintRule] = None) -> None:
        if scenario_id is not None:
            if scenario_id not in SCENARIOS:
                raise KeyError(f"Unknown scenario '{scenario_id}'")
            self.scenario_id = scenario_id
        if taint_rule is not None:
            self.taint_rule = taint_rule
        self.network, self.scenario = build_network_for_scenario(self.scenario_id)
        self.scam_executed = False
        self.reported = False
        self.sim_time = 0
        self.settled_txns = []
        self.propagation_result = None
        self.baseline_result = None
        self.last_valid_capsule = None
        self.last_replay_source = None


STATE = SimulationState()
STATE.reset()


class RuleRequest(BaseModel):
    rule: str


class BaselineRequest(BaseModel):
    per_hop_delay_minutes: int = 60
    intake_delay_minutes: int = 12


class PrecheckRequest(BaseModel):
    account_id: str


class ResetRequest(BaseModel):
    scenario_id: Optional[str] = None
    rule: Optional[str] = None


def _run_scam_internal() -> list[dict[str, Any]]:
    if STATE.scam_executed:
        return STATE.settled_txns
    STATE.settled_txns = execute_scam_transactions(STATE.network, STATE.scenario)
    STATE.scam_executed = True
    max_t = max((t["timestamp"] for t in STATE.scenario["transactions"]), default=0)
    STATE.sim_time = max(STATE.sim_time, max_t + 10)
    STATE.network.merkle_log.append(
        event_type="SCAM_SIMULATED",
        actor="SIMULATOR",
        summary=(
            f"Simulated '{STATE.scenario['title']}' layering: "
            f"{len(STATE.settled_txns)} transfers across 5 banks (t=0..{max_t}s)"
        ),
        data={"transaction_count": len(STATE.settled_txns), "stolen_amount": STATE.scenario["report"]["stolen_amount"]},
        timestamp=max_t,
    )
    return STATE.settled_txns


def _report_fraud_internal() -> dict[str, Any]:
    if not STATE.scam_executed:
        _run_scam_internal()
    if STATE.reported and STATE.propagation_result is not None:
        return STATE.propagation_result

    rep = STATE.scenario["report"]
    reported_at = int(rep["reported_at"])
    record = STATE.network.i4c_registry.register_complaint(
        complaint_id=rep["complaint_id"],
        salt=rep["salt"],
        victim_bank=rep["victim_bank"],
        victim_account=rep["victim_account"],
        initial_txn_ref=rep["initial_txn_ref"],
        reported_amount=rep["stolen_amount"],
        reported_at=reported_at,
    )
    STATE.network.merkle_log.append(
        event_type="COMPLAINT_REGISTERED",
        actor=rep["victim_bank"],
        summary=(
            f"1930/I4C complaint {rep['complaint_id']} verified by {rep['victim_bank']}; "
            f"commitment {record.complaint_commitment[:12]}... published"
        ),
        data={
            "complaint_commitment": record.complaint_commitment,
            "victim_bank": rep["victim_bank"],
            "stolen_amount": rep["stolen_amount"],
        },
        timestamp=reported_at,
    )

    victim_bank = STATE.network.banks[rep["victim_bank"]]
    genesis = victim_bank.issue_genesis_capsule(
        complaint_commitment=record.complaint_commitment,
        target_bank=rep["target_bank"],
        target_account=rep["target_account"],
        txn_ref=rep["initial_txn_ref"],
        tainted_amount=rep["stolen_amount"],
        issued_at=reported_at,
    )
    STATE.last_valid_capsule = copy.deepcopy(genesis)

    prop = STATE.network.propagate_from_genesis(
        genesis_capsule=genesis,
        taint_rule=STATE.taint_rule,
        start_time=reported_at,
        per_hop_seconds=1,
    )
    # Also retain a valid child capsule if available for realistic replay/tamper demos
    if prop["hops"]:
        first_hop_cap = prop["hops"][0]["capsule"]
        STATE.last_replay_source = TaintCapsule(**first_hop_cap)

    STATE.propagation_result = prop
    STATE.reported = True
    STATE.sim_time = max(STATE.sim_time, prop["end_time"])

    # Compute baseline alongside if not already run so Race panel can compare immediately if requested
    if STATE.baseline_result is None:
        STATE.baseline_result = run_manual_baseline(
            scenario_id=STATE.scenario_id,
            taint_rule=STATE.taint_rule,
        )
    return prop


def _build_metrics() -> dict[str, Any]:
    stolen_total = float(STATE.scenario["report"]["stolen_amount"])
    stolen_held = 0.0
    innocent_held = 0.0
    liens_count = 0
    exit_leads_count = 0

    for bank in STATE.network.banks.values():
        exit_leads_count += len(bank.exit_leads)
        for acc in bank.list_accounts():
            held = acc.active_held_amount()
            if held > 0:
                liens_count += sum(1 for l in acc.liens if l.active)
                stolen_held = round(stolen_held + held, 2)
                # Under deterministic HOTPURSUIT rules, only tainted funds are ever held
                # (explanations confirm held_amount <= tainted_in).
                if acc.explanations:
                    exp = acc.explanations[-1]
                    # Any excess beyond tainted_in would be innocent (always 0 in HOTPURSUIT)
                    innocent_part = max(0.0, round(held - exp.held_amount, 2))
                    innocent_held = round(innocent_held + innocent_part, 2)

    verified_count = sum(1 for r in STATE.network.verification_reports if r["accepted"])
    rejected_count = sum(1 for r in STATE.network.verification_reports if not r["accepted"])
    hp_duration = (
        STATE.propagation_result["duration_seconds"] if STATE.propagation_result else 0
    )
    stolen_held_pct = round((stolen_held / stolen_total) * 100, 1) if stolen_total > 0 else 0.0

    baseline_innocent = (
        STATE.baseline_result["innocent_funds_held"] if STATE.baseline_result else None
    )

    return {
        "stolen_total": stolen_total,
        "stolen_held": stolen_held,
        "stolen_held_pct": stolen_held_pct,
        "innocent_held_hotpursuit": innocent_held,
        "innocent_held_baseline": baseline_innocent,
        "exit_points_flagged": exit_leads_count,
        "active_liens": liens_count,
        "capsules_verified": verified_count,
        "capsules_rejected": rejected_count,
        "report_to_final_hold_seconds": hp_duration,
        "report_to_final_hold_label": format_sim_duration(hp_duration) if STATE.reported else "—",
    }


def _serialize_state() -> dict[str, Any]:
    banks_info = []
    accounts_info = []
    all_liens = []
    all_explanations = []
    all_exit_leads = []

    for bank in STATE.network.banks.values():
        banks_info.append(
            {
                "bank_id": bank.bank_id,
                "name": bank.name,
                "color": bank.color,
                "public_keys": bank.keypair.public_bundle(),
                "rate_limit_used": STATE.network.get_rate_limit_usage(bank.bank_id, STATE.sim_time),
                "rate_limit_max": STATE.network.rate_limit_max,
            }
        )
        all_exit_leads.extend(l.to_dict() for l in bank.exit_leads)
        for acc in bank.list_accounts():
            acc_dict = acc.to_dict()
            accounts_info.append(acc_dict)
            all_liens.extend(acc_dict["liens"])
            all_explanations.extend(acc_dict["explanations"])

    return {
        "scenario_id": STATE.scenario_id,
        "scenario_title": STATE.scenario["title"],
        "scenario_description": STATE.scenario["description"],
        "taint_rule": STATE.taint_rule.value,
        "scam_executed": STATE.scam_executed,
        "reported": STATE.reported,
        "sim_time": STATE.sim_time,
        "pqc_available": PQC_AVAILABLE,
        "pqc_status_text": PQC_STATUS_TEXT,
        "banks": banks_info,
        "accounts": accounts_info,
        "exit_nodes": STATE.scenario.get("exit_nodes", []),
        "transactions": STATE.scenario["transactions"],
        "settled_transactions": STATE.settled_txns,
        "liens": all_liens,
        "explanations": all_explanations,
        "exit_leads": all_exit_leads,
        "propagation": STATE.propagation_result,
        "baseline": STATE.baseline_result,
        "metrics": _build_metrics(),
        "merkle_log": STATE.network.merkle_log.to_dict(),
        "security_reports": list(reversed(STATE.network.verification_reports)),
        "threat_model": THREAT_MODEL_TABLE,
        "suggestions": STATE.network.compute_graph_suggestions() if STATE.scam_executed else {
            "advisory_only": True,
            "banner": "Suggestion only, never triggers holds — ML only suggests where humans look.",
            "suggestions": [],
        },
    }


app = FastAPI(
    title="HOTPURSUIT Prototype",
    description="Privacy-preserving cross-bank deterministic taint pursuit demo.",
    version="1.0.0",
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "hotpursuit",
        "pqc_available": PQC_AVAILABLE,
    }


@app.get("/")
def serve_ui() -> FileResponse:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="UI static/index.html not found")
    return FileResponse(str(index_path))


@app.get("/api/state")
def get_state() -> dict[str, Any]:
    return _serialize_state()


@app.post("/api/reset")
def reset_simulation(req: Optional[ResetRequest] = None) -> dict[str, Any]:
    rule = TaintRule(req.rule.upper()) if (req and req.rule) else STATE.taint_rule
    scen = req.scenario_id if (req and req.scenario_id) else STATE.scenario_id
    try:
        STATE.reset(scenario_id=scen, taint_rule=rule)
    except KeyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _serialize_state()


@app.post("/api/set-rule")
def set_taint_rule(req: RuleRequest) -> dict[str, Any]:
    try:
        new_rule = TaintRule(req.rule.upper())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Rule must be HAIRCUT or FIFO") from exc

    was_scam = STATE.scam_executed
    was_reported = STATE.reported
    STATE.reset(taint_rule=new_rule)
    if was_scam:
        _run_scam_internal()
    if was_reported:
        _report_fraud_internal()
    return _serialize_state()


@app.post("/api/run-scam")
def api_run_scam() -> dict[str, Any]:
    _run_scam_internal()
    return _serialize_state()


@app.post("/api/report-fraud")
def api_report_fraud() -> dict[str, Any]:
    _report_fraud_internal()
    return _serialize_state()


@app.post("/api/run-baseline")
def api_run_baseline(req: Optional[BaselineRequest] = None) -> dict[str, Any]:
    hop_min = req.per_hop_delay_minutes if req else 60
    intake_min = req.intake_delay_minutes if req else 12
    STATE.baseline_result = run_manual_baseline(
        scenario_id=STATE.scenario_id,
        taint_rule=STATE.taint_rule,
        per_hop_delay_minutes=hop_min,
        intake_delay_minutes=intake_min,
    )
    return _serialize_state()


@app.post("/api/attack/rogue-bank")
def api_attack_rogue_bank() -> dict[str, Any]:
    """Attack 1: Bank D issues a fake genesis capsule with invalid complaint commitment."""
    if not STATE.scam_executed:
        _run_scam_internal()

    rogue_bank = STATE.network.banks["Bank D"]
    target_cfg = STATE.scenario["rogue_target"]
    target_bank = STATE.network.banks[target_cfg["bank"]]
    STATE.sim_time += 1

    fake_commitment = compute_complaint_commitment("FAKE-I4C-9999", "rogue-salt")
    rogue_capsule = rogue_bank.issue_genesis_capsule(
        complaint_commitment=fake_commitment,
        target_bank=target_cfg["bank"],
        target_account=target_cfg["account"],
        txn_ref=target_cfg["txn_ref"],
        tainted_amount=80000.0,
        issued_at=STATE.sim_time,
    )

    STATE.network.merkle_log.append(
        event_type="CAPSULE_ISSUED",
        actor=rogue_bank.bank_id,
        summary=(
            f"ROGUE ATTEMPT: {rogue_bank.bank_id} issued unbacked genesis capsule "
            f"{rogue_capsule.capsule_id} targeting {target_cfg['bank']}/{target_cfg['account']}"
        ),
        data=rogue_capsule.to_dict(),
        timestamp=STATE.sim_time,
    )

    res = target_bank.receive_capsule(
        capsule=rogue_capsule,
        network=STATE.network,
        taint_rule=STATE.taint_rule,
        current_time=STATE.sim_time,
    )
    return {"attack": "rogue_bank", "result": res, "state": _serialize_state()}


@app.post("/api/attack/replay")
def api_attack_replay() -> dict[str, Any]:
    """Attack 2: Replay a previously accepted valid capsule verbatim (rejected by nonce check)."""
    if not STATE.reported or STATE.last_replay_source is None:
        raise HTTPException(
            status_code=400,
            detail="Report fraud first so a valid accepted capsule exists to replay.",
        )

    STATE.sim_time += 1
    replayed = copy.deepcopy(STATE.last_replay_source)
    target_bank = STATE.network.banks[replayed.target_bank]
    res = target_bank.receive_capsule(
        capsule=replayed,
        network=STATE.network,
        taint_rule=STATE.taint_rule,
        current_time=STATE.sim_time,
    )
    return {"attack": "replay", "result": res, "state": _serialize_state()}


@app.post("/api/attack/tamper")
def api_attack_tamper() -> dict[str, Any]:
    """Attack 3: Modify tainted_amount after signing (rejected by signature check)."""
    if not STATE.reported or STATE.last_valid_capsule is None:
        raise HTTPException(
            status_code=400,
            detail="Report fraud first so a valid capsule lineage exists.",
        )

    STATE.sim_time += 1
    # Sign a fresh valid capsule first, then tamper with tainted_amount in transit
    issuer_bank = STATE.network.banks["Bank A"]
    rep = STATE.scenario["report"]
    signed_cap = issuer_bank.issue_genesis_capsule(
        complaint_commitment=STATE.last_valid_capsule.complaint_commitment,
        target_bank=rep["target_bank"],
        target_account=rep["target_account"],
        txn_ref=rep["initial_txn_ref"],
        tainted_amount=50000.0,
        issued_at=STATE.sim_time,
    )
    # Tamper payload AFTER signing (signatures remain from original 50,000 payload)
    signed_cap.tainted_amount = 499999.0

    target_bank = STATE.network.banks[signed_cap.target_bank]
    res = target_bank.receive_capsule(
        capsule=signed_cap,
        network=STATE.network,
        taint_rule=STATE.taint_rule,
        current_time=STATE.sim_time,
    )
    return {"attack": "tamper", "result": res, "state": _serialize_state()}


@app.post("/api/attack/expired")
def api_attack_expired() -> dict[str, Any]:
    """Attack 4: Send a capsule whose expires_at TTL has already elapsed."""
    if not STATE.reported or STATE.last_valid_capsule is None:
        raise HTTPException(
            status_code=400,
            detail="Report fraud first so a valid complaint commitment exists.",
        )

    STATE.sim_time += 1
    issuer_bank = STATE.network.banks["Bank B"]
    # Parent hash points to the valid genesis capsule so chain check passes and expiry fails cleanly
    genesis_hash = STATE.last_valid_capsule.compute_hash()
    expired_cap = TaintCapsule.create_signed(
        keypair=issuer_bank.keypair,
        parent_hash=genesis_hash,
        complaint_commitment=STATE.last_valid_capsule.complaint_commitment,
        issuer_bank="Bank B",
        target_bank="Bank C",
        target_account="M2",
        txn_ref="TXN_M1_M2",
        tainted_amount=100000.0,
        issued_at=STATE.sim_time - 90000,
        ttl_seconds=86400,  # 24h TTL expired 3,600s (1h) ago!
        nonce=f"expired-{uuid.uuid4().hex[:8]}",
    )

    target_bank = STATE.network.banks["Bank C"]
    res = target_bank.receive_capsule(
        capsule=expired_cap,
        network=STATE.network,
        taint_rule=STATE.taint_rule,
        current_time=STATE.sim_time,
    )
    return {"attack": "expired", "result": res, "state": _serialize_state()}


@app.get("/api/log/verify/{index}")
def api_verify_log_entry(index: int) -> dict[str, Any]:
    try:
        return STATE.network.merkle_log.verify_inclusion(index)
    except (IndexError, ValueError) as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/log/tamper/{index}")
def api_tamper_log_entry(index: int) -> dict[str, Any]:
    try:
        verification = STATE.network.merkle_log.tamper_entry(index)
    except IndexError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"verification": verification, "merkle_log": STATE.network.merkle_log.to_dict()}


@app.post("/api/precheck")
def api_private_precheck(req: PrecheckRequest) -> dict[str, Any]:
    return STATE.network.private_beneficiary_precheck(req.account_id)

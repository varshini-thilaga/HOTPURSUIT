"""Data-driven fraud scenarios for HOTPURSUIT.

Scenarios are declarative Python dictionaries so additional fraud topologies
can be added without changing any engine, capsule, or network code.
"""

from __future__ import annotations

from typing import Any

from app.bank import BankNode
from app.network import Network

BANKS_CONFIG: list[dict[str, str]] = [
    {"bank_id": "Bank A", "name": "Bank A (Victim's Bank)", "color": "#38bdf8"},
    {"bank_id": "Bank B", "name": "Bank B (Tier-1 Mule Hub)", "color": "#a78bfa"},
    {"bank_id": "Bank C", "name": "Bank C (Retail & Merchant)", "color": "#34d399"},
    {"bank_id": "Bank D", "name": "Bank D (Regional Split)", "color": "#fbbf24"},
    {"bank_id": "Bank E", "name": "Bank E (Off-Ramp Bank)", "color": "#fb7185"},
]

SCENARIOS: dict[str, dict[str, Any]] = {
    "digital_arrest": {
        "id": "digital_arrest",
        "title": "Digital Arrest Scam",
        "description": (
            "Scammers coerce Victim V into transferring INR 5,00,000, then rapidly "
            "layer funds across 5 banks, an innocent shopkeeper S, and an ATM exit "
            "within 110 simulated seconds."
        ),
        "accounts": [
            {"id": "V", "owner": "Victim V (Senior Citizen)", "bank": "Bank A", "initial_balance": 550000.0, "is_innocent": True},
            {"id": "M1", "owner": "Mule M1", "bank": "Bank B", "initial_balance": 30000.0, "is_innocent": False},
            {"id": "M2", "owner": "Mule M2", "bank": "Bank C", "initial_balance": 0.0, "is_innocent": False},
            {"id": "M3", "owner": "Mule M3", "bank": "Bank D", "initial_balance": 0.0, "is_innocent": False},
            {"id": "S", "owner": "Shopkeeper S (Innocent)", "bank": "Bank C", "initial_balance": 50000.0, "is_innocent": True},
            {"id": "M5", "owner": "Mule M5", "bank": "Bank E", "initial_balance": 0.0, "is_innocent": False},
            {"id": "M6", "owner": "Mule M6", "bank": "Bank E", "initial_balance": 0.0, "is_innocent": False},
            {"id": "M7", "owner": "Mule M7 (Same Bank)", "bank": "Bank D", "initial_balance": 0.0, "is_innocent": False},
        ],
        "exit_nodes": [
            {"id": "ATM", "owner": "ATM Cashout Exit", "bank": "EXIT", "exit_type": "ATM_CASHOUT"},
        ],
        "transactions": [
            {"txn_id": "TXN_V_M1", "from_bank": "Bank A", "from_account": "V", "to_bank": "Bank B", "to_account": "M1", "amount": 500000.0, "timestamp": 0, "is_exit": False},
            {"txn_id": "TXN_M1_M2", "from_bank": "Bank B", "from_account": "M1", "to_bank": "Bank C", "to_account": "M2", "amount": 200000.0, "timestamp": 40, "is_exit": False},
            {"txn_id": "TXN_M1_M3", "from_bank": "Bank B", "from_account": "M1", "to_bank": "Bank D", "to_account": "M3", "amount": 150000.0, "timestamp": 55, "is_exit": False},
            {"txn_id": "TXN_M1_S", "from_bank": "Bank B", "from_account": "M1", "to_bank": "Bank C", "to_account": "S", "amount": 80000.0, "timestamp": 70, "is_exit": False},
            {"txn_id": "TXN_M2_M5", "from_bank": "Bank C", "from_account": "M2", "to_bank": "Bank E", "to_account": "M5", "amount": 120000.0, "timestamp": 90, "is_exit": False},
            {"txn_id": "TXN_M2_ATM", "from_bank": "Bank C", "from_account": "M2", "to_bank": "EXIT", "to_account": "ATM", "amount": 50000.0, "timestamp": 100, "is_exit": True, "exit_type": "ATM_CASHOUT"},
            {"txn_id": "TXN_M3_M6", "from_bank": "Bank D", "from_account": "M3", "to_bank": "Bank E", "to_account": "M6", "amount": 75000.0, "timestamp": 110, "is_exit": False},
            {"txn_id": "TXN_M3_M7", "from_bank": "Bank D", "from_account": "M3", "to_bank": "Bank D", "to_account": "M7", "amount": 75000.0, "timestamp": 110, "is_exit": False},
        ],
        # Post-layering cashout attempts used by the Race/Baseline simulator:
        # HOTPURSUIT freezes accounts within seconds of report (t=120s), blocking all sweeps;
        # Manual relay takes 60m per hop + 12m intake (4h 12m total), missing these cashouts.
        "post_report_cashouts": [
            {"txn_id": "SWEEP_M5", "from_bank": "Bank E", "from_account": "M5", "to_account": "CRYPTO_EXIT", "amount": 120000.0, "timestamp": 1800, "exit_type": "CRYPTO_ONRAMP"},
            {"txn_id": "SWEEP_M6", "from_bank": "Bank E", "from_account": "M6", "to_account": "ATM_EXIT_2", "amount": 75000.0, "timestamp": 2400, "exit_type": "ATM_CASHOUT"},
            {"txn_id": "SWEEP_M7", "from_bank": "Bank D", "from_account": "M7", "to_account": "ATM_EXIT_3", "amount": 75000.0, "timestamp": 2700, "exit_type": "ATM_CASHOUT"},
            {"txn_id": "SWEEP_M2", "from_bank": "Bank C", "from_account": "M2", "to_account": "ATM_EXIT_4", "amount": 30000.0, "timestamp": 3000, "exit_type": "ATM_CASHOUT"},
            {"txn_id": "SWEEP_M1", "from_bank": "Bank B", "from_account": "M1", "to_account": "ATM_EXIT_5", "amount": 100000.0, "timestamp": 4200, "exit_type": "ATM_CASHOUT"},
        ],
        "report": {
            "complaint_id": "I4C-1930-2026-8841",
            "salt": "hp-seed-salt-2026",
            "victim_bank": "Bank A",
            "victim_account": "V",
            "target_bank": "Bank B",
            "target_account": "M1",
            "initial_txn_ref": "TXN_V_M1",
            "stolen_amount": 500000.0,
            "reported_at": 120,
        },
        "rogue_target": {"bank": "Bank C", "account": "S", "txn_ref": "TXN_M1_S"},
    }
}


def build_network_for_scenario(scenario_id: str = "digital_arrest") -> tuple[Network, dict[str, Any]]:
    """Instantiate a fresh Network and 5 BankNodes populated with a scenario's accounts."""
    scenario = SCENARIOS[scenario_id]
    network = Network()
    for cfg in BANKS_CONFIG:
        bank = BankNode(bank_id=cfg["bank_id"], name=cfg["name"], color=cfg["color"])
        network.register_bank(bank)

    for acc in scenario["accounts"]:
        bank = network.banks[acc["bank"]]
        bank.create_account(
            account_id=acc["id"],
            owner=acc["owner"],
            initial_balance=acc["initial_balance"],
            timestamp=-3600,
            is_innocent=acc.get("is_innocent", False),
        )
    return network, scenario


def execute_scam_transactions(network: Network, scenario: dict[str, Any]) -> list[dict[str, Any]]:
    """Run all layering transactions in the scenario across the Network payment rail."""
    settled: list[dict[str, Any]] = []
    for txn in scenario["transactions"]:
        res = network.route_payment(
            from_bank=txn["from_bank"],
            from_account=txn["from_account"],
            to_bank=txn["to_bank"],
            to_account=txn["to_account"],
            amount=txn["amount"],
            timestamp=txn["timestamp"],
            txn_ref=txn["txn_id"],
            is_exit=txn.get("is_exit", False),
            exit_type=txn.get("exit_type"),
        )
        settled.append(res)
    return settled

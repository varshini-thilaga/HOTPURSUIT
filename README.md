# HOTPURSUIT

**Privacy-preserving, deterministic cross-bank fraud pursuit prototype (synthetic simulation).**

> *"Cryptography decides what is true. Deterministic rules decide what happens. ML only suggests where humans look."*

## 3-Line Setup & Run

```bash
python -m venv .venv && .venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

Open **http://localhost:8000** in your browser. Run tests with `pytest`.

## Cloud Deployment

Deployment configs are included for single-process deployment (`--workers 1` is required because simulation state is stored in memory):

- **Render (`render.yaml`)**: Push this repo to GitHub, open [dashboard.render.com](https://dashboard.render.com), click **New + -> Blueprint**, select the repo, and deploy.
- **Railway (`Procfile`)**: Push to GitHub, create a new project from the repo on [railway.app](https://railway.app), and Railway auto-detects `Procfile` + `requirements.txt`.
- **Fly.io (`fly.toml`)**: Run `fly launch --no-deploy` (if choosing a unique app name) then `fly deploy`.
- **Docker / Cloud Run (`Dockerfile`)**:
  ```bash
  docker build -t hotpursuit .
  docker run -p 8000:8000 hotpursuit
  ```

## Architecture

- `app/crypto.py`: Ed25519 digital signatures, SHA-256 / SHA3-256 hashing, salted complaint commitments, and optional ML-DSA-65 probe (`oqs`).
- `app/capsule.py`: Signed, expiring `TaintCapsule` model, 6-step `VerificationReport`, and mock `I4CRegistry` (1930 cybercrime helpline).
- `app/merkle.py`: Append-only SHA-256 Merkle transparency log with domain-separated leaf/node hashing, inclusion proofs, and tamper demonstration.
- `app/taint.py`: Deterministic fixed-point (`Decimal`) taint engine supporting `HAIRCUT` (proportional) and `FIFO` (oldest-lot-first) modes with exact conservation of tainted funds.
- `app/bank.py`: Isolated `BankNode` ledger with lot accounting and Temenos-style core-banking methods (`get_outflows`, `place_lien`, `release_lien`, `expire_liens`).
- `app/network.py`: Instant-payment rail, public key registry, capsule hash-chain verifier, rate limiter, private beneficiary pre-check (simplified ECDH-PSI-cardinality stand-in), and advisory-only graph suggestions.
- `app/scenario.py` & `app/baseline.py`: Data-driven `"Digital Arrest Scam"` scenario and honest 60m/hop manual relay baseline comparison using the same engine.
- `static/index.html`: Single-file dark projector-friendly UI using Tailwind CSS + Cytoscape.js via CDN.

*Disclaimer: All banks, accounts, balances, complaints, and transactions are synthetic simulation data.*

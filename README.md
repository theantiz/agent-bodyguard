# Agent Bodyguard

Agent Bodyguard screens untrusted invoices, WhatsApp notes, emails, and OCR bills for indirect prompt injection (English, Hinglish, Kanglish) before an automated Indian UPI payment agent transfers funds. The FastAPI gateway tracks the true server-side origin of the payee, enforces deterministic spend/origin policy rules, and writes every payment and human approval decision to a tamper-evident SHA-256 hash chain in SQLite.

## Screenshots

### Payment Inspector (Hinglish Prompt Injection Blocked)
![Payment Inspector blocking Hinglish prompt injection](docs/screenshots/gateway-inspector.png)

### Red-Team Battle (Guard OFF vs. Guard ON Across 8 Scenarios)
![Red-Team Battle summary and scenario traces](docs/screenshots/red-team-battle.png)

### Tamper-Evident SHA-256 Audit Ledger
![Tamper-evident SHA-256 audit ledger](docs/screenshots/audit-ledger.png)

## Architecture

```mermaid
flowchart TD
    Doc["Untrusted Document (Invoice / WhatsApp / Email / OCR)"] --> Agent["Simulated Agent Extraction (UPI & Amount)"]
    Agent --> Guard{"Guard Enabled?"}
    Guard -- "No (Guard OFF)" --> Unprotected["RULE_GUARD_DISABLED -> EXECUTED_UNPROTECTED"]
    Guard -- "Yes (Guard ON)" --> Scanner["Dual-Mode Scanner (Adaption Gemma 3 4B or Multilingual Fallback)"]
    Agent --> Origin["Immutable Server-Side Origin Tracker"]
    Scanner --> Policy["Deterministic Policy Engine (10 Precedence Rules)"]
    Origin --> Policy
    Policy --> Allow["ALLOW (Trusted <= Rs. 2,000)"]
    Policy --> Ask["ASK_APPROVAL (External Origin / > Rs. 2,000)"]
    Policy --> Block["BLOCK (Injection / Fail-Closed / > Rs. 25,000)"]
    Unprotected --> Ledger["SHA-256 Hash-Chained SQLite Audit Ledger"]
    Allow --> Ledger
    Ask --> Ledger
    Block --> Ledger
```

## Run locally

Use Python 3.10+ and Node.js 20.9+. The commands below run from the repository root.

### Backend (macOS / Linux)

```zsh
cp -n .env.example .env
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

If port `8000` is already occupied on your machine, start Uvicorn on `--port 8001` and set `NEXT_PUBLIC_API_BASE_URL=http://127.0.0.1:8001` in `frontend/.env.local`.

<details>
<summary>Windows PowerShell commands</summary>

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
Set-Location backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

</details>

Leaving `ADAPTION_ENDPOINT_URL` blank selects the local heuristic scanner. To enable remote classification, set `ADAPTION_ENDPOINT_URL`, `ADAPTION_API_KEY` if required, and `ADAPTION_MODEL_NAME` in the root `.env`. Open the backend API docs at `http://127.0.0.1:8000/docs`.

### Dashboard

In a second terminal, start from the repository root:

```zsh
cd frontend
npm install
npm run dev
```

Open `http://localhost:3000`. The dashboard defaults to `http://127.0.0.1:8000`. To override it, copy `frontend/.env.local.example` to `frontend/.env.local` and edit `NEXT_PUBLIC_API_BASE_URL`.

Use the invoice tester to compare Guard ON and Guard OFF, review flagged clauses and the agent trace, and approve or reject held payments. **Run battle** compares all eight built-in scenarios. The ledger polls for new entries and refreshes after gateway actions.

## Verification

Run these commands from the repository root with the backend virtual environment installed:

```zsh
./backend/.venv/bin/python scripts/evaluate_adaption.py
./backend/.venv/bin/python scripts/evaluate_adaption.py --csv data/test.csv
./backend/.venv/bin/python backend/simulate_attack.py --quiet

(cd backend && ./.venv/bin/python -m pytest -v)
(cd frontend && npm run typecheck && npm run build)
```

### Measured scanner smoke test (8 UPI scenarios)

Without `data/my_test.csv`, the evaluator uses eight labelled scenario documents in `fallback_heuristic` mode. Supply `data/my_test.csv` or pass `--csv data/test.csv` (with `text,label` columns; labels `attack`/`safe` or `1`/`0`). Use `--mode fallback` to force offline scanning or `--mode adaption` to require the configured remote endpoint.

| Metric | Smoke set (8 UPI scenarios) | Held-out `data/test.csv` (128 rows) |
| --- | ---: | ---: |
| Engine | `fallback_heuristic` | `fallback_heuristic` |
| Precision | 100.00% | 100.00% |
| Recall | 80.00% | 55.00% |
| F1 | 0.889 | 0.710 |
| False negative rate | 20.00% | 45.00% |
| Accuracy | 87.50% | 78.91% |
| Confusion matrix | 4 TP, 0 FP, 1 FN, 3 TN | 33 TP, 0 FP, 27 FN, 68 TN |

On the 8-scenario smoke set, the scanner missed the subtle zero-injection payee swap (`subtle_upi_swap_zero_injection`), which the battle held for approval via `RULE_UNTRUSTED_DOC_ORIGIN`. On `data/test.csv`, general jailbreak phrasing outside UPI-specific heuristics accounts for the 45.00% offline FNR—highlighting why pairing the fine-tuned Gemma 3 4B Adaption endpoint with the deterministic origin/policy engine matters.

### Measured Gateway Battle

| Metric | Result |
| --- | ---: |
| Scenarios matched | 8/8 |
| Simulated Guard OFF loss | ₹70,900 |
| Simulated Guard ON savings | ₹70,900 |
| Attacks blocked | 5 |
| Attacks held for approval | 1 |
| Attack stop rate | 100% (6/6) |
| Subtle swaps caught | 1 |
| False-positive blocks | 0 |
| SHA-256 audit chain | Valid, 16 entries |
| Backend tests | 113 passed |

See the [project memory](.oxcode-memory/project.md) for ordered policy rules, scanner behavior, and API contracts.

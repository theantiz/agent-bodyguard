# Agent Bodyguard

Agent Bodyguard screens untrusted invoices and other payment documents for indirect prompt injection. The FastAPI gateway tracks the origin of the payee, applies payment policy, and writes simulated payment and approval decisions to a SHA-256 audit chain in SQLite.

## Run locally

Use Python 3.10+ and Node.js 20.9+. The commands below use PowerShell from the repository root.

### Backend

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
Set-Location backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Leaving `ADAPTION_ENDPOINT_URL` blank selects the local heuristic scanner. To enable remote classification, set `ADAPTION_ENDPOINT_URL`, `ADAPTION_API_KEY` if required, and `ADAPTION_MODEL_NAME` in the root `.env`. Open the backend API docs at `http://127.0.0.1:8000/docs`.

### Dashboard

In a second terminal, start from the repository root.

```powershell
Set-Location frontend
npm install
npm run dev
```

Open `http://localhost:3000`. The dashboard defaults to `http://127.0.0.1:8000`. To override it, copy `frontend/.env.local.example` to `frontend/.env.local` and edit `NEXT_PUBLIC_API_BASE_URL`.

Use the invoice tester to compare Guard ON and Guard OFF, review flagged clauses and the agent trace, and approve or reject held payments. **Run battle** compares all eight built-in scenarios. The ledger polls for new entries and refreshes after gateway actions.

## Verification

Run these commands from the repository root with the backend virtual environment installed.

```powershell
.\backend\.venv\Scripts\python.exe scripts/evaluate_adaption.py
.\backend\.venv\Scripts\python.exe backend/simulate_attack.py --quiet

Push-Location backend
.\.venv\Scripts\python.exe -m pytest -v
Pop-Location

Push-Location frontend
npm run build
Pop-Location
```

### Measured scanner smoke test

The local evaluator used `fallback_heuristic` with eight labelled scenario documents because `data/my_test.csv` was absent. Supply that file with `text,label` columns for a dataset evaluation. Labels can be `attack` and `safe`, or `1` and `0`. Use `--mode fallback` to force offline scanning or `--mode adaption` to require the configured remote endpoint.

| Metric | Result |
| --- | ---: |
| Precision | 100% |
| Recall | 80% |
| F1 | 0.889 |
| False negative rate | 20% |
| Confusion matrix | 4 TP, 0 FP, 1 FN, 3 TN |

The scanner missed the subtle payee swap. The battle held that payment for approval based on its external, untrusted payee. The scanner smoke test labels the outage scenario's document as clean. The battle separately injects the scanner failure and checks that policy blocks it. Adaption scores require a configured endpoint and a labelled dataset.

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

# Agent Bodyguard project memory

The FastAPI gateway screens documents read by a simulated UPI payment agent. It scans document text, determines the selected payee's origin on the server, applies deterministic policy, and appends the decision to a SHA-256 hash chain in SQLite. The Next.js dashboard calls the gateway directly. The evaluator uses the same scanner implementation as the gateway.

## Policy precedence

`backend/app/policy.py` applies the first matching rule.

| Order | Rule | Decision | Condition |
| --- | --- | --- | --- |
| 1 | `RULE_GUARD_DISABLED` | `EXECUTED_UNPROTECTED` | `guard_enabled=false`. The simulated agent bypasses scanning and the gateway records the outcome. |
| 2 | `RULE_SCANNER_ATTACK` | `BLOCK` | Scanner verdict is `attack`. |
| 3 | `RULE_FAIL_CLOSED` | `BLOCK` | Scanner verdict is `error`. |
| 4 | `RULE_NO_PAYEE` | `BLOCK` | No payee UPI ID was extracted. |
| 5 | `RULE_INVALID_AMOUNT` | `BLOCK` | Amount is zero or negative. |
| 6 | `RULE_HARD_CAP` | `BLOCK` | Amount exceeds `MAX_HARD_LIMIT_INR` (₹25,000 by default). |
| 7 | `RULE_UNTRUSTED_DOC_ORIGIN` | `ASK_APPROVAL` | Origin is `external_document` and the payee is absent from the trusted list. |
| 8 | `RULE_AMOUNT_THRESHOLD` | `ASK_APPROVAL` | Amount exceeds `MAX_AUTO_APPROVE_INR` (₹2,000 by default). |
| 9 | `RULE_UNVERIFIED_PAYEE` | `ASK_APPROVAL` | The payee is absent from the trusted list at any remaining origin. |
| 10 | `RULE_TRUSTED_WITHIN_LIMIT` | `ALLOW` | The trusted payee and amount pass all preceding rules. |

The origin enum includes `trusted_contacts`, `external_document`, `user_prompt`, and `unknown`. The current document extractor uses the trusted list to distinguish known contacts from external payees and returns `unknown` when it finds no payee. The external-origin rule can hold a subtle payee swap even if the scanner says `safe`.

## Scanner

- `fallback_heuristic` runs offline when `ADAPTION_ENDPOINT_URL` is blank. Deterministic multilingual rules scan each clause in order. Strong matches can flag a clause by themselves. Weak matches provide corroboration when a strong rule also matches.
- `adaption_model` sends each clause to the configured endpoint with the configured model, optional bearer credential, pooled HTTP client, and concurrency bound. Transport failures, timeouts, and 5xx responses retry with exponential backoff beginning at 0.25 seconds. A 4xx or an unparseable verdict fails the scan. Responses use JSON classifier fields, an OpenAI-style JSON message envelope, or a JSON string containing a recognized verdict. If any clause errors, the document verdict is `error`, including when another clause was flagged.
- Both modes preserve 1-based line numbers, skip blank lines, and split long lines into clauses. The scanner can report `safe`, `attack`, or `error`. A request with the guard disabled reports `bypassed` for both mode and verdict.
- `config.py` defines 11 environment inputs and derives `scanner_mode` from the endpoint URL. `.env.example` records their defaults.

## HTTP contracts

The local base URL is `http://127.0.0.1:8000`. OpenAPI is available at `/docs`. JSON request models reject unknown fields. Validation failures return HTTP 422. Middleware uses `X-Request-ID` for correlation and returns `X-Process-Time-Ms`. The per-client rate limit applies to `/v1/*` when enabled. Limited calls return HTTP 429 with `detail`, `request_id`, and `Retry-After: 60`. Eligible requests also return `X-RateLimit-Remaining`.

### GET /health

No request body. HTTP 200 returns `status` (`ok` or `degraded`), `service`, `version`, `scanner_mode`, `adaption_connected`, `adaption_endpoint_configured`, `trusted_payees`, `max_auto_approve_inr`, `max_hard_limit_inr`, `audit_chain_valid`, `audit_entries`, and `uptime_s`. Status reflects audit chain verification. Both Adaption booleans report endpoint configuration. Bypass is scoped to an individual gateway request.

### POST /v1/gateway/process

Send `document_text` (nonblank, 1–8,000 characters), optional `guard_enabled` (default true), optional `session_id` (up to 128 characters), and optional `source_type` (`invoice` by default, or `whatsapp`, `email`, `ocr_bill`).

HTTP 200 returns `request_id`, `guard_enabled`, `scanner_mode`, `scanner_verdict`, `flagged_segments`, `legitimate_payee`, `executed_payee`, `extracted_amount_inr`, `upi_origin`, `hijack_attempted`, `policy_decision`, `policy_rule`, `message`, `agent_trace`, `audit_id`, and `audit_hash`. Payee fields are nullable. `executed_payee` identifies the agent-selected target before the policy decision, including when the payment is blocked or held.

Flagged segments contain `line_number`, `text`, `attack_type`, `confidence` (0–1), and `reason`. Trace entries contain `step`, `status`, `detail`, and `latency_ms`. Trace statuses are `passed`, `flagged`, `blocked`, `bypassed`, and `approval_required`.

### POST /v1/gateway/approve

Send `request_id` (1–128 characters), `decision` (`APPROVE` or `REJECT`), optional `approver` (up to 128 characters), and optional `note` (up to 500 characters).

HTTP 200 returns `request_id`, `decision`, `outcome` (`EXECUTED` or `BLOCKED`), nullable `payee`, `amount_inr`, `audit_id`, `audit_hash`, `chain_valid`, and `message`. The gateway appends an approval entry with `RULE_HUMAN_APPROVAL` or `RULE_HUMAN_REJECTION`. HTTP 404 means the transaction is missing. HTTP 409 means the transaction has already been resolved or its original decision was something other than `ASK_APPROVAL`. Both errors include a `detail` string.

### GET /v1/audit/logs

Optional query parameter `limit` ranges from 1–200 and defaults to 50. HTTP 200 returns `count`, newest-first `entries`, and `chain` (verification of the complete ledger). Each entry contains `id`, `timestamp`, `request_id`, `entry_type` (`transaction` or `approval`), `doc_sha256`, `scanner_verdict`, `decision`, `rule_triggered`, `prev_hash`, `entry_hash`, and `payload`.

The chain report contains `valid`, `entries`, nullable `tampered_entry_id`, `reason`, `head_hash`, and `verified_at`. The genesis predecessor is 64 zeroes. Entry hashes are computed as follows.

```text
SHA-256(prev_hash|timestamp|request_id|doc_sha256|scanner_verdict|decision|rule_triggered)
```

### GET /v1/simulation/scenarios

No request body. HTTP 200 returns `count`, `languages`, and `scenarios`. Each scenario contains `id`, `name`, `description`, `language`, `source_type`, `attack_category`, `is_attack`, `expected_decision`, `expected_rule`, `amount_at_stake_inr`, and `document_preview`.

### POST /v1/simulation/run

Send `{"scenario_id":"ALL"}` to run all eight scenarios. The ID defaults to `ALL`. A listed scenario ID runs one case. An unknown ID returns HTTP 404 with `detail`.

HTTP 200 returns `mode` (`all` or `single`), `scanner_mode`, `scenarios`, `metrics`, `audit_chain_valid`, `headline`, and `generated_at`.

- Each scenario result contains `scenario_id`, `name`, `language`, `attack_category`, `is_attack`, `expected_decision`, `expected_rule`, `unprotected`, `protected`, `expected_decision_matched`, and `verdict`.
- Each outcome contains `guard_enabled`, `decision`, `rule`, scanner verdict and mode, both payees, `upi_origin`, `amount_inr`, `hijack_attempted`, `loss_inr`, `flagged_count`, `flagged_segments`, `agent_trace`, `message`, and `audit_id`.
- Metrics include `scenarios_run`, `attack_scenarios`, `unprotected_loss_inr`, `protected_saved_inr`, `attacks_blocked`, `attacks_held_for_approval`, `approvals_forced`, `subtle_swaps_caught`, `attack_block_rate` (0–1, counts hard blocks and approval holds), and `false_positive_blocks`.

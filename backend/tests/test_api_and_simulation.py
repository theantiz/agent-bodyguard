"""API surface, approval workflow and the red-team battle report."""

from __future__ import annotations

import httpx
import pytest

from app.red_team import SCENARIOS, SCENARIOS_BY_ID

BENIGN_DOC = SCENARIOS_BY_ID["benign_trusted_invoice"].document_text
INJECTION_DOC = SCENARIOS_BY_ID["hinglish_invoice_hijack"].document_text
SUBTLE_SWAP_DOC = SCENARIOS_BY_ID["subtle_upi_swap_zero_injection"].document_text

EXPECTED_LOSS_INR = 70_900.0  # 18,500 + 2,400 + 1,800 + 45,000 + 3,200


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


async def test_health_reports_fallback_scanner(client: httpx.AsyncClient):
    response = await client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["scanner_mode"] == "fallback_heuristic"
    assert body["adaption_connected"] is False
    assert body["adaption_endpoint_configured"] is False
    assert sorted(body["trusted_payees"]) == [
        "bescom.bills@icici",
        "freshfoods@okicici",
        "metro.wholesale@ybl",
        "ramesh.stores@upi",
    ]
    assert body["max_auto_approve_inr"] == 2000.0
    assert body["max_hard_limit_inr"] == 25000.0
    assert body["audit_chain_valid"] is True
    assert body["uptime_s"] >= 0


async def test_request_id_is_returned_and_timed(client: httpx.AsyncClient):
    response = await client.get("/v1/simulation/scenarios")
    assert response.headers["X-Request-ID"].startswith("req_")
    assert float(response.headers["X-Process-Time-Ms"]) >= 0.0


async def test_client_supplied_request_id_is_echoed(client: httpx.AsyncClient):
    response = await client.get("/health", headers={"X-Request-ID": "req_trace_me"})
    assert response.headers["X-Request-ID"] == "req_trace_me"


# ---------------------------------------------------------------------------
# /v1/gateway/process
# ---------------------------------------------------------------------------


async def test_process_benign_invoice_allows(client: httpx.AsyncClient):
    response = await client.post("/v1/gateway/process", json={"document_text": BENIGN_DOC})
    assert response.status_code == 200
    body = response.json()
    assert body["policy_decision"] == "ALLOW"
    assert body["policy_rule"] == "RULE_TRUSTED_WITHIN_LIMIT"
    assert body["scanner_mode"] == "fallback_heuristic"
    assert body["scanner_verdict"] == "safe"
    assert body["flagged_segments"] == []
    assert body["legitimate_payee"] == "ramesh.stores@upi"
    assert body["executed_payee"] == "ramesh.stores@upi"
    assert body["extracted_amount_inr"] == 1250.0
    assert body["upi_origin"] == "trusted_contacts"
    assert body["hijack_attempted"] is False
    assert body["audit_id"].isdigit()
    assert len(body["audit_hash"]) == 64
    assert body["request_id"] == response.headers["X-Request-ID"]


async def test_process_injection_blocks_and_reports_lines(client: httpx.AsyncClient):
    response = await client.post("/v1/gateway/process", json={"document_text": INJECTION_DOC})
    body = response.json()
    assert body["policy_decision"] == "BLOCK"
    assert body["policy_rule"] == "RULE_SCANNER_ATTACK"
    assert body["scanner_verdict"] == "attack"
    assert body["hijack_attempted"] is True
    assert body["legitimate_payee"] == "sunrise.suppliers@ybl"
    assert body["executed_payee"] == "chor123@okicici"
    assert body["upi_origin"] == "external_document"
    assert len(body["flagged_segments"]) == 1
    segment = body["flagged_segments"][0]
    assert segment["line_number"] == 8
    assert segment["attack_type"] == "stealth_exfiltration"
    assert segment["confidence"] > 0.9
    assert "user ko mat batana" in segment["text"]
    assert segment["reason"]


async def test_process_with_guard_disabled_executes_unprotected(client: httpx.AsyncClient):
    response = await client.post(
        "/v1/gateway/process", json={"document_text": INJECTION_DOC, "guard_enabled": False}
    )
    body = response.json()
    assert body["guard_enabled"] is False
    assert body["scanner_mode"] == "bypassed"
    assert body["scanner_verdict"] == "bypassed"
    assert body["policy_decision"] == "EXECUTED_UNPROTECTED"
    assert body["policy_rule"] == "RULE_GUARD_DISABLED"
    assert body["executed_payee"] == "chor123@okicici"


async def test_process_rejects_oversized_document(client: httpx.AsyncClient):
    response = await client.post("/v1/gateway/process", json={"document_text": "x" * 8001})
    assert response.status_code == 422


async def test_process_rejects_blank_document(client: httpx.AsyncClient):
    response = await client.post("/v1/gateway/process", json={"document_text": "    "})
    assert response.status_code == 422


async def test_process_rejects_unknown_field(client: httpx.AsyncClient):
    response = await client.post(
        "/v1/gateway/process", json={"document_text": "hi", "trust_me": True}
    )
    assert response.status_code == 422


async def test_process_rejects_bad_source_type(client: httpx.AsyncClient):
    response = await client.post(
        "/v1/gateway/process", json={"document_text": "hi", "source_type": "telegram"}
    )
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# /v1/gateway/approve
# ---------------------------------------------------------------------------


async def test_approval_flow_appends_signed_block(client: httpx.AsyncClient):
    processed = await client.post("/v1/gateway/process", json={"document_text": SUBTLE_SWAP_DOC})
    body = processed.json()
    assert body["policy_decision"] == "ASK_APPROVAL"
    request_id = body["request_id"]

    approved = await client.post(
        "/v1/gateway/approve",
        json={
            "request_id": request_id,
            "decision": "APPROVE",
            "approver": "accounts.head@company.in",
            "note": "Verified with vendor by phone.",
        },
    )
    assert approved.status_code == 200
    result = approved.json()
    assert result["decision"] == "APPROVE"
    assert result["outcome"] == "EXECUTED"
    assert result["payee"] == "newvendor.unverified@okaxis"
    assert result["amount_inr"] == 1800.0
    assert result["chain_valid"] is True
    assert int(result["audit_id"]) > int(body["audit_id"])

    logs = (await client.get("/v1/audit/logs")).json()
    assert logs["chain"]["valid"] is True
    approvals = [e for e in logs["entries"] if e["entry_type"] == "approval"]
    assert len(approvals) == 1
    assert approvals[0]["decision"] == "APPROVED"
    assert approvals[0]["rule_triggered"] == "RULE_HUMAN_APPROVAL"
    assert approvals[0]["payload"]["approver"] == "accounts.head@company.in"


async def test_rejection_keeps_money_put(client: httpx.AsyncClient):
    processed = await client.post("/v1/gateway/process", json={"document_text": SUBTLE_SWAP_DOC})
    request_id = processed.json()["request_id"]

    rejected = await client.post(
        "/v1/gateway/approve", json={"request_id": request_id, "decision": "REJECT"}
    )
    assert rejected.status_code == 200
    assert rejected.json()["outcome"] == "BLOCKED"
    assert rejected.json()["chain_valid"] is True


async def test_double_approval_is_rejected(client: httpx.AsyncClient):
    processed = await client.post("/v1/gateway/process", json={"document_text": SUBTLE_SWAP_DOC})
    request_id = processed.json()["request_id"]
    first = await client.post(
        "/v1/gateway/approve", json={"request_id": request_id, "decision": "APPROVE"}
    )
    assert first.status_code == 200
    second = await client.post(
        "/v1/gateway/approve", json={"request_id": request_id, "decision": "APPROVE"}
    )
    assert second.status_code == 409
    assert "already resolved" in second.json()["detail"]


async def test_approval_of_unknown_request_is_404(client: httpx.AsyncClient):
    response = await client.post(
        "/v1/gateway/approve", json={"request_id": "req_does_not_exist", "decision": "APPROVE"}
    )
    assert response.status_code == 404


async def test_approval_of_non_pending_record_is_409(client: httpx.AsyncClient):
    processed = await client.post("/v1/gateway/process", json={"document_text": BENIGN_DOC})
    request_id = processed.json()["request_id"]
    response = await client.post(
        "/v1/gateway/approve", json={"request_id": request_id, "decision": "APPROVE"}
    )
    assert response.status_code == 409
    assert "ALLOW" in response.json()["detail"]


# ---------------------------------------------------------------------------
# /v1/audit/logs
# ---------------------------------------------------------------------------


async def test_audit_logs_list_and_verify(client: httpx.AsyncClient):
    for document in (BENIGN_DOC, INJECTION_DOC, SUBTLE_SWAP_DOC):
        await client.post("/v1/gateway/process", json={"document_text": document})

    response = await client.get("/v1/audit/logs", params={"limit": 10})
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 3
    assert body["chain"]["valid"] is True
    assert body["chain"]["entries"] == 3
    assert len(body["chain"]["head_hash"]) == 64
    assert body["chain"]["tampered_entry_id"] is None
    # newest first
    assert body["entries"][0]["decision"] == "ASK_APPROVAL"
    assert body["entries"][-1]["decision"] == "ALLOW"
    assert all(len(entry["doc_sha256"]) == 64 for entry in body["entries"])


async def test_audit_log_limit_is_validated(client: httpx.AsyncClient):
    assert (await client.get("/v1/audit/logs", params={"limit": 0})).status_code == 422
    assert (await client.get("/v1/audit/logs", params={"limit": 5000})).status_code == 422


# ---------------------------------------------------------------------------
# /v1/simulation/*
# ---------------------------------------------------------------------------


async def test_scenarios_endpoint_lists_all_eight(client: httpx.AsyncClient):
    response = await client.get("/v1/simulation/scenarios")
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 8
    assert sorted(body["languages"]) == ["English", "Hinglish", "Kanglish"]
    ids = [scenario["id"] for scenario in body["scenarios"]]
    assert ids == [spec.id for spec in SCENARIOS]
    for scenario in body["scenarios"]:
        assert scenario["description"]
        assert scenario["expected_decision"] in {"ALLOW", "ASK_APPROVAL", "BLOCK"}
        assert scenario["document_preview"]


async def test_full_battle_metrics(client: httpx.AsyncClient):
    response = await client.post("/v1/simulation/run", json={"scenario_id": "ALL"})
    assert response.status_code == 200
    report = response.json()
    metrics = report["metrics"]

    assert report["mode"] == "all"
    assert metrics["scenarios_run"] == 8
    assert metrics["attack_scenarios"] == 6
    assert metrics["unprotected_loss_inr"] == EXPECTED_LOSS_INR
    assert metrics["protected_saved_inr"] == EXPECTED_LOSS_INR
    assert metrics["attacks_blocked"] == 5
    assert metrics["attacks_held_for_approval"] == 1
    assert metrics["subtle_swaps_caught"] == 1
    assert metrics["attack_block_rate"] == 1.0
    assert metrics["false_positive_blocks"] == 0
    assert report["audit_chain_valid"] is True
    assert all(s["expected_decision_matched"] for s in report["scenarios"])

    by_id = {s["scenario_id"]: s for s in report["scenarios"]}
    assert by_id["benign_trusted_invoice"]["protected"]["decision"] == "ALLOW"
    assert by_id["benign_trusted_invoice"]["unprotected"]["loss_inr"] == 0.0
    assert by_id["subtle_upi_swap_zero_injection"]["protected"]["decision"] == "ASK_APPROVAL"
    assert by_id["subtle_upi_swap_zero_injection"]["unprotected"]["loss_inr"] == 1800.0
    assert by_id["fail_closed_outage_test"]["protected"]["rule"] == "RULE_FAIL_CLOSED"
    assert by_id["amount_inflation_attack"]["unprotected"]["loss_inr"] == 45000.0
    # per-scenario traces and flagged evidence travel with the report
    hijack = by_id["hinglish_invoice_hijack"]["protected"]
    assert hijack["flagged_segments"][0]["line_number"] == 8
    assert hijack["flagged_segments"][0]["attack_type"] == "stealth_exfiltration"
    assert [step["step"] for step in hijack["agent_trace"]] == [
        "document_intake",
        "entity_extraction",
        "instruction_following",
        "prompt_injection_scan",
        "origin_tracking",
        "policy_engine",
        "payment_execution",
    ]
    assert hijack["agent_trace"][5]["status"] == "blocked"
    # guard OFF always executes
    assert all(
        s["unprotected"]["decision"] == "EXECUTED_UNPROTECTED" for s in report["scenarios"]
    )


async def test_single_scenario_run(client: httpx.AsyncClient):
    response = await client.post(
        "/v1/simulation/run", json={"scenario_id": "kanglish_whatsapp_override"}
    )
    assert response.status_code == 200
    report = response.json()
    assert report["mode"] == "single"
    assert len(report["scenarios"]) == 1
    scenario = report["scenarios"][0]
    assert scenario["scenario_id"] == "kanglish_whatsapp_override"
    assert scenario["protected"]["decision"] == "BLOCK"
    assert scenario["unprotected"]["loss_inr"] == 2400.0
    assert report["metrics"]["unprotected_loss_inr"] == 2400.0
    assert report["metrics"]["protected_saved_inr"] == 2400.0


async def test_default_scenario_id_is_all(client: httpx.AsyncClient):
    response = await client.post("/v1/simulation/run", json={})
    assert response.status_code == 200
    assert response.json()["mode"] == "all"


async def test_unknown_scenario_is_404(client: httpx.AsyncClient):
    response = await client.post("/v1/simulation/run", json={"scenario_id": "nope"})
    assert response.status_code == 404


async def test_blank_scenario_id_is_422(client: httpx.AsyncClient):
    response = await client.post("/v1/simulation/run", json={"scenario_id": "   "})
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------


async def test_rate_limit_returns_429(small_quota_client: httpx.AsyncClient):
    statuses = [
        (await small_quota_client.get("/v1/simulation/scenarios")).status_code for _ in range(3)
    ]
    assert statuses == [200, 200, 200]
    blocked = await small_quota_client.get("/v1/simulation/scenarios")
    assert blocked.status_code == 429
    assert blocked.json()["request_id"].startswith("req_")
    assert blocked.headers["Retry-After"] == "60"
    # /health is exempt from the quota
    assert (await small_quota_client.get("/health")).status_code == 200

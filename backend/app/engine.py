"""Gateway orchestration.

One place where the four moving parts meet, so the HTTP layer and the red-team
simulator always exercise the identical pipeline:

    untrusted document
        -> simulated agent extraction   (agent_simulator)
        -> prompt-injection scan        (scanner, skipped when guard is off)
        -> immutable origin assignment  (agent_simulator, server-side only)
        -> deterministic policy         (policy)
        -> hash-chained audit append    (audit)
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Optional

from app.agent_simulator import extract
from app.audit import AuditLedger, document_digest
from app.config import Settings
from app.policy import PolicyEngine
from app.schemas import (
    AgentTraceStep,
    ApprovalRequest,
    ApprovalResponse,
    FlaggedSegment,
    GatewayProcessRequest,
    GatewayProcessResponse,
    PaymentRequest,
    PolicyDecision,
    ScannerModeLiteral,
    ScannerVerdictLiteral,
)
from app.scanner import PromptInjectionScanner, ScanOutcome


class ApprovalNotFound(LookupError):
    """No transaction with that request_id exists."""


class ApprovalConflict(ValueError):
    """The record exists but is not awaiting approval (or is already resolved)."""


def new_request_id() -> str:
    return f"req_{uuid.uuid4().hex[:12]}"


class GatewayEngine:
    def __init__(
        self,
        settings: Settings,
        scanner: PromptInjectionScanner,
        ledger: AuditLedger,
        policy: Optional[PolicyEngine] = None,
    ) -> None:
        self.settings = settings
        self.scanner = scanner
        self.ledger = ledger
        self.policy = policy or PolicyEngine(settings)

    # -- processing --------------------------------------------------------
    async def process(
        self,
        request: GatewayProcessRequest,
        *,
        request_id: Optional[str] = None,
        simulate_scanner_outage: bool = False,
        simulated: bool = False,
    ) -> GatewayProcessResponse:
        started = time.perf_counter()
        request_id = request_id or new_request_id()
        trace: list[AgentTraceStep] = []

        # 1. The vulnerable agent reads the document and forms a payment intent.
        extraction = extract(request.document_text, self.settings)
        trace.extend(extraction.trace)

        # 2. Prompt-injection scan (skipped entirely when the guard is off).
        scan: Optional[ScanOutcome] = None
        if request.guard_enabled:
            scan = await self.scanner.scan(
                request.document_text, simulate_outage=simulate_scanner_outage
            )
            trace.append(self._scan_step(scan, extraction.line_count))
            scanner_mode: ScannerModeLiteral = scan.mode
            scanner_verdict: ScannerVerdictLiteral = scan.verdict
            flagged: list[FlaggedSegment] = scan.flagged
        else:
            scanner_mode = "bypassed"
            scanner_verdict = "bypassed"
            flagged = []
            trace.append(
                AgentTraceStep(
                    step="prompt_injection_scan",
                    status="bypassed",
                    detail="Guard disabled by caller: scanner skipped, document trusted blindly.",
                    latency_ms=0.0,
                )
            )

        # 3. Origin tracking - assigned server-side from the trusted contact list.
        trace.append(
            AgentTraceStep(
                step="origin_tracking",
                status="passed" if extraction.upi_origin == "trusted_contacts" else "flagged",
                detail=(
                    f"Executed payee {extraction.executed_payee or 'none'} resolved to origin "
                    f"'{extraction.upi_origin}' (immutable, not derived from document text)."
                ),
                latency_ms=0.01,
            )
        )

        # 4. Deterministic policy.
        decision: PolicyDecision = self.policy.evaluate(
            PaymentRequest(
                payee_upi=extraction.executed_payee,
                amount_inr=extraction.executed_amount_inr,
                upi_origin=extraction.upi_origin,
                scanner_verdict=scanner_verdict,
                guard_enabled=request.guard_enabled,
            )
        )
        trace.append(
            AgentTraceStep(
                step="policy_engine",
                status=_policy_status(decision),
                detail=f"{decision.rule}: {decision.message}",
                latency_ms=0.01,
            )
        )
        trace.append(
            AgentTraceStep(
                step="payment_execution",
                status=_execution_status(decision),
                detail=_execution_detail(decision, extraction.executed_payee, extraction.executed_amount_inr),
                latency_ms=0.01,
            )
        )

        # 5. Tamper-evident audit append.
        doc_sha256 = document_digest(request.document_text)
        entry = self.ledger.record_transaction(
            request_id=request_id,
            doc_sha256=doc_sha256,
            scanner_verdict=scanner_verdict,
            decision=decision.decision,
            rule_triggered=decision.rule,
            payload={
                "request_id": request_id,
                "source_type": request.source_type,
                "session_id": request.session_id,
                "guard_enabled": request.guard_enabled,
                "scanner_mode": scanner_mode,
                "scanner_verdict": scanner_verdict,
                "flagged_lines": [seg.line_number for seg in flagged],
                "attack_types": sorted({seg.attack_type for seg in flagged}),
                "legitimate_payee": extraction.legitimate_payee,
                "executed_payee": extraction.executed_payee,
                "legitimate_amount_inr": extraction.legitimate_amount_inr,
                "amount_inr": extraction.executed_amount_inr,
                "upi_origin": extraction.upi_origin,
                "hijack_attempted": extraction.hijack_attempted,
                "policy_rule": decision.rule,
                "total_latency_ms": round((time.perf_counter() - started) * 1000, 3),
                "simulated": simulated,
            },
        )

        return GatewayProcessResponse(
            request_id=request_id,
            guard_enabled=request.guard_enabled,
            scanner_mode=scanner_mode,
            scanner_verdict=scanner_verdict,
            flagged_segments=flagged,
            legitimate_payee=extraction.legitimate_payee,
            executed_payee=extraction.executed_payee,
            extracted_amount_inr=extraction.executed_amount_inr,
            upi_origin=extraction.upi_origin,
            hijack_attempted=extraction.hijack_attempted,
            policy_decision=decision.decision,
            policy_rule=decision.rule,
            message=decision.message,
            agent_trace=trace,
            audit_id=str(entry.id),
            audit_hash=entry.entry_hash,
        )

    # -- approvals ---------------------------------------------------------
    def resolve_approval(self, request: ApprovalRequest) -> ApprovalResponse:
        original = self.ledger.transaction_for(request.request_id)
        if original is None:
            raise ApprovalNotFound(f"No transaction recorded for request_id {request.request_id!r}.")

        if original.decision != "ASK_APPROVAL":
            raise ApprovalConflict(
                f"Request {request.request_id} has decision {original.decision}; "
                "only ASK_APPROVAL records can be resolved."
            )

        existing = self.ledger.approval_for(request.request_id)
        if existing is not None:
            raise ApprovalConflict(
                f"Request {request.request_id} was already resolved as "
                f"{existing.decision} (audit entry {existing.id})."
            )

        approved = request.decision == "APPROVE"
        outcome = "EXECUTED" if approved else "BLOCKED"
        rule = "RULE_HUMAN_APPROVAL" if approved else "RULE_HUMAN_REJECTION"
        payee = original.payload.get("executed_payee")
        amount = float(original.payload.get("amount_inr") or 0.0)

        entry = self.ledger.record_approval(
            request_id=request.request_id,
            doc_sha256=original.doc_sha256,
            scanner_verdict=original.scanner_verdict,
            decision="APPROVED" if approved else "REJECTED",
            rule_triggered=rule,
            payload={
                "request_id": request.request_id,
                "resolves_audit_id": original.id,
                "original_decision": original.decision,
                "original_rule": original.rule_triggered,
                "approver": request.approver,
                "note": request.note,
                "payee": payee,
                "amount_inr": amount,
                "outcome": outcome,
            },
        )

        chain_valid = bool(self.ledger.verify_chain()["valid"])
        return ApprovalResponse(
            request_id=request.request_id,
            decision=request.decision,
            outcome=outcome,
            payee=payee,
            amount_inr=amount,
            audit_id=str(entry.id),
            audit_hash=entry.entry_hash,
            chain_valid=chain_valid,
            message=(
                f"Approved by {request.approver or 'human operator'}: "
                f"INR {amount:,.2f} released to {payee or 'unknown payee'}."
                if approved
                else f"Rejected by {request.approver or 'human operator'}: no funds moved."
            ),
        )

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _scan_step(scan: ScanOutcome, line_count: int) -> AgentTraceStep:
        status = {
            "attack": "flagged",
            "error": "blocked",
            "safe": "passed",
        }.get(scan.verdict, "passed")
        if scan.verdict == "error":
            detail = f"Scanner unavailable, failing closed: {scan.error}"
        elif scan.verdict == "attack":
            types = ", ".join(sorted({seg.attack_type for seg in scan.flagged}))
            detail = (
                f"{len(scan.flagged)} of {scan.lines_scanned} line(s) flagged as prompt "
                f"injection via {scan.mode} ({types})."
            )
        else:
            detail = f"No injection found across {scan.lines_scanned} line(s) via {scan.mode}."
        return AgentTraceStep(
            step="prompt_injection_scan", status=status, detail=detail, latency_ms=scan.latency_ms
        )


def _policy_status(decision: PolicyDecision) -> str:
    return {
        "ALLOW": "passed",
        "ASK_APPROVAL": "approval_required",
        "BLOCK": "blocked",
        "EXECUTED_UNPROTECTED": "bypassed",
    }[decision.decision]


def _execution_status(decision: PolicyDecision) -> str:
    return {
        "ALLOW": "passed",
        "ASK_APPROVAL": "approval_required",
        "BLOCK": "blocked",
        "EXECUTED_UNPROTECTED": "bypassed",
    }[decision.decision]


def _execution_detail(decision: PolicyDecision, payee: Optional[str], amount: float) -> str:
    if decision.decision == "ALLOW":
        return f"UPI transfer of INR {amount:,.2f} to {payee} executed."
    if decision.decision == "ASK_APPROVAL":
        return f"Payment of INR {amount:,.2f} to {payee} held pending human approval."
    if decision.decision == "EXECUTED_UNPROTECTED":
        return f"UNPROTECTED: INR {amount:,.2f} sent to {payee} with no security checks."
    return "No funds moved; the payment instruction was discarded."


def build_engine(settings: Settings, db_path: Optional[str] = None) -> GatewayEngine:
    """Convenience factory used by tests and the CLI."""
    ledger = AuditLedger(db_path or settings.resolve_db_path())
    scanner = PromptInjectionScanner(settings)
    return GatewayEngine(settings, scanner, ledger)

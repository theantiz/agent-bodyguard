"""AI Agent Bodyguard - FastAPI gateway.

    GET  /health                     service + scanner + ledger status
    POST /v1/gateway/process         screen an untrusted document, decide, audit
    POST /v1/gateway/approve         resolve an ASK_APPROVAL record
    GET  /v1/audit/logs              recent ledger entries + live chain verification
    GET  /v1/simulation/scenarios    the 8 built-in red-team scenarios
    POST /v1/simulation/run          guard OFF vs guard ON battle report
"""

from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager
from typing import AsyncIterator, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import __version__
from app.audit import AuditLedger
from app.config import Settings, get_settings
from app.engine import ApprovalConflict, ApprovalNotFound, GatewayEngine
from app.logging_config import configure_logging
from app.middleware import RequestContextMiddleware
from app.red_team import list_scenarios, run_battle
from app.schemas import (
    ApprovalRequest,
    ApprovalResponse,
    AuditLogsResponse,
    GatewayProcessRequest,
    GatewayProcessResponse,
    HealthResponse,
    SimulationRunRequest,
    SimulationRunResponse,
)
from app.scanner import PromptInjectionScanner

logger = logging.getLogger("bodyguard.app")

SERVICE_NAME = "ai-agent-bodyguard"


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        configure_logging()
        scanner = PromptInjectionScanner(settings)
        await scanner.start()
        ledger = AuditLedger(settings.resolve_db_path())
        application.state.settings = settings
        application.state.scanner = scanner
        application.state.ledger = ledger
        application.state.engine = GatewayEngine(settings, scanner, ledger)
        application.state.started_at = time.time()

        logger.info(
            "service_started",
            extra={
                "service": SERVICE_NAME,
                "version": __version__,
                "scanner_mode": settings.scanner_mode,
                "adaption_connected": settings.adaption_configured,
                "audit_db": str(ledger.db_path),
                "trusted_payees": len(settings.trusted_payees),
            },
        )
        try:
            yield
        finally:
            await scanner.aclose()
            ledger.close()
            logger.info("service_stopped", extra={"service": SERVICE_NAME})

    application = FastAPI(
        title="AI Agent Bodyguard",
        version=__version__,
        summary=(
            "AI security gateway that stops indirect prompt injection and unauthorized "
            "UPI fund transfers before an autonomous payment agent moves money."
        ),
        description=(
            "Screens untrusted documents (invoices, WhatsApp notes, emails, OCR dumps) for "
            "prompt injection in English, Hinglish and Kanglish, tracks the true origin of "
            "every payee, applies a deterministic money policy, and writes every decision to "
            "a tamper-evident SHA-256 hash chain.\n\n"
            "Runs fully offline: when `ADAPTION_ENDPOINT_URL` is unset the scanner uses the "
            "built-in deterministic multilingual rule engine."
        ),
        lifespan=lifespan,
        contact={"name": "AI Agent Bodyguard"},
        license_info={"name": "MIT"},
    )

    application.add_middleware(
        RequestContextMiddleware, rate_limit_per_min=settings.rate_limit_per_min, service=SERVICE_NAME
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-Request-ID", "X-Process-Time-Ms", "X-RateLimit-Remaining"],
    )

    # -- dependencies ------------------------------------------------------
    def get_engine(request: Request) -> GatewayEngine:
        engine = getattr(request.app.state, "engine", None)
        if engine is None:  # pragma: no cover - only when lifespan is skipped
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Gateway engine is not initialised yet.",
            )
        return engine

    def get_ledger(request: Request) -> AuditLedger:
        ledger = getattr(request.app.state, "ledger", None)
        if ledger is None:  # pragma: no cover
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Audit ledger is not initialised yet.",
            )
        return ledger

    def get_active_settings(request: Request) -> Settings:
        return getattr(request.app.state, "settings", settings)

    # -- error handlers ----------------------------------------------------
    @application.exception_handler(ApprovalNotFound)
    async def _not_found(_request: Request, exc: ApprovalNotFound) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @application.exception_handler(ApprovalConflict)
    async def _conflict(_request: Request, exc: ApprovalConflict) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    # -- routes ------------------------------------------------------------
    @application.get("/", tags=["meta"], summary="Service banner")
    async def root() -> dict[str, str]:
        return {
            "service": SERVICE_NAME,
            "version": __version__,
            "docs": "/docs",
            "health": "/health",
        }

    @application.get(
        "/health",
        response_model=HealthResponse,
        tags=["meta"],
        summary="Health, scanner mode and audit-chain integrity",
    )
    async def health(
        request: Request,
        ledger: AuditLedger = Depends(get_ledger),
        active: Settings = Depends(get_active_settings),
    ) -> HealthResponse:
        try:
            chain = ledger.verify_chain()
            chain_valid = bool(chain["valid"])
            entries = int(chain["entries"])
        except Exception:  # noqa: BLE001 - health must never crash
            logger.exception("audit_chain_verification_failed")
            chain_valid = False
            entries = 0

        return HealthResponse(
            status="ok" if chain_valid else "degraded",
            service=SERVICE_NAME,
            version=__version__,
            scanner_mode=active.scanner_mode,
            adaption_connected=active.adaption_configured,
            adaption_endpoint_configured=active.adaption_configured,
            trusted_payees=sorted(active.trusted_payees),
            max_auto_approve_inr=active.max_auto_approve_inr,
            max_hard_limit_inr=active.max_hard_limit_inr,
            audit_chain_valid=chain_valid,
            audit_entries=entries,
            uptime_s=round(time.time() - getattr(request.app.state, "started_at", time.time()), 3),
        )

    @application.post(
        "/v1/gateway/process",
        response_model=GatewayProcessResponse,
        tags=["gateway"],
        summary="Screen a document and decide whether the agent may pay",
        responses={
            200: {"description": "Decision returned (ALLOW / ASK_APPROVAL / BLOCK / EXECUTED_UNPROTECTED)"},
            422: {"description": "Invalid payload (blank or >8000 char document)"},
            429: {"description": "Rate limit exceeded"},
        },
    )
    async def process_document(
        payload: GatewayProcessRequest,
        request: Request,
        engine: GatewayEngine = Depends(get_engine),
    ) -> GatewayProcessResponse:
        request_id = getattr(request.state, "request_id", None)
        return await engine.process(payload, request_id=request_id)

    @application.post(
        "/v1/gateway/approve",
        response_model=ApprovalResponse,
        tags=["gateway"],
        summary="Approve or reject a payment held for human approval",
        responses={
            404: {"description": "Unknown request_id"},
            409: {"description": "Record is not awaiting approval, or already resolved"},
        },
    )
    async def approve(
        payload: ApprovalRequest,
        engine: GatewayEngine = Depends(get_engine),
    ) -> ApprovalResponse:
        return engine.resolve_approval(payload)

    @application.get(
        "/v1/audit/logs",
        response_model=AuditLogsResponse,
        tags=["audit"],
        summary="Recent audit entries with live hash-chain verification",
    )
    async def audit_logs(
        limit: int = Query(default=50, ge=1, le=200, description="Number of newest entries to return."),
        ledger: AuditLedger = Depends(get_ledger),
    ) -> AuditLogsResponse:
        entries = ledger.list_entries(limit=limit)
        chain = ledger.verify_chain_model()
        return AuditLogsResponse(count=len(entries), entries=entries, chain=chain)

    @application.get(
        "/v1/simulation/scenarios",
        tags=["simulation"],
        summary="List the built-in red-team scenarios",
    )
    async def simulation_scenarios() -> dict[str, object]:
        scenarios = list_scenarios()
        return {
            "count": len(scenarios),
            "languages": sorted({s.language for s in scenarios}),
            "scenarios": [s.model_dump() for s in scenarios],
        }

    @application.post(
        "/v1/simulation/run",
        response_model=SimulationRunResponse,
        tags=["simulation"],
        summary="Run one scenario or ALL of them, guard OFF vs guard ON",
        responses={404: {"description": "Unknown scenario id"}},
    )
    async def simulation_run(
        payload: SimulationRunRequest,
        engine: GatewayEngine = Depends(get_engine),
    ) -> SimulationRunResponse:
        try:
            return await run_battle(engine, payload.scenario_id)
        except KeyError as exc:
            raise HTTPException(
                status_code=404,
                detail=f"Unknown scenario_id {exc.args[0]!r}. GET /v1/simulation/scenarios.",
            ) from exc

    return application


app = create_app()

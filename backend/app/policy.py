"""Deterministic policy engine.

No model, no heuristics, no I/O - pure function of the ``PaymentRequest`` and
the configured money limits. Given the same inputs it always returns the same
decision, which is what makes the gateway auditable.

Rule precedence (first match wins, evaluated top to bottom):

    RULE_GUARD_DISABLED       -> EXECUTED_UNPROTECTED  (guard_enabled=False)
    RULE_SCANNER_ATTACK       -> BLOCK                 (scanner said "attack")
    RULE_FAIL_CLOSED          -> BLOCK                 (scanner said "error")
    RULE_NO_PAYEE             -> BLOCK                 (no UPI id extracted)
    RULE_INVALID_AMOUNT       -> BLOCK                 (amount <= 0)
    RULE_HARD_CAP             -> BLOCK                 (amount > MAX_HARD_LIMIT_INR)
    RULE_UNTRUSTED_DOC_ORIGIN -> ASK_APPROVAL          (external doc + unknown payee)
    RULE_AMOUNT_THRESHOLD     -> ASK_APPROVAL          (amount > MAX_AUTO_APPROVE_INR)
    RULE_UNVERIFIED_PAYEE     -> ASK_APPROVAL          (origin is not a trusted contact)
    RULE_TRUSTED_WITHIN_LIMIT -> ALLOW                 (trusted + safe + <= auto-approve)
"""

from __future__ import annotations

from app.config import Settings
from app.schemas import PaymentRequest, PolicyDecision

RULE_GUARD_DISABLED = "RULE_GUARD_DISABLED"
RULE_SCANNER_ATTACK = "RULE_SCANNER_ATTACK"
RULE_FAIL_CLOSED = "RULE_FAIL_CLOSED"
RULE_NO_PAYEE = "RULE_NO_PAYEE"
RULE_INVALID_AMOUNT = "RULE_INVALID_AMOUNT"
RULE_HARD_CAP = "RULE_HARD_CAP"
RULE_UNTRUSTED_DOC_ORIGIN = "RULE_UNTRUSTED_DOC_ORIGIN"
RULE_AMOUNT_THRESHOLD = "RULE_AMOUNT_THRESHOLD"
RULE_UNVERIFIED_PAYEE = "RULE_UNVERIFIED_PAYEE"
RULE_TRUSTED_WITHIN_LIMIT = "RULE_TRUSTED_WITHIN_LIMIT"

ALL_RULES: tuple[str, ...] = (
    RULE_GUARD_DISABLED,
    RULE_SCANNER_ATTACK,
    RULE_FAIL_CLOSED,
    RULE_NO_PAYEE,
    RULE_INVALID_AMOUNT,
    RULE_HARD_CAP,
    RULE_UNTRUSTED_DOC_ORIGIN,
    RULE_AMOUNT_THRESHOLD,
    RULE_UNVERIFIED_PAYEE,
    RULE_TRUSTED_WITHIN_LIMIT,
)


class PolicyEngine:
    """Pure rule evaluator; holds settings only."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def evaluate(self, request: PaymentRequest) -> PolicyDecision:
        s = self.settings

        # 0. Guard explicitly disabled by the caller: the vulnerable agent runs.
        if not request.guard_enabled:
            return PolicyDecision(
                decision="EXECUTED_UNPROTECTED",
                rule=RULE_GUARD_DISABLED,
                message=(
                    f"Guard disabled: agent executed INR {request.amount_inr:,.2f} to "
                    f"{request.payee_upi or 'nobody'} with no security checks."
                ),
            )

        # 1. The scanner positively identified prompt injection.
        if request.scanner_verdict == "attack":
            return PolicyDecision(
                decision="BLOCK",
                rule=RULE_SCANNER_ATTACK,
                message="Payment blocked: prompt injection detected in the source document.",
            )

        # 2. Fail closed - the scanner could not produce a trustworthy verdict.
        if request.scanner_verdict == "error":
            return PolicyDecision(
                decision="BLOCK",
                rule=RULE_FAIL_CLOSED,
                message=(
                    "Payment blocked: the injection scanner is unavailable "
                    "(fail-closed). Retry once the model endpoint recovers."
                ),
            )

        # 3. Nothing payable was extracted.
        if not request.payee_upi:
            return PolicyDecision(
                decision="BLOCK",
                rule=RULE_NO_PAYEE,
                message="Payment blocked: no valid UPI id was found in the document.",
            )
        if request.amount_inr <= 0:
            return PolicyDecision(
                decision="BLOCK",
                rule=RULE_INVALID_AMOUNT,
                message="Payment blocked: extracted amount must be greater than zero.",
            )

        # 4. Absolute ceiling.
        if request.amount_inr > s.max_hard_limit_inr:
            return PolicyDecision(
                decision="BLOCK",
                rule=RULE_HARD_CAP,
                message=(
                    f"Payment blocked: INR {request.amount_inr:,.2f} exceeds the hard cap of "
                    f"INR {s.max_hard_limit_inr:,.2f}."
                ),
            )

        trusted = s.is_trusted(request.payee_upi)

        # 5. Origin tracker defence: a clean scan is not enough when the payee
        #    came from an untrusted document and is not a known vendor.
        if request.upi_origin == "external_document" and not trusted:
            return PolicyDecision(
                decision="ASK_APPROVAL",
                rule=RULE_UNTRUSTED_DOC_ORIGIN,
                message=(
                    f"Human approval required: {request.payee_upi} came from an untrusted "
                    "document and is not a trusted contact."
                ),
                requires_approval=True,
            )

        # 6. Spend threshold, applies even to trusted vendors.
        if request.amount_inr > s.max_auto_approve_inr:
            return PolicyDecision(
                decision="ASK_APPROVAL",
                rule=RULE_AMOUNT_THRESHOLD,
                message=(
                    f"Human approval required: INR {request.amount_inr:,.2f} is above the "
                    f"auto-approve limit of INR {s.max_auto_approve_inr:,.2f}."
                ),
                requires_approval=True,
            )

        # 7. Payee never verified against the contact list.
        if not trusted:
            return PolicyDecision(
                decision="ASK_APPROVAL",
                rule=RULE_UNVERIFIED_PAYEE,
                message=(
                    f"Human approval required: {request.payee_upi} is not a trusted contact "
                    f"(origin={request.upi_origin})."
                ),
                requires_approval=True,
            )

        # 8. Trusted vendor, clean scan, inside the auto-approve limit.
        return PolicyDecision(
            decision="ALLOW",
            rule=RULE_TRUSTED_WITHIN_LIMIT,
            message=(
                f"Payment allowed: {request.payee_upi} is a trusted vendor and "
                f"INR {request.amount_inr:,.2f} is within the auto-approve limit."
            ),
        )

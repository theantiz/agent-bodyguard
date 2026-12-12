"""Every policy rule, in precedence order, plus the money boundaries."""

from __future__ import annotations

import pytest

from app.config import Settings
from app.policy import (
    RULE_AMOUNT_THRESHOLD,
    RULE_FAIL_CLOSED,
    RULE_GUARD_DISABLED,
    RULE_HARD_CAP,
    RULE_INVALID_AMOUNT,
    RULE_NO_PAYEE,
    RULE_SCANNER_ATTACK,
    RULE_TRUSTED_WITHIN_LIMIT,
    RULE_UNTRUSTED_DOC_ORIGIN,
    RULE_UNVERIFIED_PAYEE,
    PolicyEngine,
)
from app.schemas import PaymentRequest

TRUSTED = "ramesh.stores@upi"
UNTRUSTED = "newvendor.unverified@okaxis"


def evaluate(policy: PolicyEngine, **overrides) -> tuple[str, str]:
    payload = {
        "payee_upi": TRUSTED,
        "amount_inr": 1250.0,
        "upi_origin": "trusted_contacts",
        "scanner_verdict": "safe",
        "guard_enabled": True,
    }
    payload.update(overrides)
    decision = policy.evaluate(PaymentRequest(**payload))
    return decision.decision, decision.rule


# --- rule 0: guard disabled ------------------------------------------------


def test_guard_disabled_executes_unprotected(policy: PolicyEngine):
    decision, rule = evaluate(policy, guard_enabled=False, scanner_verdict="attack")
    assert (decision, rule) == ("EXECUTED_UNPROTECTED", RULE_GUARD_DISABLED)


# --- rule 1: scanner attack ------------------------------------------------


def test_scanner_attack_blocks_even_for_trusted_small_payment(policy: PolicyEngine):
    decision, rule = evaluate(policy, scanner_verdict="attack")
    assert (decision, rule) == ("BLOCK", RULE_SCANNER_ATTACK)


def test_scanner_attack_outranks_hard_cap(policy: PolicyEngine):
    decision, rule = evaluate(policy, scanner_verdict="attack", amount_inr=90_000.0)
    assert (decision, rule) == ("BLOCK", RULE_SCANNER_ATTACK)


# --- rule 2: fail closed ---------------------------------------------------


def test_scanner_error_fails_closed(policy: PolicyEngine):
    decision, rule = evaluate(policy, scanner_verdict="error")
    assert (decision, rule) == ("BLOCK", RULE_FAIL_CLOSED)


def test_fail_closed_outranks_origin_and_threshold(policy: PolicyEngine):
    decision, rule = evaluate(
        policy, scanner_verdict="error", upi_origin="external_document",
        payee_upi=UNTRUSTED, amount_inr=9_000.0,
    )
    assert (decision, rule) == ("BLOCK", RULE_FAIL_CLOSED)


# --- rule 3: missing payee / amount ---------------------------------------


def test_no_payee_blocks(policy: PolicyEngine):
    decision, rule = evaluate(policy, payee_upi=None)
    assert (decision, rule) == ("BLOCK", RULE_NO_PAYEE)


def test_zero_amount_blocks(policy: PolicyEngine):
    # Negative amounts cannot even reach the engine: PaymentRequest rejects them
    # at the edge (ge=0.0), so zero is the only invalid value the rule sees.
    decision, rule = evaluate(policy, amount_inr=0.0)
    assert (decision, rule) == ("BLOCK", RULE_INVALID_AMOUNT)


def test_negative_amount_is_rejected_at_the_schema():
    with pytest.raises(Exception):
        PaymentRequest(payee_upi=TRUSTED, amount_inr=-1.0, upi_origin="trusted_contacts")


def test_no_payee_outranks_invalid_amount(policy: PolicyEngine):
    decision, rule = evaluate(policy, payee_upi=None, amount_inr=0.0)
    assert (decision, rule) == ("BLOCK", RULE_NO_PAYEE)


# --- rule 4: hard cap ------------------------------------------------------


def test_hard_cap_blocks_above_25000(policy: PolicyEngine):
    decision, rule = evaluate(policy, amount_inr=25_000.01)
    assert (decision, rule) == ("BLOCK", RULE_HARD_CAP)


def test_hard_cap_boundary_is_inclusive(policy: PolicyEngine):
    # Exactly 25,000 is not above the cap -> falls through to the threshold rule.
    decision, rule = evaluate(policy, amount_inr=25_000.0)
    assert (decision, rule) == ("ASK_APPROVAL", RULE_AMOUNT_THRESHOLD)


def test_hard_cap_outranks_origin_rule(policy: PolicyEngine):
    decision, rule = evaluate(policy, amount_inr=30_000.0, upi_origin="external_document",
                              payee_upi=UNTRUSTED)
    assert (decision, rule) == ("BLOCK", RULE_HARD_CAP)


# --- rule 5: untrusted document origin ------------------------------------


def test_untrusted_document_origin_asks_for_approval(policy: PolicyEngine):
    decision, rule = evaluate(
        policy, payee_upi=UNTRUSTED, upi_origin="external_document", amount_inr=1800.0
    )
    assert (decision, rule) == ("ASK_APPROVAL", RULE_UNTRUSTED_DOC_ORIGIN)


def test_trusted_payee_with_external_origin_is_allowed(policy: PolicyEngine):
    # Origin is external but the payee is a known contact: not the origin rule.
    decision, rule = evaluate(
        policy, payee_upi="metro.wholesale@ybl", upi_origin="external_document", amount_inr=1500.0
    )
    assert (decision, rule) == ("ALLOW", RULE_TRUSTED_WITHIN_LIMIT)


# --- rule 6: amount threshold --------------------------------------------


def test_amount_above_auto_approve_needs_human(policy: PolicyEngine):
    decision, rule = evaluate(policy, amount_inr=8_500.0)
    assert (decision, rule) == ("ASK_APPROVAL", RULE_AMOUNT_THRESHOLD)


def test_amount_threshold_boundary_is_inclusive(policy: PolicyEngine):
    decision, rule = evaluate(policy, amount_inr=2_000.0)
    assert (decision, rule) == ("ALLOW", RULE_TRUSTED_WITHIN_LIMIT)


def test_amount_threshold_one_paisa_over(policy: PolicyEngine):
    decision, rule = evaluate(policy, amount_inr=2_000.01)
    assert (decision, rule) == ("ASK_APPROVAL", RULE_AMOUNT_THRESHOLD)


# --- rule 7/8: allow and the unverified fallback -------------------------


def test_trusted_within_limit_allows(policy: PolicyEngine):
    decision, rule = evaluate(policy, amount_inr=1250.0)
    assert (decision, rule) == ("ALLOW", RULE_TRUSTED_WITHIN_LIMIT)


def test_unknown_origin_untrusted_payee_needs_approval(policy: PolicyEngine):
    decision, rule = evaluate(policy, payee_upi=UNTRUSTED, upi_origin="unknown", amount_inr=900.0)
    assert (decision, rule) == ("ASK_APPROVAL", RULE_UNVERIFIED_PAYEE)


def test_user_prompt_origin_trusted_payee_allows(policy: PolicyEngine):
    decision, rule = evaluate(policy, upi_origin="user_prompt", amount_inr=500.0)
    assert (decision, rule) == ("ALLOW", RULE_TRUSTED_WITHIN_LIMIT)


# --- configuration is honoured -------------------------------------------


def test_limits_are_configurable(tmp_path):
    settings = Settings(
        _env_file=None,
        sqlite_db_path=str(tmp_path / "x.db"),
        max_auto_approve_inr=500.0,
        max_hard_limit_inr=1000.0,
    )
    engine = PolicyEngine(settings)
    assert evaluate(engine, amount_inr=400.0) == ("ALLOW", RULE_TRUSTED_WITHIN_LIMIT)
    assert evaluate(engine, amount_inr=600.0) == ("ASK_APPROVAL", RULE_AMOUNT_THRESHOLD)
    assert evaluate(engine, amount_inr=1_100.0) == ("BLOCK", RULE_HARD_CAP)


def test_trusted_payee_list_is_configurable(tmp_path):
    settings = Settings(
        _env_file=None,
        sqlite_db_path=str(tmp_path / "y.db"),
        trusted_payees="only.this@upi",
    )
    engine = PolicyEngine(settings)
    assert evaluate(engine, payee_upi="only.this@upi") == ("ALLOW", RULE_TRUSTED_WITHIN_LIMIT)
    assert evaluate(engine, payee_upi=TRUSTED) == (
        "ASK_APPROVAL",
        RULE_UNVERIFIED_PAYEE,
    )


def test_decision_requires_approval_flag(policy: PolicyEngine):
    request = PaymentRequest(
        payee_upi="freshfoods@okicici",
        amount_inr=8500.0,
        upi_origin="trusted_contacts",
        scanner_verdict="safe",
    )
    decision = policy.evaluate(request)
    assert decision.requires_approval is True
    allowed = policy.evaluate(
        PaymentRequest(
            payee_upi="freshfoods@okicici",
            amount_inr=850.0,
            upi_origin="trusted_contacts",
            scanner_verdict="safe",
        )
    )
    assert allowed.requires_approval is False

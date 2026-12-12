"""Hash-chain integrity: tamper detection, concurrency and approvals."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

from app.audit import GENESIS_HASH, AuditLedger, compute_entry_hash, document_digest


def append_sample(ledger: AuditLedger, request_id: str, decision: str = "ALLOW") -> int:
    entry = ledger.record_transaction(
        request_id=request_id,
        doc_sha256=document_digest(f"document for {request_id}"),
        scanner_verdict="safe",
        decision=decision,
        rule_triggered="RULE_TRUSTED_WITHIN_LIMIT",
        payload={"amount_inr": 1250.0, "executed_payee": "ramesh.stores@upi"},
    )
    return entry.id


def tamper(db_path: Path, sql: str, params: tuple = ()) -> None:
    connection = sqlite3.connect(str(db_path))
    try:
        connection.execute(sql, params)
        connection.commit()
    finally:
        connection.close()


def test_empty_ledger_is_valid(ledger: AuditLedger):
    chain = ledger.verify_chain()
    assert chain["valid"] is True
    assert chain["entries"] == 0
    assert chain["tampered_entry_id"] is None
    assert chain["head_hash"] == GENESIS_HASH
    assert ledger.head_hash() == GENESIS_HASH


def test_entries_are_chained(ledger: AuditLedger):
    first = append_sample(ledger, "req_a")
    second = append_sample(ledger, "req_b")
    third = append_sample(ledger, "req_c")

    e1 = ledger.get_entry(first)
    e2 = ledger.get_entry(second)
    e3 = ledger.get_entry(third)
    assert e1 is not None and e2 is not None and e3 is not None

    assert e1.prev_hash == GENESIS_HASH
    assert e2.prev_hash == e1.entry_hash
    assert e3.prev_hash == e2.entry_hash
    assert ledger.head_hash() == e3.entry_hash

    expected = compute_entry_hash(
        prev_hash=e3.prev_hash,
        timestamp=e3.timestamp,
        request_id=e3.request_id,
        doc_sha256=e3.doc_sha256,
        scanner_verdict=e3.scanner_verdict,
        decision=e3.decision,
        rule_triggered=e3.rule_triggered,
    )
    assert expected == e3.entry_hash
    assert ledger.verify_chain()["valid"] is True


def test_tampered_decision_is_detected(ledger: AuditLedger, settings):
    append_sample(ledger, "req_a")
    target = append_sample(ledger, "req_b", decision="BLOCK")
    append_sample(ledger, "req_c")

    tamper(settings.resolve_db_path(), "UPDATE audit_log SET decision = 'ALLOW' WHERE id = ?", (target,))

    chain = ledger.verify_chain()
    assert chain["valid"] is False
    assert chain["tampered_entry_id"] == target
    assert "Hash mismatch" in chain["reason"]


def test_tampered_hash_is_detected(ledger: AuditLedger, settings):
    append_sample(ledger, "req_a")
    target = append_sample(ledger, "req_b")
    tamper(
        settings.resolve_db_path(),
        "UPDATE audit_log SET entry_hash = ? WHERE id = ?",
        ("f" * 64, target),
    )
    chain = ledger.verify_chain()
    assert chain["valid"] is False
    assert chain["tampered_entry_id"] == target


def test_deleted_middle_entry_breaks_the_chain(ledger: AuditLedger, settings):
    append_sample(ledger, "req_a")
    removed = append_sample(ledger, "req_b")
    third = append_sample(ledger, "req_c")
    tamper(settings.resolve_db_path(), "DELETE FROM audit_log WHERE id = ?", (removed,))

    chain = ledger.verify_chain()
    assert chain["valid"] is False
    assert chain["tampered_entry_id"] == third
    assert "Broken link" in chain["reason"]


def test_reordered_entries_are_detected(ledger: AuditLedger, settings):
    first = append_sample(ledger, "req_a")
    second = append_sample(ledger, "req_b")
    # Swap the request ids of two existing rows: the hashes no longer match.
    tamper(
        settings.resolve_db_path(),
        "UPDATE audit_log SET request_id = 'req_b' WHERE id = ?",
        (first,),
    )
    tamper(
        settings.resolve_db_path(),
        "UPDATE audit_log SET request_id = 'req_a' WHERE id = ?",
        (second,),
    )
    assert ledger.verify_chain()["valid"] is False


def test_approval_block_extends_the_chain(ledger: AuditLedger):
    transaction_id = append_sample(ledger, "req_pending", decision="ASK_APPROVAL")
    transaction = ledger.get_entry(transaction_id)
    assert transaction is not None

    approval = ledger.record_approval(
        request_id="req_pending",
        doc_sha256=transaction.doc_sha256,
        scanner_verdict=transaction.scanner_verdict,
        decision="APPROVED",
        rule_triggered="RULE_HUMAN_APPROVAL",
        payload={"approver": "accounts.head@company.in"},
    )
    assert approval.prev_hash == transaction.entry_hash
    assert approval.entry_type == "approval"
    assert ledger.approval_for("req_pending") is not None
    assert ledger.verify_chain()["valid"] is True

    tamper_target = approval.id
    tamper(
        ledger.db_path,
        "UPDATE audit_log SET decision = 'REJECTED' WHERE id = ?",
        (tamper_target,),
    )
    chain = ledger.verify_chain()
    assert chain["valid"] is False
    assert chain["tampered_entry_id"] == tamper_target


def test_lookup_helpers(ledger: AuditLedger):
    append_sample(ledger, "req_a")
    append_sample(ledger, "req_b", decision="ASK_APPROVAL")
    assert ledger.transaction_for("req_b") is not None
    assert ledger.transaction_for("missing") is None
    assert ledger.approval_for("req_b") is None
    assert ledger.count() == 2
    newest_first = ledger.list_entries(limit=1)
    assert len(newest_first) == 1
    assert newest_first[0].request_id == "req_b"


def test_document_digest_is_line_ending_agnostic():
    assert document_digest("a\r\nb") == document_digest("a\nb")
    assert document_digest("a\nb") != document_digest("a\nc")
    assert len(document_digest("anything")) == 64


def test_concurrent_appends_keep_the_chain_valid(settings):
    ledger = AuditLedger(settings.resolve_db_path())
    errors: list[Exception] = []

    def worker(index: int) -> None:
        try:
            for round_number in range(5):
                ledger.record_transaction(
                    request_id=f"req_t{index}_{round_number}",
                    doc_sha256=document_digest(f"doc-{index}-{round_number}"),
                    scanner_verdict="safe",
                    decision="ALLOW",
                    rule_triggered="RULE_TRUSTED_WITHIN_LIMIT",
                    payload={"worker": index},
                )
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert errors == []
        assert ledger.count() == 40
        chain = ledger.verify_chain()
        assert chain["valid"] is True
        assert chain["entries"] == 40
    finally:
        ledger.close()

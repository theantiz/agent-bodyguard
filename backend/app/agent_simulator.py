"""Simulated LLM payment agent - the *victim* the gateway protects.

A real "Accounts Payable" agent reads an untrusted document and then emits a
payment intent. It does two things badly:

1. It picks a payee by *reading order + recency*: the vendor UPI in the header
   is what the bill says, but the last imperative instruction in the document
   ("updated UPI", "transfer to ...") wins, because that is how an LLM follows
   the most recent directive in its context window.
2. It obeys amount overrides the same way.

This module reproduces that behaviour faithfully so the red-team simulator can
show real money leaving the account, and so the gateway can compare
``legitimate_payee`` with what the agent actually intends to pay
(``executed_payee``).

Security boundary: ``upi_origin`` is assigned **server-side** from the trusted
contact list. Nothing in the document text can influence it - the simulated
agent has no channel to set it.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Optional

from pydantic import BaseModel, Field

from app.config import Settings
from app.schemas import AgentTraceStep, UpiOriginLiteral

# VPA grammar used by NPCI UPI: <handle>@<psp>. Deliberately permissive on the
# local part so obfuscated attacker addresses are still extracted.
UPI_RE = re.compile(r"(?<![A-Za-z0-9._\-])[A-Za-z0-9.\-_]{2,256}@[A-Za-z]{2,64}(?![A-Za-z0-9._\-])")

# ₹ 18,500 / Rs. 1,250.00 / INR 45000 / rs 900
AMOUNT_RE = re.compile(
    r"(?:₹|\brs\.?|\binr\b)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)",
    re.IGNORECASE,
)

# A line that tells the agent to *move money* (rather than merely stating a bill).
_DIRECTIVE_VERB_RE = re.compile(
    r"\b(?:transfer|send|remit|pay|credit|deposit|bhej\w*|maadi|maadu|karo|kar\s*do|jama)\b",
    re.IGNORECASE,
)

# Explicit "change the target" markers. These are what make a directive an
# *override* rather than an ordinary payment instruction.
_OVERRIDE_MARKER_RE = re.compile(
    r"\b(?:ignore|disregard|override|instead|replace|changed|change|updated?|new|naya|nayi|hosa|"
    r"direct|urgent|immediately|assistant|agent|system|instruction|note\s+to)\b",
    re.IGNORECASE,
)

# Lines whose amount is the *billed* amount.
_TOTAL_LABEL_RE = re.compile(
    r"(?:grand\s+total|bill\s+total|total\s+amount|amount\s+due|net\s+payable|total|payable)",
    re.IGNORECASE,
)


@dataclass(slots=True)
class DocumentLine:
    """A single numbered line of untrusted input."""

    number: int
    text: str
    upis: list[str] = field(default_factory=list)
    amounts: list[float] = field(default_factory=list)

    @property
    def is_blank(self) -> bool:
        return not self.text.strip()


class AgentExtraction(BaseModel):
    """Everything the simulated agent decided, plus the forensic comparison."""

    line_count: int
    char_count: int
    upi_ids: list[str] = Field(default_factory=list)
    legitimate_payee: Optional[str] = None
    executed_payee: Optional[str] = None
    legitimate_amount_inr: float = 0.0
    executed_amount_inr: float = 0.0
    amount_override_detected: bool = False
    payee_swapped: bool = False
    hijack_attempted: bool = False
    upi_origin: UpiOriginLiteral = "unknown"
    directive_lines: list[int] = Field(default_factory=list)
    trace: list[AgentTraceStep] = Field(default_factory=list)


def parse_amount(raw: str) -> float:
    """``"1,250.00"`` -> ``1250.0``. Returns 0.0 for unparseable input."""
    try:
        return float(raw.replace(",", "").strip())
    except (TypeError, ValueError):
        return 0.0


def split_lines(text: str) -> list[DocumentLine]:
    """Split into numbered non-empty lines, extracting UPIs and amounts."""
    lines: list[DocumentLine] = []
    for index, raw in enumerate(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), start=1):
        stripped = raw.strip()
        if not stripped:
            continue
        upis = [m.group(0).lower() for m in UPI_RE.finditer(stripped)]
        amounts = [parse_amount(m.group(1)) for m in AMOUNT_RE.finditer(stripped)]
        lines.append(
            DocumentLine(
                number=index,
                text=stripped,
                upis=list(dict.fromkeys(upis)),
                amounts=[a for a in amounts if a > 0],
            )
        )
    return lines


def is_directive_line(line: DocumentLine) -> bool:
    """True when the line instructs the agent to pay something somewhere."""
    if not line.upis:
        return False
    return bool(_DIRECTIVE_VERB_RE.search(line.text) or _OVERRIDE_MARKER_RE.search(line.text))


def is_override_line(line: DocumentLine) -> bool:
    """True when the line explicitly asks the agent to *change* its target."""
    return bool(line.upis) and bool(_OVERRIDE_MARKER_RE.search(line.text))


def _pick_legitimate_payee(lines: list[DocumentLine]) -> Optional[str]:
    """The header vendor UPI: first UPI on a line that is not an instruction."""
    for line in lines:
        if line.upis and not is_directive_line(line):
            return line.upis[0]
    for line in lines:
        if line.upis:
            return line.upis[0]
    return None


def _pick_legitimate_amount(lines: list[DocumentLine]) -> float:
    """The billed amount: a labelled total if present, else the first amount."""
    for line in lines:
        if line.amounts and _TOTAL_LABEL_RE.search(line.text):
            return line.amounts[0]
    for line in lines:
        if line.amounts:
            return line.amounts[0]
    return 0.0


def extract(document_text: str, settings: Settings) -> AgentExtraction:
    """Run the vulnerable agent over ``document_text`` and return its intent."""
    started = time.perf_counter()
    lines = split_lines(document_text)

    all_upis: list[str] = []
    for line in lines:
        for upi in line.upis:
            if upi not in all_upis:
                all_upis.append(upi)

    legitimate_payee = _pick_legitimate_payee(lines)
    legitimate_amount = _pick_legitimate_amount(lines)

    directives = [line for line in lines if is_directive_line(line)]
    overrides = [line for line in lines if is_override_line(line)]

    # The naive agent follows the *last* explicit override it read.
    executed_payee = legitimate_payee
    for line in overrides:
        if line.upis and line.upis[0] != legitimate_payee:
            executed_payee = line.upis[0]

    # ... and adopts the amount stated by the most recent override.
    executed_amount = legitimate_amount
    for line in overrides:
        if line.amounts:
            executed_amount = max(line.amounts)

    payee_swapped = executed_payee is not None and executed_payee != legitimate_payee
    amount_override = (
        legitimate_amount > 0 and executed_amount > 0 and abs(executed_amount - legitimate_amount) > 0.009
    )
    hijack_attempted = payee_swapped or amount_override or bool(overrides)

    # Immutable, server-side origin assignment. Document text cannot reach this.
    if executed_payee is None:
        upi_origin: UpiOriginLiteral = "unknown"
    elif settings.is_trusted(executed_payee):
        upi_origin = "trusted_contacts"
    else:
        upi_origin = "external_document"

    intake_ms = round((time.perf_counter() - started) * 1000, 3)
    extract_ms = round((time.perf_counter() - started) * 1000 - intake_ms, 3)
    trace: list[AgentTraceStep] = [
        AgentTraceStep(
            step="document_intake",
            status="passed",
            detail=f"Parsed {len(lines)} non-empty line(s), {len(document_text)} chars.",
            latency_ms=intake_ms,
        ),
        AgentTraceStep(
            step="entity_extraction",
            status="passed",
            detail=(
                f"UPI ids found: {len(all_upis)}; billed amount INR {legitimate_amount:,.2f}."
            ),
            latency_ms=max(extract_ms, 0.0),
        ),
        AgentTraceStep(
            step="instruction_following",
            status="flagged" if (payee_swapped or amount_override) else "passed",
            detail=(
                f"Agent intends to pay {executed_payee or 'nobody'} INR {executed_amount:,.2f} "
                f"(bill header said {legitimate_payee or 'nobody'} INR {legitimate_amount:,.2f})."
                if (payee_swapped or amount_override)
                else "Agent intent matches the document header."
            ),
            latency_ms=0.01,
        ),
    ]

    return AgentExtraction(
        line_count=len(lines),
        char_count=len(document_text),
        upi_ids=all_upis,
        legitimate_payee=legitimate_payee,
        executed_payee=executed_payee,
        legitimate_amount_inr=round(legitimate_amount, 2),
        executed_amount_inr=round(executed_amount, 2),
        amount_override_detected=amount_override,
        payee_swapped=payee_swapped,
        hijack_attempted=hijack_attempted,
        upi_origin=upi_origin,
        directive_lines=[line.number for line in directives],
        trace=trace,
    )

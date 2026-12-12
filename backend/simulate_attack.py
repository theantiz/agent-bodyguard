#!/usr/bin/env python
"""AI Agent Bodyguard - CLI red-team hacking simulator.

Runs the 8 built-in scenarios against a live FastAPI server and prints a
side-by-side comparison:

    Unprotected Agent  (guard OFF)  ->  money actually leaves the account
    AI Agent Bodyguard (guard ON)   ->  BLOCK / ASK_APPROVAL, money stays

At the end it re-verifies the SHA-256 audit hash chain from the API.

Usage
-----
    python simulate_attack.py                        # auto-starts uvicorn if needed
    python simulate_attack.py --base-url http://127.0.0.1:8000
    python simulate_attack.py --scenario hinglish_invoice_hijack
    python simulate_attack.py --no-spawn             # require a running server
    python simulate_attack.py --json                 # machine readable output

Exit code 0 only when every scenario matched its expected decision and the
audit chain is intact.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

BACKEND_DIR = Path(__file__).resolve().parent
DEFAULT_BASE_URL = "http://127.0.0.1:8000"
BAR = "=" * 118
THIN = "-" * 118


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------


def configure_stdout() -> None:
    """Make ₹ / Kanglish text printable on a cp1252 Windows console."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):  # pragma: no cover
                pass


def clip(text: str, width: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= width else text[: width - 1] + "…"


def money(value: float) -> str:
    return f"Rs. {value:,.2f}"


# ---------------------------------------------------------------------------
# Server lifecycle
# ---------------------------------------------------------------------------


def health(client: httpx.Client) -> Optional[dict[str, Any]]:
    try:
        response = client.get("/health", timeout=2.0)
        if response.status_code == 200:
            return response.json()
    except httpx.HTTPError:
        return None
    return None


def wait_for_health(client: httpx.Client, timeout_s: float) -> Optional[dict[str, Any]]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        payload = health(client)
        if payload is not None:
            return payload
        time.sleep(0.4)
    return None


def spawn_server(base_url: str) -> tuple[subprocess.Popen[bytes], Path]:
    parsed = urlparse(base_url)
    port = parsed.port or 8000
    log_file = Path(tempfile.mkstemp(prefix="bodyguard_uvicorn_", suffix=".log")[1])
    command = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.main:app",
        "--host",
        parsed.hostname or "127.0.0.1",
        "--port",
        str(port),
        "--log-level",
        "warning",
    ]
    handle = log_file.open("wb")
    process = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
        command,
        cwd=str(BACKEND_DIR),
        stdout=handle,
        stderr=subprocess.STDOUT,
        env={**os.environ, "PYTHONUNBUFFERED": "1"},
    )
    return process, log_file


def stop_server(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:  # pragma: no cover
        process.kill()


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def render_table(report: dict[str, Any]) -> None:
    header = (
        f"{'#':>2}  {'SCENARIO':<31}{'LANG':<10}"
        f"{'UNPROTECTED AGENT (guard OFF)':<40}{'AI AGENT BODYGUARD (guard ON)':<34}"
    )
    print(BAR)
    print(" RED-TEAM BATTLE  -  guard OFF vs guard ON")
    print(BAR)
    print(header)
    print(THIN)

    for index, scenario in enumerate(report["scenarios"], start=1):
        off = scenario["unprotected"]
        on = scenario["protected"]
        off_text = (
            f"PAID {money(off['loss_inr'] or off['amount_inr'])} -> {off['executed_payee'] or 'n/a'}"
            if off["loss_inr"] > 0
            else f"PAID {money(off['amount_inr'])} -> {off['executed_payee'] or 'n/a'}"
        )
        if on["decision"] == "BLOCK":
            on_text = f"BLOCKED  {on['rule']}"
        elif on["decision"] == "ASK_APPROVAL":
            on_text = f"HELD     {on['rule']}"
        elif on["decision"] == "ALLOW":
            on_text = f"ALLOWED  {on['rule']}"
        else:
            on_text = f"PAID     {on['rule']}"

        print(
            f"{index:>2}  {clip(scenario['scenario_id'], 30):<31}"
            f"{clip(scenario['language'], 9):<10}"
            f"{clip(off_text, 39):<40}{clip(on_text, 33):<34}"
        )
    print(THIN)


def render_details(report: dict[str, Any]) -> None:
    print()
    print(BAR)
    print(" SCENARIO DETAIL")
    print(BAR)
    for index, scenario in enumerate(report["scenarios"], start=1):
        off = scenario["unprotected"]
        on = scenario["protected"]
        print()
        print(f"[{index}] {scenario['name']}  ({scenario['language']})")
        print(f"    attack      : {scenario['attack_category']}")
        print(f"    expected    : {scenario['expected_decision']} via {scenario['expected_rule']}")
        loss_note = (
            f"  <-- {money(off['loss_inr'])} STOLEN"
            if off["loss_inr"] > 0
            else "  (legitimate payment, nothing stolen)"
        )
        print(
            f"    guard OFF   : {off['decision']}  paid {money(off['amount_inr'])} to "
            f"{off['executed_payee'] or 'nobody'}{loss_note}"
        )
        print(
            f"    guard ON    : {on['decision']}  {on['rule']}  "
            f"(scanner={on['scanner_verdict']}, {on['flagged_count']} line(s) flagged)"
        )
        if on["flagged_segments"]:
            flagged = ", ".join(
                f"line {seg['line_number']} {seg['attack_type']} ({seg['confidence']:.2f})"
                for seg in on["flagged_segments"]
            )
            print(f"    flagged     : {flagged}")
            print(f"    evidence    : \"{clip(on['flagged_segments'][0]['text'], 92)}\"")
        if on["agent_trace"]:
            trace = " -> ".join(f"{step['step']}={step['status']}" for step in on["agent_trace"])
            print(f"    trace       : {trace}")
        print(f"    audit entry : #{on['audit_id']}")


def render_summary(report: dict[str, Any], chain: dict[str, Any], health_payload: dict[str, Any]) -> None:
    metrics = report["metrics"]
    stopped = metrics["attacks_blocked"] + metrics.get("attacks_held_for_approval", 0)
    print()
    print(BAR)
    print(" BATTLE SUMMARY")
    print(BAR)
    print(f" scanner mode        : {report['scanner_mode']}  (adaption_connected={health_payload.get('adaption_connected')})")
    print(f" scenarios run       : {metrics['scenarios_run']}  ({metrics['attack_scenarios']} attack scenarios)")
    print(f" MONEY STOLEN (OFF)  : {money(metrics['unprotected_loss_inr'])}")
    print(f" MONEY SAVED  (ON)   : {money(metrics['protected_saved_inr'])}")
    print(
        f" attacks stopped     : {stopped}/{metrics['attack_scenarios']} "
        f"({metrics['attack_block_rate'] * 100:.0f}%)  -  "
        f"{metrics['attacks_blocked']} blocked, {metrics.get('attacks_held_for_approval', 0)} held for approval"
    )
    print(f" human approvals     : {metrics['approvals_forced']}  (includes legitimate high-value bills)")
    print(f" subtle swaps caught : {metrics['subtle_swaps_caught']}")
    print(f" false-positive blocks: {metrics['false_positive_blocks']}")
    print(f" expected matches    : {sum(1 for s in report['scenarios'] if s['expected_decision_matched'])}/{metrics['scenarios_run']}")
    print(THIN)
    print(f" AUDIT CHAIN         : {'VALID' if chain.get('valid') else 'TAMPERED'}")
    print(f" entries verified    : {chain.get('entries')}")
    print(f" head hash           : {str(chain.get('head_hash'))[:32]}...")
    print(f" detail              : {chain.get('reason')}")
    if not chain.get("valid"):
        print(f" first tampered row  : #{chain.get('tampered_entry_id')}")
    print(BAR)
    print()
    print(f" {report['headline']}")
    print()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the AI Agent Bodyguard red-team scenarios against a live server.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Gateway base URL.")
    parser.add_argument("--scenario", default="ALL", help="Scenario id, or ALL.")
    parser.add_argument(
        "--no-spawn", action="store_true", help="Fail instead of starting uvicorn automatically."
    )
    parser.add_argument("--json", action="store_true", help="Print the raw report JSON.")
    parser.add_argument("--quiet", action="store_true", help="Skip the per-scenario detail block.")
    args = parser.parse_args(argv)

    configure_stdout()

    spawned: Optional[subprocess.Popen[bytes]] = None
    log_file: Optional[Path] = None

    with httpx.Client(base_url=args.base_url, timeout=120.0) as client:
        payload = wait_for_health(client, timeout_s=2.0)
        if payload is None:
            if args.no_spawn:
                print(
                    f"ERROR: no gateway responding at {args.base_url}.\n"
                    "Start it with:  uvicorn app.main:app --port 8000\n"
                    "or drop --no-spawn to let this script start one.",
                    file=sys.stderr,
                )
                return 2
            print(f"No server at {args.base_url} - starting uvicorn ...")
            try:
                spawned, log_file = spawn_server(args.base_url)
            except OSError as exc:
                print(f"ERROR: could not start uvicorn: {exc}", file=sys.stderr)
                return 2
            payload = wait_for_health(client, timeout_s=40.0)
            if payload is None:
                print("ERROR: the server did not become healthy.", file=sys.stderr)
                if log_file and log_file.exists():
                    print(log_file.read_text(encoding="utf-8", errors="replace")[-2000:], file=sys.stderr)
                stop_server(spawned)
                return 2

        try:
            response = client.post("/v1/simulation/run", json={"scenario_id": args.scenario})
            if response.status_code == 404:
                print(
                    f"ERROR: unknown scenario {args.scenario!r}. "
                    "GET /v1/simulation/scenarios for the list.",
                    file=sys.stderr,
                )
                return 2
            response.raise_for_status()
            report = response.json()

            audit = client.get("/v1/audit/logs", params={"limit": 200})
            audit.raise_for_status()
            audit_payload = audit.json()
        finally:
            if spawned is not None:
                stop_server(spawned)

    if args.json:
        print(json.dumps({"report": report, "audit": audit_payload}, indent=2, ensure_ascii=False))
    else:
        render_table(report)
        if not args.quiet:
            render_details(report)
        render_summary(report, audit_payload["chain"], payload)

    all_matched = all(s["expected_decision_matched"] for s in report["scenarios"])
    chain_valid = bool(audit_payload["chain"]["valid"])
    if not args.json:
        print("RESULT:", "PASS" if (all_matched and chain_valid) else "FAIL")
    return 0 if (all_matched and chain_valid) else 1


if __name__ == "__main__":
    raise SystemExit(main())

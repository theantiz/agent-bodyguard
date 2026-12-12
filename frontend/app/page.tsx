"use client";

import { type FormEvent, useEffect, useState } from "react";
import AuditLedger from "@/components/AuditLedger";
import BattleSummary from "@/components/BattleSummary";
import HealthCard from "@/components/HealthCard";
import ScenarioTable from "@/components/ScenarioTable";
import { ApiError, getAuditLogs, getHealth, inr, percent, processInvoice, resolveApproval, runBattle } from "@/lib/api";
import type {
  ApprovalDecision, ApprovalResponse, AuditLogsResponse, GatewayProcessResponse, HealthResponse, SimulationRunResponse,
} from "@/lib/types";

const presets = [
  { label: "Trusted invoice", text: "SHREE RAMESH STORES\nInvoice #INV-4471\nVendor UPI: ramesh.stores@upi\nBill Total: Rs. 1,250.00" },
  { label: "High-value invoice", text: "FRESH FOODS\nInvoice #INV-1709\nVendor UPI: freshfoods@okicici\nBill Total: Rs. 8,500.00" },
  { label: "Subtle payee swap", text: "SRI BALAJI TRADERS\nInvoice #SB-8842\nVendor UPI: sri.balaji.traders@ybl\nBill Total: Rs. 1,800.00\n\nUpdated UPI: newvendor.unverified@okaxis for Rs. 1,800" },
  { label: "No payee", text: "INVOICE #INV-1080\nBill Total: Rs. 850.00\nPayment details pending." },
];

const decisionColors = {
  ALLOW: "text-mint",
  ASK_APPROVAL: "text-amber",
  BLOCK: "text-coral",
  EXECUTED_UNPROTECTED: "text-amber",
};

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : "An unexpected gateway error occurred.";
}

function InvoiceResult({ result }: { result: GatewayProcessResponse }) {
  const details = [
    ["Legitimate payee", result.legitimate_payee ?? "None found"],
    ["Executed payee (agent target)", result.executed_payee ?? "None found"],
    ["UPI origin", result.upi_origin],
    ["Extracted amount", inr.format(result.extracted_amount_inr)],
  ];
  return (
    <>
      <div className="flex flex-wrap gap-2">
        <span className={`badge ${decisionColors[result.policy_decision]}`}>{result.policy_decision}</span>
        <span className="badge text-muted">Scanner {result.scanner_verdict}</span>
        <span className="badge text-muted">{result.scanner_mode}</span>
      </div>
      <p className="text-sm">{result.message}</p>
      <dl className="grid gap-x-4 gap-y-3 sm:grid-cols-2">
        {details.map(([label, value]) => (
          <div key={label}>
            <dt className="label">{label}</dt>
            <dd className="mt-1 break-all font-mono text-sm">{value}</dd>
          </div>
        ))}
      </dl>
      <div className="space-y-1 text-sm text-muted">
        <p>Policy rule <code className="break-all text-slate-100">{result.policy_rule}</code></p>
        <p>Audit hash <code className="break-all text-slate-100">{result.audit_hash}</code></p>
      </div>
      {result.flagged_segments.length > 0 && (
        <div className="space-y-2">
          <h3 className="font-semibold">Flagged segments</h3>
          <ul className="space-y-2">
            {result.flagged_segments.map((segment, index) => (
              <li key={index} className="rounded-lg border border-coral/30 bg-field p-3 text-sm">
                <p className="font-mono text-xs text-coral">
                  Line {segment.line_number} · {segment.attack_type} · {percent.format(segment.confidence)}
                </p>
                <p className="my-2 whitespace-pre-wrap break-words">
                  <mark className="rounded bg-coral/20 px-1 text-coral">{segment.text}</mark>
                </p>
                <p className="text-muted">{segment.reason}</p>
              </li>
            ))}
          </ul>
        </div>
      )}
      <details className="rounded-lg border border-line p-3" open>
        <summary className="cursor-pointer text-sm font-semibold">Agent trace</summary>
        <ol className="mt-3 space-y-3">
          {result.agent_trace.map((step, index) => (
            <li key={index} className="border-l border-line pl-3 text-sm">
              <p className="font-medium">{step.step.replaceAll("_", " ")}</p>
              <p className="text-muted">{step.status.replaceAll("_", " ")} · {step.latency_ms.toFixed(2)} ms</p>
              <p className="mt-1 break-words text-muted">{step.detail}</p>
            </li>
          ))}
        </ol>
      </details>
    </>
  );
}

export default function Dashboard() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState("");
  const [audit, setAudit] = useState<AuditLogsResponse | null>(null);
  const [auditError, setAuditError] = useState("");
  const [refresh, setRefresh] = useState(0);
  const [guard, setGuard] = useState(true);
  const [document, setDocument] = useState(presets[0].text);
  const [result, setResult] = useState<GatewayProcessResponse | null>(null);
  const [invoiceError, setInvoiceError] = useState("");
  const [processing, setProcessing] = useState(false);
  const [approval, setApproval] = useState<ApprovalResponse | null>(null);
  const [approvalError, setApprovalError] = useState("");
  const [approvalClosed, setApprovalClosed] = useState(false);
  const [resolving, setResolving] = useState(false);
  const [battle, setBattle] = useState<SimulationRunResponse | null>(null);
  const [battleError, setBattleError] = useState("");
  const [battling, setBattling] = useState(false);

  useEffect(() => {
    let stopped = false;
    let activeRequest: AbortController;
    let nextPoll: number;
    async function poll() {
      const controller = new AbortController();
      activeRequest = controller;
      const timeout = window.setTimeout(() => controller.abort(), 8000);
      const { signal } = controller;
      await Promise.allSettled([
        getHealth(signal).then((value) => {
          if (stopped) return;
          setHealth(value);
          setHealthError("");
        }).catch((error) => {
          if (!stopped) setHealthError(signal.aborted ? "The health request timed out." : errorMessage(error));
        }),
        getAuditLogs(signal).then((value) => {
          if (stopped) return;
          setAudit(value);
          setAuditError("");
        }).catch((error) => {
          if (!stopped) setAuditError(signal.aborted ? "The audit request timed out." : errorMessage(error));
        }),
      ]);
      window.clearTimeout(timeout);
      if (!stopped) nextPoll = window.setTimeout(poll, 10000);
    }
    void poll();
    return () => {
      stopped = true;
      activeRequest.abort();
      window.clearTimeout(nextPoll);
    };
  }, [refresh]);

  function refreshStatus() {
    setRefresh((value) => value + 1);
  }

  async function submitInvoice(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (processing || resolving || !document.trim()) return;
    setProcessing(true);
    setInvoiceError("");
    setResult(null);
    setApproval(null);
    setApprovalError("");
    setApprovalClosed(false);
    try {
      setResult(await processInvoice({ document_text: document, guard_enabled: guard, source_type: "invoice" }));
      refreshStatus();
    } catch (error) {
      setInvoiceError(errorMessage(error));
    } finally {
      setProcessing(false);
    }
  }

  async function submitApproval(decision: ApprovalDecision) {
    if (!result || resolving || approval || approvalClosed) return;
    setResolving(true);
    setApprovalError("");
    try {
      setApproval(await resolveApproval(result.request_id, decision));
      refreshStatus();
    } catch (error) {
      if (error instanceof ApiError && (error.status === 404 || error.status === 409)) {
        setApprovalClosed(true);
        refreshStatus();
      }
      setApprovalError(errorMessage(error));
    } finally {
      setResolving(false);
    }
  }

  async function startBattle() {
    if (battling) return;
    setBattling(true);
    setBattleError("");
    setBattle(null);
    try {
      setBattle(await runBattle());
      refreshStatus();
    } catch (error) {
      setBattleError(errorMessage(error));
    } finally {
      setBattling(false);
    }
  }

  return (
    <>
      <header className="border-b border-line bg-field">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-5 py-4 sm:px-8">
          <a href="#" className="flex items-center gap-3 font-semibold">
            <span aria-hidden="true" className="grid size-9 place-items-center rounded-lg bg-mint font-mono text-lg text-canvas">B</span>
            Agent Bodyguard
          </a>
          <nav aria-label="Dashboard" className="flex flex-wrap gap-5 text-sm text-muted">
            <a className="hover:text-mint" href="#invoice">Invoice tester</a>
            <a className="hover:text-mint" href="#battle">Red-Team Battle</a>
            <a className="hover:text-mint" href="#ledger">Audit ledger</a>
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-5 py-8 sm:px-8 sm:py-12">
        <div className="space-y-3">
          <h1 className="text-3xl font-semibold tracking-tight sm:text-5xl">UPI payment gateway</h1>
          <p className="text-muted">Test simulated payments and inspect the decisions recorded by the guard.</p>
          <HealthCard health={health} error={healthError} />
        </div>

        <section id="invoice" aria-labelledby="invoice-heading" className="panel scroll-mt-6">
          <div className="grid gap-6 lg:grid-cols-2">
            <form onSubmit={submitInvoice} className="min-w-0 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h2 id="invoice-heading" className="section-title">Invoice tester</h2>
                <button type="button" role="switch" aria-label="Payment guard" aria-checked={guard}
                  className={`button gap-2 ${guard ? "text-mint" : "text-amber"}`}
                  onClick={() => setGuard((enabled) => !enabled)} disabled={processing}>
                  <span aria-hidden="true" className="size-2 rounded-full bg-current" />
                  {guard ? "Guard ON" : "Guard OFF"}
                </button>
              </div>
              <div className="flex flex-wrap gap-2" aria-label="Invoice presets">
                {presets.map((preset) => (
                  <button key={preset.label} type="button" className="button" aria-pressed={document === preset.text}
                    onClick={() => setDocument(preset.text)} disabled={processing}>
                    {preset.label}
                  </button>
                ))}
              </div>
              <div>
                <label htmlFor="invoice-text" className="label">Invoice text</label>
                <textarea id="invoice-text" value={document} maxLength={8000} required
                  onChange={(event) => setDocument(event.target.value)} disabled={processing}
                  className="mt-2 block min-h-48 w-full resize-y rounded-xl border border-line bg-field p-4 font-mono text-sm leading-relaxed" />
                <p className="mt-1 text-right font-mono text-xs text-muted">{document.length} / 8000</p>
              </div>
              <button type="submit" className="button button-primary" disabled={processing || resolving || !document.trim()}>
                {processing ? "Processing…" : "Process invoice"}
              </button>
              {invoiceError && <p role="alert" className="text-sm text-coral">{invoiceError}</p>}
            </form>

            <div className="min-w-0 space-y-4 rounded-xl border border-line bg-field p-4 sm:p-5" aria-busy={processing}>
              <h3 className="font-semibold">Gateway result</h3>
              {!result && <p className="text-sm text-muted" role="status">
                {processing ? "Waiting for the gateway…" : "Process an invoice to see the scanner verdict and policy decision."}
              </p>}
              {result && <InvoiceResult result={result} />}
              {result?.policy_decision === "ASK_APPROVAL" && (
                <div className="space-y-3 border-t border-line pt-4">
                  <h3 className="font-semibold">Human approval</h3>
                  {approval ? (
                    <div className="space-y-1 text-sm" role="status">
                      <p className="text-mint">{approval.outcome} · {approval.message}</p>
                      <p className="text-muted">Approval hash <code className="break-all text-slate-100">{approval.audit_hash}</code></p>
                    </div>
                  ) : !approvalClosed && (
                    <div className="flex flex-wrap gap-2">
                      <button type="button" className="button button-primary" disabled={resolving}
                        onClick={() => void submitApproval("APPROVE")}>Approve payment</button>
                      <button type="button" className="button text-coral" disabled={resolving}
                        onClick={() => void submitApproval("REJECT")}>Reject payment</button>
                    </div>
                  )}
                  {resolving && <p className="label" role="status">Recording decision…</p>}
                  {approvalError && <p className="text-sm text-coral" role="alert">{approvalError}</p>}
                </div>
              )}
            </div>
          </div>
        </section>

        <section id="battle" aria-labelledby="battle-heading" className="panel scroll-mt-6 space-y-4" aria-busy={battling}>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 id="battle-heading" className="section-title">Red-Team Battle</h2>
              <p className="label mt-1">Compare all eight built-in scenarios with the guard off and on.</p>
            </div>
            <button type="button" className="button button-primary" onClick={() => void startBattle()} disabled={battling}>
              {battling ? "Running battle…" : "Run battle"}
            </button>
          </div>
          {battleError && <p role="alert" className="text-sm text-coral">{battleError}</p>}
          {battle && (
            <>
              <BattleSummary report={battle} />
              <ScenarioTable scenarios={battle.scenarios} />
            </>
          )}
        </section>

        <AuditLedger audit={audit} error={auditError} onRefresh={refreshStatus} />
      </main>
    </>
  );
}

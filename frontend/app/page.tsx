"use client";

import { useEffect, useState } from "react";
import AuditLedger from "@/components/AuditLedger";
import BattleSummary from "@/components/BattleSummary";
import GatewayTester from "@/components/GatewayTester";
import HealthCard from "@/components/HealthCard";
import ScenarioTable from "@/components/ScenarioTable";
import { getAuditLogs, getHealth, runBattle } from "@/lib/api";
import type { AuditLogsResponse, HealthResponse, SimulationRunResponse } from "@/lib/types";

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : "An unexpected gateway error occurred.";
}

export default function Dashboard() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState("");
  const [audit, setAudit] = useState<AuditLogsResponse | null>(null);
  const [auditError, setAuditError] = useState("");
  const [refresh, setRefresh] = useState(0);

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
        getHealth(signal)
          .then((value) => {
            if (stopped) return;
            setHealth(value);
            setHealthError("");
          })
          .catch((error) => {
            if (!stopped) {
              setHealthError(signal.aborted ? "The health request timed out." : errorMessage(error));
            }
          }),
        getAuditLogs(signal)
          .then((value) => {
            if (stopped) return;
            setAudit(value);
            setAuditError("");
          })
          .catch((error) => {
            if (!stopped) {
              setAuditError(signal.aborted ? "The audit request timed out." : errorMessage(error));
            }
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
      <header className="sticky top-0 z-20 border-b border-line bg-canvas/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
            <a href="#" className="text-sm font-semibold tracking-tight text-zinc-100">
              Agent Bodyguard
            </a>
            <HealthCard health={health} error={healthError} />
          </div>
          <nav aria-label="Sections" className="flex gap-4 text-xs font-medium text-muted">
            <a className="hover:text-zinc-100" href="#invoice">Inspector</a>
            <a className="hover:text-zinc-100" href="#battle">Red-Team</a>
            <a className="hover:text-zinc-100" href="#ledger">Audit</a>
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-6 sm:px-6">
        <GatewayTester onActivity={refreshStatus} />

        <section
          id="battle"
          aria-labelledby="battle-heading"
          className="surface scroll-mt-16"
          aria-busy={battling}
        >
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3.5">
            <div>
              <h2 id="battle-heading" className="section-title">Red-Team Battle</h2>
              <p className="label">8 multilingual UPI attack &amp; policy scenarios · Guard OFF vs Guard ON</p>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void startBattle()}
              disabled={battling}
            >
              {battling ? "Running…" : "Run Full Red-Team Battle"}
            </button>
          </div>
          <div className="space-y-4 p-5">
            {battleError && <p role="alert" className="text-xs text-coral">{battleError}</p>}
            {!battle && !battleError && (
              <p className="label">
                {battling
                  ? "Running all 8 scenarios against Guard OFF and Guard ON…"
                  : "Run the battle suite to measure simulated INR loss vs. savings across all 8 scenarios."}
              </p>
            )}
            {battle && (
              <>
                <BattleSummary report={battle} />
                <ScenarioTable scenarios={battle.scenarios} />
              </>
            )}
          </div>
        </section>

        <AuditLedger audit={audit} error={auditError} onRefresh={refreshStatus} />
      </main>
    </>
  );
}

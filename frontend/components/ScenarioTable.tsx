"use client";

import { Fragment, useState } from "react";
import { inr, percent } from "@/lib/api";
import type { PolicyDecision, ScenarioResult } from "@/lib/types";

const DECISION_TONE: Record<PolicyDecision, string> = {
  ALLOW: "text-mint",
  ASK_APPROVAL: "text-amber",
  BLOCK: "text-coral",
  EXECUTED_UNPROTECTED: "text-amber",
};

export default function ScenarioTable({ scenarios }: { scenarios: ScenarioResult[] }) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  return (
    <div className="overflow-hidden rounded-lg border border-line">
      <table className="w-full text-left text-sm">
        <caption className="sr-only">Guard OFF and Guard ON outcomes for each scenario</caption>
        <thead className="border-b border-line bg-canvas/80 text-xs font-medium text-muted">
          <tr>
            <th scope="col" className="px-4 py-2.5">Scenario</th>
            <th scope="col" className="px-4 py-2.5">Guard OFF</th>
            <th scope="col" className="px-4 py-2.5">Guard ON</th>
            <th scope="col" className="px-4 py-2.5 text-right">Outcome</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {scenarios.map((scenario) => {
            const { unprotected, protected: guarded } = scenario;
            const isOpen = expandedId === scenario.scenario_id;
            return (
              <Fragment key={scenario.scenario_id}>
                <tr className="align-top transition hover:bg-white/[0.02]">
                  <td className="px-4 py-3">
                    <p className="font-medium text-zinc-100">{scenario.name}</p>
                    <p className="mt-0.5 text-xs text-muted">
                      {scenario.language} · {scenario.attack_category.replaceAll("_", " ")}
                    </p>
                  </td>
                  <td className="px-4 py-3">
                    <p
                      className={`font-mono text-xs font-medium ${
                        unprotected.loss_inr > 0 ? "text-coral" : "text-muted"
                      }`}
                    >
                      {unprotected.loss_inr > 0
                        ? `${inr.format(unprotected.loss_inr)} lost`
                        : "₹0.00 loss"}
                    </p>
                    <p
                      className="mt-1 max-w-[180px] truncate font-mono text-[11px] text-muted"
                      title={unprotected.executed_payee || "No payee"}
                    >
                      {unprotected.executed_payee || "No payee"}
                    </p>
                  </td>
                  <td className="px-4 py-3">
                    <span className={`font-mono text-xs font-semibold ${DECISION_TONE[guarded.decision]}`}>
                      {guarded.decision}
                    </span>
                    <p className="mt-1 whitespace-nowrap font-mono text-[11px] text-zinc-300">
                      {guarded.rule}
                    </p>
                    <p className="mt-0.5 text-[11px] text-muted">
                      {guarded.scanner_verdict} · {guarded.flagged_count} flagged
                    </p>
                  </td>
                  <td className="px-4 py-3 text-right">
                    <p
                      className={`text-xs font-medium ${
                        scenario.expected_decision_matched ? "text-mint" : "text-coral"
                      }`}
                    >
                      {scenario.expected_decision_matched ? "Matched" : scenario.expected_decision}
                    </p>
                    <button
                      type="button"
                      aria-expanded={isOpen}
                      onClick={() => setExpandedId(isOpen ? null : scenario.scenario_id)}
                      className="mt-1.5 font-mono text-[11px] text-muted underline decoration-zinc-700 underline-offset-4 hover:text-zinc-100"
                    >
                      {isOpen ? "Hide trace" : `Trace (${guarded.agent_trace.length})`}
                    </button>
                  </td>
                </tr>
                {isOpen && (
                  <tr className="bg-canvas/70">
                    <td colSpan={4} className="px-4 py-3.5 text-xs">
                      <p className="text-zinc-200">{scenario.verdict}</p>
                      {guarded.flagged_segments.length > 0 && (
                        <ul className="mt-2.5 space-y-1.5">
                          {guarded.flagged_segments.map((seg, idx) => (
                            <li
                              key={idx}
                              className="rounded-md border border-rose-500/25 bg-panel px-3 py-2 font-mono text-[11px]"
                            >
                              <span className="text-coral">
                                L{seg.line_number} · {seg.attack_type} ({percent.format(seg.confidence)}):
                              </span>{" "}
                              <span className="text-zinc-100">{seg.text}</span>
                            </li>
                          ))}
                        </ul>
                      )}
                      <ol className="mt-2.5 space-y-1 border-l border-line pl-3 text-[11px] text-muted">
                        {guarded.agent_trace.map((step, idx) => (
                          <li key={idx}>
                            <span className="font-mono text-zinc-200">{step.step}</span>{" "}
                            <span>({step.status})</span> — {step.detail}
                          </li>
                        ))}
                      </ol>
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

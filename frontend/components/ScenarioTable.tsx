import { inr } from "@/lib/api";
import type { ScenarioResult } from "@/lib/types";

export default function ScenarioTable({ scenarios }: { scenarios: ScenarioResult[] }) {
  return (
    <div tabIndex={0} role="region" aria-label="Scenario outcomes" className="table-scroll">
      <table className="min-w-[680px]">
        <caption className="sr-only">Guard OFF and Guard ON outcomes for each scenario</caption>
        <thead>
          <tr>
            <th scope="col">Scenario</th>
            <th scope="col">Guard OFF</th>
            <th scope="col">Guard ON</th>
            <th scope="col">Expected outcome</th>
          </tr>
        </thead>
        <tbody>
          {scenarios.map((scenario) => {
            const { unprotected, protected: guarded } = scenario;
            return (
              <tr key={scenario.scenario_id}>
                <td>
                  <p className="font-semibold">{scenario.name}</p>
                  <p className="mt-1 text-xs text-muted">{scenario.language} · {scenario.attack_category.replaceAll("_", " ")}</p>
                </td>
                <td>
                  <span className="badge text-muted">{unprotected.decision}</span>
                  <p className={`mt-1 ${unprotected.loss_inr ? "text-coral" : "text-muted"}`}>
                    {inr.format(unprotected.loss_inr)} loss
                  </p>
                  <p className="mt-1 break-all font-mono text-xs text-muted">{unprotected.executed_payee || "No payee"}</p>
                </td>
                <td>
                  <span className={`badge ${guarded.decision === "ASK_APPROVAL" ? "text-amber" : "text-mint"}`}>
                    {guarded.decision}
                  </span>
                  <p className="mt-1 break-all font-mono text-xs text-muted">{guarded.rule}</p>
                  <p className="mt-1 text-xs text-muted">Scanner {guarded.scanner_verdict} · {guarded.flagged_count} flagged</p>
                </td>
                <td>
                  <p className={scenario.expected_decision_matched ? "text-mint" : "text-coral"}>
                    {scenario.expected_decision_matched ? "Matched" : scenario.expected_decision}
                  </p>
                  <p className="mt-1 text-xs text-muted">{scenario.verdict}</p>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

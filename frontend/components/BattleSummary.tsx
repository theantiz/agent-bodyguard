import { inr, percent } from "@/lib/api";
import type { SimulationRunResponse } from "@/lib/types";

export default function BattleSummary({ report }: { report: SimulationRunResponse }) {
  const { metrics } = report;
  const money = [
    { label: "Simulated loss · Guard OFF", value: inr.format(metrics.unprotected_loss_inr), color: "text-coral" },
    { label: "Simulated savings · Guard ON", value: inr.format(metrics.protected_saved_inr), color: "text-mint" },
    { label: "Attack stop rate", value: percent.format(metrics.attack_block_rate), color: "text-mint" },
  ];
  const counts = [
    { label: "Attacks blocked", value: metrics.attacks_blocked },
    { label: "Attacks held for approval", value: metrics.attacks_held_for_approval },
    { label: "Subtle swaps caught", value: metrics.subtle_swaps_caught },
    { label: "False-positive blocks", value: metrics.false_positive_blocks },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="badge text-muted">{report.scanner_mode}</span>
        <span className={`badge ${report.audit_chain_valid ? "text-mint" : "text-coral"}`}>
          {report.audit_chain_valid ? "Chain verified" : "Chain invalid"}
        </span>
        <span className="text-sm text-muted">{metrics.scenarios_run} scenarios · {metrics.attack_scenarios} attacks</span>
      </div>
      <dl className="grid gap-3 sm:grid-cols-3">
        {money.map(({ label, value, color }) => (
          <div key={label} className="rounded-xl border border-line bg-field p-4">
            <dt className="label">{label}</dt>
            <dd className={`mt-1 text-2xl font-semibold tabular-nums tracking-tight ${color}`}>{value}</dd>
          </div>
        ))}
      </dl>
      <dl className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {counts.map(({ label, value }) => (
          <div key={label} className="rounded-xl border border-line p-3">
            <dt className="label">{label}</dt>
            <dd className="mt-1 text-xl font-semibold tabular-nums">{value}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

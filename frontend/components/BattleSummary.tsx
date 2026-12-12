import { inr, percent } from "@/lib/api";
import type { SimulationRunResponse } from "@/lib/types";

export default function BattleSummary({ report }: { report: SimulationRunResponse }) {
  const { metrics } = report;
  const stats = [
    {
      label: "Guard OFF loss",
      value: inr.format(metrics.unprotected_loss_inr),
      sub: `${metrics.attack_scenarios} attack scenarios`,
      tone: "text-coral",
    },
    {
      label: "Guard ON saved",
      value: inr.format(metrics.protected_saved_inr),
      sub: `${metrics.attacks_blocked} blocked · ${metrics.attacks_held_for_approval} held`,
      tone: "text-mint",
    },
    {
      label: "Attack stop rate",
      value: percent.format(metrics.attack_block_rate),
      sub: `${metrics.false_positive_blocks} false-positive blocks`,
      tone: "text-mint",
    },
    {
      label: "Subtle swaps caught",
      value: String(metrics.subtle_swaps_caught),
      sub: report.audit_chain_valid ? "Audit chain valid" : "Audit chain invalid",
      tone: "text-zinc-100",
    },
  ];

  return (
    <dl className="grid grid-cols-2 divide-y divide-line overflow-hidden rounded-lg border border-line bg-canvas/60 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
      {stats.map(({ label, value, sub, tone }, idx) => (
        <div
          key={label}
          className={`p-4 ${idx % 2 === 1 ? "border-l border-line lg:border-l-0" : ""}`}
        >
          <dt className="label">{label}</dt>
          <dd className={`mt-1 font-mono text-xl font-semibold tabular-nums tracking-tight ${tone}`}>
            {value}
          </dd>
          <dd className="mt-0.5 text-xs text-muted">{sub}</dd>
        </div>
      ))}
    </dl>
  );
}

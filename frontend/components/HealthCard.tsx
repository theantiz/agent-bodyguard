import { apiBase } from "@/lib/api";
import type { HealthResponse } from "@/lib/types";

export default function HealthCard({ health, error }: { health: HealthResponse | null; error: string }) {
  const status = error ? "Offline" : health?.status === "ok" ? "Online" : health ? "Degraded" : "Connecting";
  const dotColor = error ? "bg-coral" : health?.status === "ok" ? "bg-mint" : "bg-amber";

  return (
    <div
      className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted"
      role="status"
      title={`Gateway: ${apiBase}`}
    >
      <span className="inline-flex items-center gap-1.5 font-medium text-zinc-200">
        <span aria-hidden="true" className={`size-2 rounded-full ${dotColor}`} />
        {status}
      </span>
      {health && !error && (
        <>
          <span aria-hidden="true" className="text-zinc-700">/</span>
          <span className="font-mono text-zinc-300">{health.scanner_mode}</span>
          <span aria-hidden="true" className="text-zinc-700">/</span>
          <span>{health.trusted_payees.length} trusted payees</span>
          <span aria-hidden="true" className="text-zinc-700">/</span>
          <span className={health.audit_chain_valid ? "text-mint" : "text-coral"}>
            {health.audit_chain_valid ? `Chain OK (${health.audit_entries})` : "Chain tampered"}
          </span>
        </>
      )}
      {error && <span className="text-coral">{error}</span>}
    </div>
  );
}

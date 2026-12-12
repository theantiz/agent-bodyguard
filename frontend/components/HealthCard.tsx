import { apiBase } from "@/lib/api";
import type { HealthResponse } from "@/lib/types";

export default function HealthCard({ health, error }: { health: HealthResponse | null; error: string }) {
  const status = error ? "Offline" : health?.status === "ok" ? "Online" : health ? "Degraded" : "Connecting";
  const tone = error ? "text-coral" : health?.status === "ok" ? "text-mint" : "text-amber";

  return (
    <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-2" role="status">
      <span className={`inline-flex items-center gap-2 text-sm font-medium ${tone}`}>
        <span aria-hidden="true" className="size-2 rounded-full bg-current" />
        {status}
      </span>
      {health && !error && <span className="badge text-muted">{health.scanner_mode}</span>}
      <span className="break-all font-mono text-xs text-muted">{apiBase}</span>
      {error && <p className="w-full text-sm text-coral">{error}</p>}
    </div>
  );
}

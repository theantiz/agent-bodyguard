import type { AuditLogsResponse } from "@/lib/types";

interface Props {
  audit: AuditLogsResponse | null;
  error: string;
  onRefresh: () => void;
}

export default function AuditLedger({ audit, error, onRefresh }: Props) {
  return (
    <section id="ledger" aria-labelledby="audit-heading" className="panel scroll-mt-6 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id="audit-heading" className="section-title">Audit ledger</h2>
          <p className="label mt-1">SHA-256 chain · newest entries first</p>
        </div>
        <button type="button" className="button" onClick={onRefresh}>Refresh ledger</button>
      </div>
      {error && <p role="alert" className="text-sm text-coral">{error}{audit && " Showing the last snapshot."}</p>}
      {!audit && !error && <p className="label" role="status">Loading audit ledger…</p>}
      {audit && (
        <>
          <div className="space-y-2 rounded-xl border border-line bg-field p-4">
            <div className="flex flex-wrap items-center gap-3">
              <span className={`badge ${audit.chain.valid ? "text-mint" : "text-coral"}`}>
                {audit.chain.valid ? "Chain verified" : "Chain invalid"}
              </span>
              <span className="label">{audit.count} shown · {audit.chain.entries} in chain</span>
              <time className="label" dateTime={audit.chain.verified_at}>
                Checked {new Date(audit.chain.verified_at).toLocaleTimeString()}
              </time>
            </div>
            <p className="text-sm text-muted">{audit.chain.reason}</p>
            {audit.chain.tampered_entry_id !== null && (
              <p className="text-sm text-coral">First affected entry #{audit.chain.tampered_entry_id}</p>
            )}
            <p className="text-sm text-muted">Head hash <code className="break-all text-slate-100">{audit.chain.head_hash}</code></p>
          </div>
          {audit.entries.length === 0 ? <p className="label">No decisions recorded yet.</p> : (
            <div tabIndex={0} role="region" aria-label="Audit entries" className="table-scroll">
              <table className="min-w-[680px]">
                <caption className="sr-only">Latest transaction and approval records</caption>
                <thead>
                  <tr>
                    <th scope="col">Entry</th>
                    <th scope="col">Decision</th>
                    <th scope="col">SHA-256 hashes</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.entries.map((entry) => (
                    <tr key={entry.id}>
                      <td className="w-48">
                        <p className="font-semibold">#{entry.id} · {entry.entry_type}</p>
                        <time dateTime={entry.timestamp} className="text-xs text-muted">
                          {new Date(entry.timestamp).toLocaleString()}
                        </time>
                        <p className="break-all font-mono text-xs text-muted">{entry.request_id}</p>
                      </td>
                      <td>
                        <span className="badge text-slate-100">{entry.decision}</span>
                        <p className="mt-1 break-all font-mono text-xs text-muted">{entry.rule_triggered}</p>
                      </td>
                      <td>
                        <code className="break-all text-xs">{entry.entry_hash}</code>
                        <details className="mt-1 text-xs text-muted">
                          <summary className="cursor-pointer">Previous and document hashes</summary>
                          <p className="mt-1">Previous <code className="break-all">{entry.prev_hash}</code></p>
                          <p>Document <code className="break-all">{entry.doc_sha256}</code></p>
                        </details>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </section>
  );
}

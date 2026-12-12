"use client";

import { Fragment, useState } from "react";
import type { AuditLogsResponse } from "@/lib/types";

interface Props {
  audit: AuditLogsResponse | null;
  error: string;
  onRefresh: () => void;
}

function shortHash(hash: string): string {
  return hash.length > 14 ? `${hash.slice(0, 14)}…` : hash;
}

export default function AuditLedger({ audit, error, onRefresh }: Props) {
  const [expandedId, setExpandedId] = useState<number | null>(null);

  return (
    <section id="ledger" aria-labelledby="audit-heading" className="surface scroll-mt-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3.5">
        <div>
          <h2 id="audit-heading" className="section-title">Audit Ledger</h2>
          <p className="label">Tamper-evident SHA-256 hash chain in SQLite</p>
        </div>
        <div className="flex items-center gap-3">
          {audit && (
            <span
              className={`font-mono text-xs ${
                audit.chain.valid ? "text-mint" : "text-coral"
              }`}
            >
              {audit.chain.valid
                ? `Chain verified · ${audit.chain.entries} entries`
                : `Tampered at #${audit.chain.tampered_entry_id}`}
            </span>
          )}
          <button type="button" className="btn h-8 px-3 text-xs" onClick={onRefresh}>
            Refresh
          </button>
        </div>
      </div>

      <div className="p-5">
        {error && (
          <p role="alert" className="mb-3 text-xs text-coral">
            {error}
            {audit && " Showing last snapshot."}
          </p>
        )}
        {!audit && !error && (
          <p className="label" role="status">Loading audit ledger…</p>
        )}
        {audit && audit.entries.length === 0 && (
          <p className="label">No decisions recorded yet.</p>
        )}
        {audit && audit.entries.length > 0 && (
          <div className="overflow-hidden rounded-lg border border-line">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Latest transaction and approval records</caption>
              <thead className="border-b border-line bg-canvas/80 text-xs font-medium text-muted">
                <tr>
                  <th scope="col" className="px-4 py-2.5">Entry</th>
                  <th scope="col" className="px-4 py-2.5">Decision &amp; Rule</th>
                  <th scope="col" className="px-4 py-2.5">SHA-256 Chain</th>
                  <th scope="col" className="px-4 py-2.5 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {audit.entries.map((entry) => {
                  const isOpen = expandedId === entry.id;
                  return (
                    <Fragment key={entry.id}>
                      <tr className="align-top transition hover:bg-white/[0.02]">
                        <td className="px-4 py-2.5">
                          <p className="font-mono text-xs font-medium text-zinc-100">
                            #{entry.id} · {entry.entry_type}
                          </p>
                          <time dateTime={entry.timestamp} className="text-[11px] text-muted">
                            {new Date(entry.timestamp).toLocaleTimeString()}
                          </time>
                        </td>
                        <td className="px-4 py-2.5">
                          <p className="font-mono text-xs font-medium text-zinc-100">{entry.decision}</p>
                          <p className="mt-0.5 whitespace-nowrap font-mono text-[11px] text-muted">
                            {entry.rule_triggered}
                          </p>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px]">
                          <p className="text-zinc-200" title={entry.entry_hash}>
                            {shortHash(entry.entry_hash)}
                          </p>
                          <p className="mt-0.5 text-muted" title={entry.prev_hash}>
                            prev {shortHash(entry.prev_hash)}
                          </p>
                        </td>
                        <td className="px-4 py-2.5 text-right">
                          <button
                            type="button"
                            aria-expanded={isOpen}
                            onClick={() => setExpandedId(isOpen ? null : entry.id)}
                            className="font-mono text-[11px] text-muted underline decoration-zinc-700 underline-offset-4 hover:text-zinc-100"
                          >
                            {isOpen ? "Hide" : "Hashes"}
                          </button>
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-canvas/70">
                          <td colSpan={4} className="space-y-1 px-4 py-3 font-mono text-[11px] text-muted">
                            <p>
                              request_id: <span className="text-zinc-200">{entry.request_id}</span>
                            </p>
                            <p className="break-all">
                              entry_hash: <span className="text-zinc-200">{entry.entry_hash}</span>
                            </p>
                            <p className="break-all">
                              prev_hash: <span className="text-zinc-200">{entry.prev_hash}</span>
                            </p>
                            <p className="break-all">
                              doc_sha256: <span className="text-zinc-200">{entry.doc_sha256}</span>
                            </p>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}

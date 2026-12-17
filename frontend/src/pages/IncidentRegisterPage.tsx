import { useState } from "react";
import { CheckCircle2, Download, FileLock2, FileText, Loader2, RotateCcw, ShieldAlert, ShieldCheck } from "lucide-react";
import type { IncidentRegisterEntry, RegisterVerifyResult } from "../types/api";
import type { ViewMode } from "../layouts/DashboardLayout";
import { PaginationBar, usePagination } from "../components/Pagination";
import { SeverityBadge, StatusPill } from "../components/SeverityBadge";
import { api } from "../services/api";

interface IncidentRegisterPageProps {
  entries: IncidentRegisterEntry[];
  verifyResult: RegisterVerifyResult | null;
  viewMode: ViewMode;
  onVerifyChain: () => Promise<void>;
}

export function IncidentRegisterPage({
  entries,
  verifyResult,
  viewMode,
  onVerifyChain,
}: IncidentRegisterPageProps) {
  const [verifying, setVerifying] = useState(false);
  const [exporting, setExporting] = useState<"pdf" | "md" | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [tamperDemoActive, setTamperDemoActive] = useState(false);
  const registerPagination = usePagination(entries, 6);

  const handleExport = async (fmt: "pdf" | "md") => {
    setExportError(null);
    setExporting(fmt);
    try {
      await api.downloadComplianceReport(fmt);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : "Failed to export compliance report");
    } finally {
      setExporting(null);
    }
  };

  const handleVerify = async () => {
    setVerifying(true);
    try {
      await onVerifyChain();
    } finally {
      setVerifying(false);
    }
  };

  const previewRows = entries.slice(0, 3);

  return (
    <div className="space-y-6">
      {/* Header Card */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-card">
        <div className="flex items-start gap-3.5">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-slate-300 bg-slate-100 text-slate-700">
            <FileLock2 className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-lg font-semibold text-slate-900">
              Immutable Incident Register (PCI & Bank WORM Audit Log)
            </h2>
            <p className="mt-1 max-w-2xl text-sm text-slate-500">
              {viewMode === "human"
                ? "An uneditable security diary for auditors and partner banks. Each record locks the fingerprint of the previous entry so nobody can rewrite history."
                : "Append-only SQLite + S3 Object Lock ledger chained via SHA-256 digests. No PUT, PATCH, or DELETE routes exist."}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {entries.length >= 2 && (
            <button type="button" onClick={() => setTamperDemoActive((v) => !v)} className="btn-tactile-warn">
              {tamperDemoActive ? (
                <RotateCcw className="h-3.5 w-3.5" />
              ) : (
                <ShieldAlert className="h-3.5 w-3.5 text-amber-700" />
              )}
              {tamperDemoActive ? "Restore & Clear Tamper Preview" : "Test Tamper Detection (Preview)"}
            </button>
          )}

          <button type="button" onClick={handleVerify} disabled={verifying} className="btn-tactile-primary">
            {verifying ? (
              <Loader2 className="h-4 w-4 animate-spin text-slate-700" />
            ) : (
              <ShieldCheck className="h-4 w-4 text-slate-800" />
            )}
            {verifying ? "Verifying Chain..." : "Verify Hash-Chain Integrity"}
          </button>

          <button type="button" onClick={() => void handleExport("md")} disabled={exporting !== null} className="btn-tactile">
            <FileText className="h-4 w-4 text-slate-700" />
            {exporting === "md" ? "Exporting..." : "Export Markdown"}
          </button>

          <button type="button" onClick={() => void handleExport("pdf")} disabled={exporting !== null} className="btn-tactile-primary">
            <Download className="h-4 w-4 text-slate-800" />
            {exporting === "pdf" ? "Generating PDF..." : "Export Audit PDF"}
          </button>
        </div>
      </div>

      {exportError && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 p-3.5 text-sm text-rose-800">{exportError}</div>
      )}

      {/* Live Real DB Verification Banner */}
      {verifyResult && (
        <div
          className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border p-4 ${
            verifyResult.valid
              ? "border-emerald-200 bg-emerald-50/80 text-emerald-900"
              : "border-rose-300 bg-rose-50 text-rose-900"
          }`}
        >
          <div className="flex items-center gap-2.5 text-sm font-medium">
            {verifyResult.valid ? (
              <CheckCircle2 className="h-5 w-5 text-emerald-600" />
            ) : (
              <ShieldAlert className="h-5 w-5 text-rose-600" />
            )}
            <span>
              {verifyResult.valid
                ? `SHA-256 Hash Chain VALID across all ${verifyResult.total_entries} immutable entries.`
                : `HASH CHAIN TAMPER DETECTED at ${verifyResult.broken_incident_uid}!`}
            </span>
          </div>
          <StatusPill
            label={verifyResult.valid ? "WORM INTEGRITY VERIFIED" : "TAMPER ALERT"}
            tone={verifyResult.valid ? "good" : "bad"}
          />
        </div>
      )}

      {/* Interactive Tamper Simulation Preview */}
      {tamperDemoActive && previewRows.length >= 2 && (
        <div className="animate-dropdown-in rounded-2xl border border-rose-200 bg-rose-50/70 p-5 shadow-card">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-rose-900">
                Simulated 1-Character Tamper Test (Read-Only Visual Proof)
              </h3>
              <p className="mt-0.5 text-xs text-rose-700">
                Suppose someone secretly altered 1 word inside entry #2. Its digest immediately mismatches the entry
                above it, exposing tampering instantly.
              </p>
            </div>
            <StatusPill label="Real DB Unchanged" tone="info" />
          </div>

          <div className="mt-4 space-y-2">
            {previewRows.map((row, idx) => {
              const isMutatedTarget = idx === 1;
              const isDownstreamBroken = idx === 0;
              return (
                <div
                  key={row.incident_uid}
                  className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-2.5 text-xs ${
                    isMutatedTarget || isDownstreamBroken ? "border-rose-300 bg-white" : "border-emerald-200 bg-white"
                  }`}
                >
                  <div>
                    <span className="font-mono font-semibold text-slate-900">{row.incident_uid}</span>
                    {isMutatedTarget && (
                      <span className="ml-2 rounded bg-rose-100 px-1.5 py-0.5 text-[10px] font-semibold text-rose-700">
                        Edited 1 char (&quot;P1&quot; → &quot;P3&quot;)
                      </span>
                    )}
                    {isDownstreamBroken && (
                      <span className="ml-2 rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800">
                        Chain Link Broken! prev_hash mismatch
                      </span>
                    )}
                  </div>
                  <div className="font-mono text-[11px]">
                    {isMutatedTarget ? (
                      <span className="text-rose-600">
                        digest: 99ff00bad... (expected {row.record_hash.slice(0, 10)}...)
                      </span>
                    ) : (
                      <span className={isDownstreamBroken ? "text-amber-600" : "text-emerald-600"}>
                        prev: {row.prev_hash.slice(0, 10)}... → curr: {row.record_hash.slice(0, 10)}...
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Paginated Immutable Ledger Table */}
      <div className="overflow-hidden rounded-2xl border border-slate-300 bg-white shadow-card">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y-2 divide-slate-300 text-left text-xs">
            <thead className="bg-slate-50 text-slate-600">
              <tr>
                <th className="px-4 py-3 font-semibold">Incident ID</th>
                <th className="px-4 py-3 font-semibold">Severity</th>
                <th className="px-4 py-3 font-semibold">Record Type</th>
                <th className="px-4 py-3 font-semibold">Audit Summary</th>
                <th className="px-4 py-3 font-semibold">SHA-256 Hash Link</th>
                <th className="px-4 py-3 font-semibold">WORM Storage</th>
              </tr>
            </thead>
            <tbody className="divide-y-2 divide-slate-200 text-slate-700">
              {entries.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-slate-400">
                    No audit records yet. Run any Simulator scenario to seal an immutable record.
                  </td>
                </tr>
              ) : (
                registerPagination.pagedItems.map((entry) => (
                  <tr key={entry.incident_uid} className="hover:bg-slate-50/70">
                    <td className="px-4 py-3 font-mono font-medium text-slate-900">{entry.incident_uid}</td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={entry.severity_score} />
                    </td>
                    <td className="px-4 py-3">
                      <StatusPill
                        label={
                          viewMode === "human"
                            ? entry.event_kind === "break_glass_executed"
                              ? "Emergency Action"
                              : "Triage Sealed"
                            : entry.event_kind
                        }
                        tone={entry.event_kind === "break_glass_executed" ? "warn" : "neutral"}
                      />
                    </td>
                    <td className="max-w-md px-4 py-3 leading-relaxed text-slate-600">{entry.summary}</td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-500">
                      <div>prev: {entry.prev_hash.slice(0, 12)}…</div>
                      <div className="text-emerald-700">curr: {entry.record_hash.slice(0, 12)}…</div>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px]">
                      {entry.worm_exported ? (
                        <span className="text-emerald-700">
                          {viewMode === "human" ? "Sealed Local WORM JSON" : entry.worm_uri ?? "Exported"}
                        </span>
                      ) : (
                        <span className="text-slate-400">Local Ledger Only</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        <PaginationBar
          page={registerPagination.page}
          totalPages={registerPagination.totalPages}
          totalItems={registerPagination.totalItems}
          pageSize={registerPagination.pageSize}
          onPageChange={registerPagination.setPage}
        />
      </div>
    </div>
  );
}

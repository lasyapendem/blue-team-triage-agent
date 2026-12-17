import React, { useEffect, useState } from "react";
import { Bell, CheckCircle2, Loader2, Lock, Send, Siren } from "lucide-react";
import type { AlertDelivery, BreakGlassAction, BreakGlassPlaybook, SecurityFinding } from "../types/api";
import type { ViewMode } from "../layouts/DashboardLayout";
import { AnimatedSelect } from "../components/AnimatedSelect";
import { PaginationBar, usePagination } from "../components/Pagination";
import { SeverityBadge, StatusPill } from "../components/SeverityBadge";

interface ActionsBreakGlassPageProps {
  findings: SecurityFinding[];
  alerts: AlertDelivery[];
  playbooks: BreakGlassPlaybook[];
  breakGlassHistory: BreakGlassAction[];
  preselectedFindingUid: string | null;
  preselectedPlaybookId: string | null;
  viewMode: ViewMode;
  currentUserName: string;
  currentUserEmail: string;
  userRole: string;
  onExecuteBreakGlass: (payload: {
    finding_uid: string;
    playbook_id: string;
    approved_by?: string;
    approval_reason: string;
  }) => Promise<void>;
  onSendSlackDigest: () => Promise<void>;
}

export function ActionsBreakGlassPage({
  findings,
  alerts,
  playbooks,
  breakGlassHistory,
  preselectedFindingUid,
  preselectedPlaybookId,
  viewMode,
  currentUserName,
  currentUserEmail,
  userRole,
  onExecuteBreakGlass,
  onSendSlackDigest,
}: ActionsBreakGlassPageProps) {
  const canManage = userRole === "Incident Manager";
  const verifiedApproverLabel = `${currentUserName} (${currentUserEmail})`;
  const [findingUid, setFindingUid] = useState<string>("");
  const [playbookId, setPlaybookId] = useState<string>("disable_key");
  const [approvalReason, setApprovalReason] = useState<string>("");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<"breakglass" | "digest" | null>(null);
  const busy = busyAction !== null;

  const historyPagination = usePagination(breakGlassHistory, 5);
  const alertsPagination = usePagination(alerts, 5);

  useEffect(() => {
    if (preselectedFindingUid) setFindingUid(preselectedFindingUid);
    else if (!findingUid && findings.length > 0) setFindingUid(findings[0].finding_uid);
  }, [preselectedFindingUid, findings, findingUid]);

  useEffect(() => {
    if (preselectedPlaybookId) setPlaybookId(preselectedPlaybookId);
  }, [preselectedPlaybookId]);

  const activePlaybook = playbooks.find((p) => p.playbook_id === playbookId);

  const handleBreakGlass = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    setBusyAction("breakglass");
    try {
      await onExecuteBreakGlass({
        finding_uid: findingUid,
        playbook_id: playbookId,
        approval_reason: approvalReason,
      });
      setStatusMsg(`Break-glass playbook '${playbookId}' executed & sealed in PCI Incident Register.`);
      setApprovalReason("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Break-glass execution rejected.");
    } finally {
      setBusyAction(null);
    }
  };

  const handleDigest = async () => {
    setError(null);
    setStatusMsg(null);
    setBusyAction("digest");
    try {
      await onSendSlackDigest();
      setStatusMsg("Generated P3 Slack Daily Digest batch.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Slack digest failed.");
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="space-y-6">
      {statusMsg && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50 p-3.5 text-sm text-emerald-800">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {statusMsg}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 p-3.5 text-sm text-rose-800">{error}</div>
      )}

      {/* Break-Glass SSM Console */}
      <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-card">
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-amber-200 bg-amber-50 text-amber-600">
              <Siren className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-slate-900">Break-Glass Emergency Console (Human-Gated SSM)</h2>
              <p className="text-xs text-slate-500">
                High-impact containment never runs automatically. Explicit human approval is mandatory and sealed into
                WORM logs.
              </p>
            </div>
          </div>
          <StatusPill label="Safe Dry-Run Mode" tone="good" />
        </div>

        {!canManage && (
          <div className="mt-4 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900">
            Signed in as <strong>{userRole}</strong> (read-only). Only an <strong>Incident Manager</strong> can approve
            Break-Glass containment or send Slack digests.
          </div>
        )}

        <form onSubmit={handleBreakGlass} className="mt-5 space-y-5">
          {/* Playbook Cards */}
          <div>
            <label className="mb-2 block text-xs font-semibold text-slate-700">1. Choose Emergency Playbook</label>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {playbooks.map((pb) => {
                const chosen = playbookId === pb.playbook_id;
                return (
                  <button
                    key={pb.playbook_id}
                    type="button"
                    onClick={() => setPlaybookId(pb.playbook_id)}
                    className={`rounded-xl border p-3.5 text-left transition ${
                      chosen
                        ? "border-slate-400 bg-slate-200/70 ring-1 ring-slate-300"
                        : "border-slate-200 bg-white hover:border-slate-300"
                    }`}
                  >
                    <div className="text-xs font-semibold text-slate-900">{pb.title}</div>
                    <div className="mt-1 line-clamp-2 text-[11px] text-slate-500">{pb.description}</div>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700">2. Target Security Finding</label>
              <AnimatedSelect
                ariaLabel="Target Security Finding"
                value={findingUid}
                onChange={setFindingUid}
                placeholder="No findings yet — run Simulator first"
                options={findings.map((f) => ({
                  value: f.finding_uid,
                  label: `[${f.triage_result?.severity_score ?? "NEW"}] ${f.title}`,
                  meta: `${f.service_name ?? "cloud-service"} · ${f.finding_uid}`,
                }))}
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700">
                3. Verified Operator (From Session JWT)
              </label>
              <input
                readOnly
                aria-label="Verified Operator"
                value={verifiedApproverLabel}
                className="w-full cursor-not-allowed rounded-lg border border-slate-300 bg-slate-100 px-3 py-2 text-xs font-medium text-slate-700"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-slate-700">4. Mandatory Approval Justification</label>
              <input
                required
                value={approvalReason}
                onChange={(e) => setApprovalReason(e.target.value)}
                placeholder="Why is immediate containment needed?"
                className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-xs text-slate-900"
              />
            </div>
          </div>

          {activePlaybook && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50/70 px-4 py-3 text-xs text-slate-600">
              <div>
                <span className="font-semibold text-slate-900">Rollback plan: </span>
                <span>{activePlaybook.rollback}</span>
              </div>
              {viewMode === "engineer" && (
                <span className="font-mono text-[11px] text-amber-700">
                  SSM Document: {activePlaybook.ssm_document}
                </span>
              )}
            </div>
          )}

          <button type="submit" disabled={!canManage || busy || !findingUid} className="btn-tactile-warn">
            {busyAction === "breakglass" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Lock className="h-3.5 w-3.5" />
            )}
            {busyAction === "breakglass"
              ? "Executing Playbook & Sealing WORM..."
              : "Approve & Execute Break-Glass Playbook"}
          </button>
        </form>

        {/* Break-Glass Audit History */}
        <div className="mt-6">
          <h3 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-slate-500">
            Audited Containment History ({breakGlassHistory.length})
          </h3>
          <div className="overflow-hidden rounded-xl border border-slate-300">
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y-2 divide-slate-300 text-left text-xs">
                <thead className="bg-slate-50 text-slate-600">
                  <tr>
                    <th className="px-4 py-2.5 font-semibold">Action ID</th>
                    <th className="px-4 py-2.5 font-semibold">Playbook</th>
                    <th className="px-4 py-2.5 font-semibold">Target</th>
                    <th className="px-4 py-2.5 font-semibold">Approved By</th>
                    <th className="px-4 py-2.5 font-semibold">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y-2 divide-slate-200 text-slate-700">
                  {breakGlassHistory.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-4 py-6 text-center text-slate-400">
                        No emergency actions executed yet.
                      </td>
                    </tr>
                  ) : (
                    historyPagination.pagedItems.map((item) => (
                      <tr key={item.action_uid} className="hover:bg-slate-50/60">
                        <td className="px-4 py-2.5 font-mono text-slate-900">{item.action_uid}</td>
                        <td className="px-4 py-2.5 font-semibold">{item.playbook_id}</td>
                        <td className="px-4 py-2.5 font-mono text-slate-500">{item.target_resource}</td>
                        <td className="px-4 py-2.5">{item.approved_by}</td>
                        <td className="px-4 py-2.5">
                          <StatusPill
                            label={`${item.execution_mode} · ${item.status}`}
                            tone={item.status.includes("ok") || item.status === "succeeded" ? "good" : "bad"}
                          />
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            <PaginationBar
              page={historyPagination.page}
              totalPages={historyPagination.totalPages}
              totalItems={historyPagination.totalItems}
              pageSize={historyPagination.pageSize}
              onPageChange={historyPagination.setPage}
            />
          </div>
        </div>
      </section>

      {/* Alert Deliveries */}
      <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-card">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-sky-200 bg-sky-50 text-sky-600">
              <Bell className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Paging & Slack Digest Deliveries ({alerts.length})
              </h2>
              <p className="text-xs text-slate-500">
                P1/P2 trigger immediate phone alerts; P3 waits quietly for one Slack Daily Digest.
              </p>
            </div>
          </div>

          <button type="button" onClick={handleDigest} disabled={!canManage || busy} className="btn-tactile-primary">
            {busyAction === "digest" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
            {busyAction === "digest" ? "Generating Digest..." : "Send P3 Slack Daily Digest"}
          </button>
        </div>

        <div className="mt-4 overflow-hidden rounded-xl border border-slate-300">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y-2 divide-slate-300 text-left text-xs">
              <thead className="bg-slate-50 text-slate-600">
                <tr>
                  <th className="px-4 py-2.5 font-semibold">Severity</th>
                  <th className="px-4 py-2.5 font-semibold">Channel</th>
                  <th className="px-4 py-2.5 font-semibold">Recipient</th>
                  <th className="px-4 py-2.5 font-semibold">Status</th>
                  <th className="px-4 py-2.5 font-semibold">Message Preview</th>
                </tr>
              </thead>
              <tbody className="divide-y-2 divide-slate-200 text-slate-700">
                {alerts.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-6 text-center text-slate-400">
                      No alert deliveries recorded yet.
                    </td>
                  </tr>
                ) : (
                  alertsPagination.pagedItems.map((a) => (
                    <tr key={a.id} className="hover:bg-slate-50/60">
                      <td className="px-4 py-2.5">
                        <SeverityBadge severity={a.severity_score} />
                      </td>
                      <td className="px-4 py-2.5 font-mono">{a.channel}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-500">{a.recipient}</td>
                      <td className="px-4 py-2.5">
                        <div className="space-y-1">
                          <StatusPill
                            label={a.status === "suppressed_cooldown" ? "cooldown · muted" : a.status}
                            tone={
                              a.status === "sent"
                                ? "good"
                                : a.status === "dry_run"
                                  ? "info"
                                  : a.status === "suppressed_cooldown"
                                    ? "warn"
                                    : "bad"
                            }
                          />
                          {(a.status === "failed" || a.status === "suppressed_cooldown") && a.provider_response && (
                            <p
                              className={`max-w-xs truncate font-mono text-[10px] ${
                                a.status === "failed" ? "text-rose-700" : "text-amber-700"
                              }`}
                              title={a.provider_response}
                            >
                              {a.provider_response}
                            </p>
                          )}
                        </div>
                      </td>
                      <td className="max-w-md px-4 py-2.5 whitespace-pre-line text-slate-600">{a.message_preview}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
          <PaginationBar
            page={alertsPagination.page}
            totalPages={alertsPagination.totalPages}
            totalItems={alertsPagination.totalItems}
            pageSize={alertsPagination.pageSize}
            onPageChange={alertsPagination.setPage}
          />
        </div>
      </section>
    </div>
  );
}

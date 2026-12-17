import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import {
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Cpu,
  Download,
  FileText,
  ShieldCheck,
  Siren,
  Sparkles,
  Terminal,
  X,
} from "lucide-react";
import type { SecurityFinding } from "../types/api";
import type { ViewMode } from "../layouts/DashboardLayout";
import { PaginationBar, usePagination } from "../components/Pagination";
import { SeverityBadge, StatusPill } from "../components/SeverityBadge";
import { SignalStoryline } from "../components/SignalStoryline";
import { SimilarIncidentsCard } from "../components/SimilarIncidentsCard";
import { WhatIfContextCard } from "../components/WhatIfContextCard";
import { useScrollLock } from "../hooks/useScrollLock";
import { api } from "../services/api";
import { getDetectorFriendlyName, getHumanHeadline } from "../utils/whatIfScorer";

interface TriageQueuePageProps {
  findings: SecurityFinding[];
  viewMode: ViewMode;
  onGoToSimulator: () => void;
  onJumpToBreakGlass: (findingUid: string, playbookId: string) => void;
}

export function TriageQueuePage({
  findings,
  viewMode,
  onGoToSimulator,
  onJumpToBreakGlass,
}: TriageQueuePageProps) {
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [search, setSearch] = useState<string>("");
  const [openUid, setOpenUid] = useState<string | null>(null);
  const [exportingFmt, setExportingFmt] = useState<"pdf" | "md" | null>(null);
  const modalBodyRef = useRef<HTMLDivElement | null>(null);

  const metrics = useMemo(() => {
    let p1 = 0;
    let p2 = 0;
    let p3 = 0;
    for (const f of findings) {
      const sev = f.triage_result?.severity_score;
      if (sev === "P1") p1 += 1;
      else if (sev === "P2") p2 += 1;
      else if (sev === "P3") p3 += 1;
    }
    const total = findings.length;
    const noisePct = total > 0 ? Math.round((p3 / total) * 100) : 0;
    return { total, p1, p2, p3, noisePct };
  }, [findings]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (severityFilter !== "ALL" && f.triage_result?.severity_score !== severityFilter) {
        return false;
      }
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.finding_uid.toLowerCase().includes(q) ||
        (f.service_name ?? "").toLowerCase().includes(q) ||
        (f.source_ip ?? "").toLowerCase().includes(q) ||
        f.source_detector.toLowerCase().includes(q)
      );
    });
  }, [findings, severityFilter, search]);

  const queuePagination = usePagination(filtered, 6);

  useEffect(() => {
    queuePagination.setPage(1);
    // Reset to page 1 when filter or search query changes
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [severityFilter, search]);

  const openIndex = useMemo(() => {
    if (!openUid) return -1;
    return filtered.findIndex((f) => f.finding_uid === openUid);
  }, [filtered, openUid]);

  const selected = openIndex >= 0 ? filtered[openIndex] : null;
  useScrollLock(Boolean(selected));

  useEffect(() => {
    if (openUid && modalBodyRef.current) {
      modalBodyRef.current.scrollTop = 0;
    }
  }, [openUid]);

  useEffect(() => {
    if (!selected) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpenUid(null);
      if (e.key === "ArrowRight" && openIndex < filtered.length - 1) {
        setOpenUid(filtered[openIndex + 1].finding_uid);
      }
      if (e.key === "ArrowLeft" && openIndex > 0) {
        setOpenUid(filtered[openIndex - 1].finding_uid);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selected, openIndex, filtered]);

  return (
    <div className="space-y-6">
      {/* Minimal ROI & Severity Bento Row (Slightly Bold Numbers) */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-card">
          <p className="text-xs font-medium text-slate-500">Critical Attention · P1</p>
          <p className="tabular-nums mt-1.5 text-2xl font-bold text-rose-600">{metrics.p1}</p>
          <p className="mt-1 text-[11px] text-slate-400">Immediate phone alert</p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-card">
          <p className="text-xs font-medium text-slate-500">Same-Day Review · P2</p>
          <p className="tabular-nums mt-1.5 text-2xl font-bold text-amber-600">{metrics.p2}</p>
          <p className="mt-1 text-[11px] text-slate-400">Scheduled fix queue</p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-card">
          <p className="text-xs font-medium text-slate-500">Auto-Calmed · P3</p>
          <p className="tabular-nums mt-1.5 text-2xl font-bold text-emerald-600">{metrics.p3}</p>
          <p className="mt-1 text-[11px] text-slate-400">Verified safe / Slack digest</p>
        </div>

        <div className="rounded-xl border border-emerald-200 bg-gradient-to-br from-emerald-50/80 to-white p-4 shadow-card">
          <div className="flex items-center justify-between">
            <p className="text-xs font-medium text-emerald-800">False-Alarm Noise Filtered</p>
            <Sparkles className="h-3.5 w-3.5 text-emerald-600" />
          </div>
          <p className="tabular-nums mt-1.5 text-2xl font-bold text-emerald-700">{metrics.noisePct}%</p>
          <p className="mt-1 text-[11px] text-emerald-700/80">
            {metrics.p3} of {metrics.total} signals needed zero wake-up calls
          </p>
        </div>
      </div>

      {/* Filter & Search Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white p-1 shadow-card">
          {["ALL", "P1", "P2", "P3"].map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={`rounded-md px-3 py-1 text-xs font-medium transition ${
                severityFilter === sev
                  ? "border border-slate-300 bg-slate-200/75 font-semibold text-slate-900"
                  : "border border-transparent text-slate-600 hover:bg-slate-100 hover:text-slate-900"
              }`}
            >
              {sev === "ALL" ? `All (${metrics.total})` : sev}
            </button>
          ))}
        </div>

        <input
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search service, IP, detector, or title..."
          className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm text-slate-900 placeholder-slate-400 shadow-card focus:border-slate-500 focus:outline-none sm:w-80"
        />
      </div>

      {/* Full-Width Paginated Clean Feed with Thicker Clear Row Dividers */}
      {filtered.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-300 bg-white p-12 text-center shadow-card">
          <ShieldCheck className="mx-auto h-10 w-10 text-emerald-600" />
          <h2 className="mt-3 text-base font-semibold text-slate-900">Your triage queue is clear</h2>
          <p className="mx-auto mt-1 max-w-md text-sm text-slate-500">
            Open the Simulator to replay realistic AWS CloudTrail, GuardDuty, Inspector, WAF, and Bitbucket signals.
          </p>
          <button type="button" onClick={onGoToSimulator} className="btn-tactile-primary mt-5 px-4 py-2 text-sm">
            Launch Simulator Scenarios
          </button>
        </div>
      ) : (
        <div className="overflow-hidden rounded-2xl border border-slate-300 bg-white shadow-card">
          <div className="divide-y-2 divide-slate-200">
            {queuePagination.pagedItems.map((f) => {
              const tr = f.triage_result;
              return (
                <button
                  key={f.finding_uid}
                  type="button"
                  onClick={() => setOpenUid(f.finding_uid)}
                  className="group flex w-full flex-col justify-between gap-3 px-5 py-4 text-left transition hover:bg-slate-100/70 sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      {tr ? (
                        <SeverityBadge severity={tr.severity_score} />
                      ) : (
                        <StatusPill label="Triaging..." tone="warn" />
                      )}
                      <StatusPill
                        label={viewMode === "human" ? getDetectorFriendlyName(f.source_detector) : f.source_detector}
                        tone="neutral"
                      />
                      {tr?.is_pci_scope && <StatusPill label="PCI Protected" tone="bad" />}
                      {viewMode === "engineer" && (
                        <span className="font-mono text-[11px] text-slate-400">{f.finding_uid}</span>
                      )}
                    </div>

                    <p className="text-sm font-semibold text-slate-900">
                      {viewMode === "human" ? getHumanHeadline(f) : f.title}
                    </p>

                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                      <span className="font-medium text-slate-700">{f.service_name ?? "cloud-service"}</span>
                      <span>·</span>
                      <span className={tr?.deploy_status === "active_deploy" ? "font-medium text-emerald-600" : ""}>
                        {tr?.deploy_status === "active_deploy" ? "Active Deploy" : "No Deploy Running"}
                      </span>
                      {f.source_ip && (
                        <>
                          <span>·</span>
                          <span className="font-mono">{f.source_ip}</span>
                        </>
                      )}
                      <span>·</span>
                      <span>{new Date(f.observed_at).toLocaleString()}</span>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-2.5">
                    {tr?.recommended_break_glass && (
                      <StatusPill label={`Playbook: ${tr.recommended_break_glass}`} tone="warn" />
                    )}
                    <span className="btn-tactile px-3 py-1.5 text-xs group-hover:from-slate-100 group-hover:to-slate-200">
                      Inspect
                      <ChevronRight className="h-3.5 w-3.5" />
                    </span>
                  </div>
                </button>
              );
            })}
          </div>

          <PaginationBar
            page={queuePagination.page}
            totalPages={queuePagination.totalPages}
            totalItems={queuePagination.totalItems}
            pageSize={queuePagination.pageSize}
            onPageChange={queuePagination.setPage}
          />
        </div>
      )}

      {/* Incident Investigation Popup Modal rendered via Portal on document.body for full-viewport blur */}
      {selected &&
        createPortal(
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Incident Investigation Details"
            className="fixed inset-0 z-[100] flex items-center justify-center bg-slate-900/45 p-4 backdrop-blur-sm"
            onClick={(e) => {
              if (e.target === e.currentTarget) setOpenUid(null);
            }}
          >
            <div className="animate-modal-in flex max-h-[88vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-elevated">
              {/* Fixed Non-Scrolling Modal Header */}
              <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-gradient-to-r from-slate-100 via-zinc-100/95 to-slate-200/80 px-6 py-4">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={selected.triage_result?.severity_score} />
                  <StatusPill
                    label={
                      viewMode === "human"
                        ? getDetectorFriendlyName(selected.source_detector)
                        : `${selected.source_detector.toUpperCase()} · ${selected.ingest_channel}`
                    }
                    tone="info"
                  />
                  {selected.is_simulated && <StatusPill label="Simulated" tone="neutral" />}
                </div>

                <div className="flex items-center gap-2">
                  <div className="inline-flex items-center rounded-lg border border-slate-200 bg-white p-0.5 text-xs">
                    <button
                      type="button"
                      aria-label="Previous incident"
                      disabled={openIndex <= 0}
                      onClick={() => openIndex > 0 && setOpenUid(filtered[openIndex - 1].finding_uid)}
                      className="rounded-md p-1 text-slate-600 hover:bg-slate-200/70 disabled:opacity-35"
                    >
                      <ChevronLeft className="h-4 w-4" />
                    </button>
                    <span className="tabular-nums px-2 text-[11px] text-slate-500">
                      {openIndex + 1} / {filtered.length}
                    </span>
                    <button
                      type="button"
                      aria-label="Next incident"
                      disabled={openIndex >= filtered.length - 1}
                      onClick={() => openIndex < filtered.length - 1 && setOpenUid(filtered[openIndex + 1].finding_uid)}
                      className="rounded-md p-1 text-slate-600 hover:bg-slate-200/70 disabled:opacity-35"
                    >
                      <ChevronRight className="h-4 w-4" />
                    </button>
                  </div>

                  {selected.triage_result?.recommended_break_glass && (
                    <button
                      type="button"
                      onClick={() => {
                        const uid = selected.finding_uid;
                        const pb = selected.triage_result!.recommended_break_glass!;
                        setOpenUid(null);
                        onJumpToBreakGlass(uid, pb);
                      }}
                      className="btn-tactile-danger px-3 py-1.5"
                    >
                      <Siren className="h-3.5 w-3.5" />
                      Emergency Action ({selected.triage_result.recommended_break_glass})
                    </button>
                  )}

                  <button
                    type="button"
                    aria-label="Close incident dialog"
                    onClick={() => setOpenUid(null)}
                    className="rounded-lg border border-slate-200 bg-white p-1.5 text-slate-500 hover:bg-slate-50 hover:text-slate-900"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>
              </div>

              {/* Scrollable Modal Body */}
              <div ref={modalBodyRef} className="flex-1 space-y-5 overflow-y-auto overscroll-contain p-6">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h2 className="text-lg font-semibold leading-snug text-slate-900">
                      {viewMode === "human" ? getHumanHeadline(selected) : selected.title}
                    </h2>
                    <p className="mt-1 text-xs text-slate-500">
                      Service: <strong className="text-slate-700">{selected.service_name ?? "unknown"}</strong> · Observed{" "}
                      {new Date(selected.observed_at).toLocaleString()}
                    </p>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={exportingFmt !== null}
                      onClick={async () => {
                        setExportingFmt("md");
                        try {
                          await api.downloadFindingReport(selected.finding_uid, "md");
                        } finally {
                          setExportingFmt(null);
                        }
                      }}
                      className="btn-tactile px-2.5 py-1.5"
                    >
                      <FileText className="h-3.5 w-3.5" />
                      {exportingFmt === "md" ? "Exporting..." : "Markdown"}
                    </button>
                    <button
                      type="button"
                      disabled={exportingFmt !== null}
                      onClick={async () => {
                        setExportingFmt("pdf");
                        try {
                          await api.downloadFindingReport(selected.finding_uid, "pdf");
                        } finally {
                          setExportingFmt(null);
                        }
                      }}
                      className="btn-tactile-primary px-2.5 py-1.5"
                    >
                      <Download className="h-3.5 w-3.5" />
                      {exportingFmt === "pdf" ? "Generating PDF..." : "Export PDF"}
                    </button>
                  </div>
                </div>

                {/* 5-Step Interactive Storyline */}
                <SignalStoryline finding={selected} viewMode={viewMode} />

                {/* AI Plain-English Summary Card */}
                {selected.triage_result && (
                  <div className="rounded-xl border border-slate-200 bg-slate-50/50 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 text-xs font-semibold text-slate-800">
                        <Cpu className="h-4 w-4 text-emerald-600" />
                        Plain-English Incident Briefing
                      </div>
                      <StatusPill
                        label={
                          selected.triage_result.generation_mode === "ollama"
                            ? `Written by ${selected.triage_result.model_name}`
                            : "Deterministic Summary"
                        }
                        tone={selected.triage_result.generation_mode === "ollama" ? "good" : "neutral"}
                      />
                    </div>

                    <p className="mt-2.5 whitespace-pre-line text-sm leading-relaxed text-slate-700">
                      {selected.triage_result.plain_english_summary}
                    </p>

                    <div className="mt-3.5 border-t border-slate-200 pt-3">
                      <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                        Suggested Next Steps
                      </p>
                      <ul className="mt-2 space-y-1.5">
                        {selected.triage_result.recommended_next_steps.map((step, i) => (
                          <li key={i} className="flex items-start gap-2 text-xs text-slate-700">
                            <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                            <span>{step}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                )}

                {/* Similar Past Incidents & Runbooks (RAG) */}
                <SimilarIncidentsCard findingUid={selected.finding_uid} />

                {/* Live What-If Sandbox */}
                {selected.triage_result && <WhatIfContextCard finding={selected} />}

                {/* Engineer Raw Telemetry */}
                {viewMode === "engineer" && (
                  <div className="rounded-xl border border-slate-300 bg-slate-50 p-4 text-xs text-slate-800">
                    <div className="mb-2 flex items-center gap-1.5 font-semibold text-emerald-800">
                      <Terminal className="h-3.5 w-3.5" />
                      AWS Telemetry & Rule Proof
                    </div>
                    <div className="grid grid-cols-1 gap-1.5 font-mono text-[11px] sm:grid-cols-2">
                      <div>finding_uid: {selected.finding_uid}</div>
                      <div>matched_rule: {selected.triage_result?.matched_rule ?? "none"}</div>
                      <div>source_ip: {selected.source_ip ?? "n/a"}</div>
                      <div>actor: {selected.actor ?? "n/a"}</div>
                      <div>access_key_id: {selected.access_key_id ?? "n/a"}</div>
                      <div>channel: {selected.triage_result?.recommended_channel ?? "n/a"}</div>
                      <div className="sm:col-span-2 truncate">resource_id: {selected.resource_id ?? "n/a"}</div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>,
          document.body,
        )}
    </div>
  );
}

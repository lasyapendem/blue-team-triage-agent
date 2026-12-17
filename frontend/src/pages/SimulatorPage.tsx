import { useState } from "react";
import { ArrowRight, Loader2, Play, Radio, Rocket, Sparkles } from "lucide-react";
import type { AsyncIngestAccepted, SecurityFinding, SimulatorScenario } from "../types/api";
import type { ViewMode } from "../layouts/DashboardLayout";
import { SeverityBadge, StatusPill } from "../components/SeverityBadge";
import { getHumanHeadline } from "../utils/whatIfScorer";

interface SimulatorPageProps {
  scenarios: SimulatorScenario[];
  viewMode: ViewMode;
  userRole: string;
  onRunScenario: (scenarioKey: string) => Promise<SecurityFinding>;
  onRunAllScenarios: () => Promise<SecurityFinding[]>;
  onRunAsyncWebhookTest: () => Promise<AsyncIngestAccepted>;
  onOpenTriageQueue: () => void;
}

const FRIENDLY_SCENARIO_SUMMARIES: Record<string, { title: string; subtitle: string }> = {
  deploy_key_outside_pipeline: {
    title: "1. Stolen Deploy Key Outside Hours",
    subtitle: "Someone uses a CI/CD password from an unknown IP while no release is scheduled.",
  },
  expected_deploy_iam_change: {
    title: "2. Normal Bitbucket Release (False-Alarm Test)",
    subtitle: "A scheduled pipeline changes permissions from a trusted IP — agent calms it to P3.",
  },
  guardduty_fargate_anomaly: {
    title: "3. Suspicious Container Behavior (GuardDuty)",
    subtitle: "A live payment container opens an unexpected reverse shell connection.",
  },
  root_login: {
    title: "4. Master AWS Root Console Login",
    subtitle: "The highest-privilege root account signs in directly from outside the office.",
  },
  waf_payout_spike: {
    title: "5. Payment API Abuse Flood (WAF Spike)",
    subtitle: "18,400 suspicious requests hit the PCI-protected payout API in two minutes.",
  },
  inspector_ecr_cve: {
    title: "6. Critical Vulnerability in Container Image",
    subtitle: "Inspector discovers an exploitable OpenSSL flaw waiting to be patched.",
  },
};

export function SimulatorPage({
  scenarios,
  viewMode,
  userRole,
  onRunScenario,
  onRunAllScenarios,
  onRunAsyncWebhookTest,
  onOpenTriageQueue,
}: SimulatorPageProps) {
  const canManage = userRole === "Incident Manager";
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [lastResults, setLastResults] = useState<SecurityFinding[]>([]);
  const [asyncAccepted, setAsyncAccepted] = useState<AsyncIngestAccepted | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleSingle = async (key: string) => {
    setError(null);
    setAsyncAccepted(null);
    setBusyKey(key);
    try {
      const finding = await onRunScenario(key);
      setLastResults([finding]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Simulation failed");
    } finally {
      setBusyKey(null);
    }
  };

  const handleAll = async () => {
    setError(null);
    setAsyncAccepted(null);
    setBusyKey("__all__");
    try {
      const findings = await onRunAllScenarios();
      setLastResults(findings);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Batch simulation failed");
    } finally {
      setBusyKey(null);
    }
  };

  const handleAsyncStreamTest = async () => {
    setError(null);
    setLastResults([]);
    setBusyKey("__async__");
    try {
      const res = await onRunAsyncWebhookTest();
      setAsyncAccepted(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Async queue webhook failed");
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-card">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Blue Team Signal Simulator</h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-500">
            Test realistic cloud attacks and normal deployments safely on your laptop—no AWS account needed.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={handleAsyncStreamTest}
            disabled={!canManage || busyKey !== null}
            className="btn-tactile py-2.5 text-sm"
          >
            {busyKey === "__async__" ? (
              <Loader2 className="h-4 w-4 animate-spin text-slate-700" />
            ) : (
              <Radio className="h-4 w-4 text-emerald-600" />
            )}
            {busyKey === "__async__" ? "Queueing 202..." : "Fire Async Webhook (202)"}
          </button>

          <button type="button" onClick={handleAll} disabled={!canManage || busyKey !== null} className="btn-tactile-primary py-2.5 text-sm">
            {busyKey === "__all__" ? (
              <Loader2 className="h-4 w-4 animate-spin text-slate-700" />
            ) : (
              <Rocket className="h-4 w-4 text-slate-700" />
            )}
            {busyKey === "__all__" ? "Simulating All 6..." : "Run All 6 Scenarios"}
          </button>
        </div>
      </div>

      {asyncAccepted && (
        <div className="animate-dropdown-in flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-emerald-200 bg-emerald-50/80 p-4 text-xs text-emerald-900">
          <div className="flex items-center gap-2.5">
            <Radio className="h-4 w-4 animate-pulse text-emerald-600" />
            <div>
              <span className="font-semibold">HTTP 202 Accepted ({asyncAccepted.finding_uids.join(", ")}): </span>
              <span>{asyncAccepted.message}</span>
            </div>
          </div>
          <button type="button" onClick={onOpenTriageQueue} className="btn-tactile px-3 py-1.5">
            Watch Live in Triage Queue
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {busyKey !== null && (
        <div className="animate-dropdown-in flex items-center gap-3 rounded-xl border border-slate-300 bg-slate-100/80 px-4 py-3 text-xs font-medium text-slate-700">
          <Loader2 className="h-4 w-4 animate-spin text-slate-700" />
          <span>
            Ingesting AWS security signals, enriching with Context Store, scoring P1/P2/P3, generating AI briefing, and
            sealing WORM register...
          </span>
        </div>
      )}

      {!canManage && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900">
          Signed in as <strong>{userRole}</strong> (read-only). Only an <strong>Incident Manager</strong> can trigger
          simulator scenarios.
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 p-3.5 text-sm text-rose-800">{error}</div>
      )}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
        {scenarios.map((s) => {
          const friendly = FRIENDLY_SCENARIO_SUMMARIES[s.key];
          return (
            <div
              key={s.key}
              className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-5 shadow-card transition hover:border-slate-300"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <StatusPill label={s.detector} tone="info" />
                  <SeverityBadge severity={s.expected_severity} />
                </div>
                <h3 className="mt-3.5 text-base font-semibold text-slate-900">
                  {viewMode === "human" && friendly ? friendly.title : s.title}
                </h3>
                <p className="mt-1.5 text-sm leading-relaxed text-slate-500">
                  {viewMode === "human" && friendly ? friendly.subtitle : s.description}
                </p>
              </div>

              <button type="button" onClick={() => handleSingle(s.key)} disabled={!canManage || busyKey !== null} className="btn-tactile mt-5 w-full">
                {busyKey === s.key ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-slate-700" />
                ) : (
                  <Play className="h-3.5 w-3.5 text-slate-700" />
                )}
                {busyKey === s.key ? "Injecting & Analyzing..." : "Trigger Scenario"}
              </button>
            </div>
          );
        })}
      </div>

      {lastResults.length > 0 && (
        <div className="animate-dropdown-in rounded-2xl border border-emerald-200 bg-emerald-50/70 p-5 shadow-card">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-emerald-900">
              <Sparkles className="h-4 w-4 text-emerald-600" />
              Processed {lastResults.length} Scenario{lastResults.length > 1 ? "s" : ""} & Sealed to WORM Ledger
            </div>
            <button type="button" onClick={onOpenTriageQueue} className="btn-tactile px-3.5 py-1.5">
              Inspect Signal Storyline
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="mt-3 grid grid-cols-1 gap-2 md:grid-cols-2">
            {lastResults.map((res) => (
              <div
                key={res.finding_uid}
                className="flex items-center justify-between gap-3 rounded-xl border border-emerald-200 bg-white px-3.5 py-2.5 text-xs"
              >
                <div className="min-w-0">
                  <div className="truncate font-semibold text-slate-900">
                    {viewMode === "human" ? getHumanHeadline(res) : res.title}
                  </div>
                  <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                    {res.finding_uid} · {res.triage_result?.matched_rule ?? "-"}
                  </div>
                </div>
                <SeverityBadge severity={res.triage_result?.severity_score} />
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

import { useState } from "react";
import { BellRing, Cpu, Database, FileLock2, Radio, ShieldCheck } from "lucide-react";
import type { SecurityFinding } from "../types/api";
import { getDetectorFriendlyName } from "../utils/whatIfScorer";

interface SignalStorylineProps {
  finding: SecurityFinding;
  viewMode: "human" | "engineer";
}

export function SignalStoryline({ finding, viewMode }: SignalStorylineProps) {
  const [activeStation, setActiveStation] = useState<number>(2);
  const tr = finding.triage_result;
  const sev = tr?.severity_score ?? "P3";
  const isCalmed = sev === "P3";

  const stations = [
    {
      id: 0,
      label: "Signal In",
      sub: viewMode === "human" ? getDetectorFriendlyName(finding.source_detector) : finding.source_detector.toUpperCase(),
      icon: Radio,
      detail:
        viewMode === "human"
          ? `Detected by ${getDetectorFriendlyName(finding.source_detector)} targeting ${finding.service_name ?? "your cloud service"}.`
          : `detector=${finding.source_detector} · channel=${finding.ingest_channel} · rule=${finding.rule_or_type}`,
    },
    {
      id: 1,
      label: "Context Check",
      sub: tr
        ? tr.deploy_status === "active_deploy" && tr.ip_status === "trusted_known_ip"
          ? "Verified Deploy + IP"
          : `${tr.ip_status === "trusted_known_ip" ? "Trusted IP" : "Untrusted IP"} · ${
              tr.deploy_status === "active_deploy" ? "Deploy Open" : "No Deploy"
            }`
        : "Pending",
      icon: Database,
      detail: tr
        ? viewMode === "human"
          ? `${tr.deploy_status === "active_deploy" ? "An expected Bitbucket deployment is running." : "No Bitbucket deployment was active."} Caller IP is ${
              tr.ip_status === "trusted_known_ip" ? "on your office/runner allow-list." : "not recognized."
            }`
          : `ip_status=${tr.ip_status} · deploy_status=${tr.deploy_status} · pci_scope=${String(tr.is_pci_scope)}`
        : "Waiting for Context Store enrichment.",
    },
    {
      id: 2,
      label: isCalmed ? "Calmed (P3)" : `Escalated (${sev})`,
      sub: tr ? (viewMode === "human" ? (isCalmed ? "Noise Suppressed" : "Action Needed") : tr.matched_rule) : "Pending",
      icon: ShieldCheck,
      detail: tr?.scoring_reason ?? "Awaiting deterministic scoring.",
    },
    {
      id: 3,
      label: "AI Translator",
      sub: tr?.generation_mode === "ollama" ? `Ollama ${tr.model_name}` : "Safe Fallback Brief",
      icon: Cpu,
      detail:
        tr?.plain_english_summary ??
        "Local Ollama translates the verified facts into plain English without ever inventing evidence.",
    },
    {
      id: 4,
      label: isCalmed ? "Digest + WORM" : "Page + WORM",
      sub: tr?.recommended_break_glass ? `Suggests ${tr.recommended_break_glass}` : "Audit Logged",
      icon: isCalmed ? FileLock2 : BellRing,
      detail:
        tr?.recommended_channel === "phone_page"
          ? "Sent to on-call P1/P2 alerting channel and sealed into the SHA-256 WORM Incident Register."
          : "Quietly batched for Slack Daily Digest so engineers are not woken up, and logged in Incident Register.",
    },
  ];

  const toneRing = isCalmed
    ? "border-emerald-300 bg-emerald-50 text-emerald-800"
    : sev === "P1"
      ? "border-rose-300 bg-rose-50 text-rose-800"
      : "border-amber-300 bg-amber-50 text-amber-800";

  return (
    <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4">
      <div className="mb-3 flex items-center justify-between">
        <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
          Signal Journey · Click any step
        </span>
        <span
          className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
            isCalmed ? "bg-emerald-100 text-emerald-700" : "bg-rose-100 text-rose-700"
          }`}
        >
          {isCalmed ? "Detoured to Calm Track (No Wake-Up)" : `Routed to ${sev} Priority Track`}
        </span>
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
        {stations.map((st, idx) => {
          const Icon = st.icon;
          const active = activeStation === idx;
          return (
            <button
              key={st.id}
              type="button"
              onClick={() => setActiveStation(idx)}
              className={`group relative flex flex-col items-start rounded-lg border p-2.5 text-left transition-all ${
                active ? `${toneRing} shadow-sm` : "border-slate-200 bg-white text-slate-600 hover:border-slate-300"
              }`}
            >
              <div className="flex w-full items-center justify-between">
                <Icon className="h-3.5 w-3.5 shrink-0" />
                <span className="text-[10px] font-semibold opacity-60">0{idx + 1}</span>
              </div>
              <span className="mt-1.5 text-xs font-semibold leading-tight">{st.label}</span>
              <span className="mt-0.5 line-clamp-1 text-[10px] opacity-80">{st.sub}</span>
            </button>
          );
        })}
      </div>

      <div
        key={activeStation}
        className="animate-dropdown-in mt-3 rounded-lg border border-slate-200 bg-white px-3.5 py-2.5 text-xs text-slate-700"
      >
        <span className="font-semibold text-slate-900">{stations[activeStation].label}: </span>
        <span>{stations[activeStation].detail}</span>
      </div>
    </div>
  );
}

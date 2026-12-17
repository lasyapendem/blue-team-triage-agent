import React, { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import {
  Activity,
  BellRing,
  Code2,
  Cpu,
  Database,
  Eye,
  FileLock2,
  LogOut,
  Menu,
  PlayCircle,
  RefreshCw,
  Settings,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import type { HealthResponse } from "../types/api";
import type { StreamStatus } from "../hooks/useEventStream";
import { StatusPill } from "../components/SeverityBadge";
import { useScrollLock } from "../hooks/useScrollLock";

export type NavTab = "triage" | "context" | "actions" | "register" | "simulator";
export type ViewMode = "human" | "engineer";

interface DashboardLayoutProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  viewMode: ViewMode;
  onChangeViewMode: (mode: ViewMode) => void;
  health: HealthResponse | null;
  p1Count: number;
  loading: boolean;
  streamStatus?: StreamStatus;
  onRefresh: () => void;
  userEmail?: string;
  userRole?: string;
  onSignOut?: () => void;
  children: React.ReactNode;
}

const NAV_ITEMS: {
  id: NavTab;
  label: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  { id: "triage", label: "Triage Queue", subtitle: "Live priority & storyline", icon: ShieldAlert },
  { id: "context", label: "Context Store", subtitle: "IPs, deploys & owners", icon: Database },
  { id: "actions", label: "Alerting & Break-Glass", subtitle: "Pages, Slack & SSM gates", icon: BellRing },
  { id: "register", label: "Incident Register", subtitle: "SHA-256 WORM ledger", icon: FileLock2 },
  { id: "simulator", label: "Simulator", subtitle: "6 AWS & deploy tests", icon: PlayCircle },
];

export function DashboardLayout({
  activeTab,
  onSelectTab,
  viewMode,
  onChangeViewMode,
  health,
  p1Count,
  loading,
  streamStatus = "offline",
  onRefresh,
  userEmail,
  userRole,
  onSignOut,
  children,
}: DashboardLayoutProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);

  const currentItem = NAV_ITEMS.find((i) => i.id === activeTab) ?? NAV_ITEMS[0];
  useScrollLock(settingsOpen);

  useEffect(() => {
    if (!settingsOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setSettingsOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [settingsOpen]);

  const handleSelect = (tab: NavTab) => {
    onSelectTab(tab);
    setMobileMenuOpen(false);
  };

  return (
    <div className="min-h-screen bg-[#F7F8FA] text-slate-900 lg:flex">
      {/* Mobile Sidebar Overlay */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/25 backdrop-blur-sm lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Minimal Light Left Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 shrink-0 flex-col border-r border-slate-200 bg-white transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
          mobileMenuOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        {/* Brand (Slightly Larger Typography) */}
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-slate-300 bg-slate-100 text-slate-800 shadow-sm">
              <Activity className="h-4.5 w-4.5" />
            </div>
            <div className="min-w-0">
              <h1 className="truncate text-base font-semibold tracking-tight text-slate-950">Blue Team Triage</h1>
              <p className="truncate text-xs font-medium text-slate-600">Signals → Clarity</p>
            </div>
          </div>

          <button
            type="button"
            aria-label="Close navigation"
            onClick={() => setMobileMenuOpen(false)}
            className="rounded-md p-1 text-slate-400 hover:text-slate-700 lg:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Navigation Links (Slightly Larger Font + High Contrast + Clean Ash Selection) */}
        <nav className="flex-1 space-y-1.5 overflow-y-auto px-3 py-4" aria-label="Main navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleSelect(item.id)}
                className={`flex w-full items-center gap-3 rounded-xl px-3.5 py-3 text-left transition-all ${
                  active
                    ? "border border-slate-300 bg-slate-200/80 text-slate-950 shadow-sm"
                    : "border border-transparent text-slate-800 hover:bg-slate-100 hover:text-slate-950"
                }`}
              >
                <Icon className={`h-[18px] w-[18px] shrink-0 ${active ? "text-slate-900" : "text-slate-600"}`} />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-sm font-semibold">{item.label}</span>
                    {item.id === "triage" && p1Count > 0 && (
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                          active
                            ? "border border-rose-200 bg-rose-100 text-rose-800"
                            : "bg-rose-100 text-rose-700"
                        }`}
                      >
                        {p1Count}
                      </span>
                    )}
                  </div>
                  <p className={`truncate text-xs ${active ? "text-slate-700 font-medium" : "text-slate-600"}`}>
                    {item.subtitle}
                  </p>
                </div>
              </button>
            );
          })}
        </nav>

        {/* Bottom Sidebar Settings & Account Footer */}
        <div className="space-y-2.5 border-t border-slate-200 p-3.5">
          <button
            type="button"
            onClick={() => setSettingsOpen(true)}
            className="flex w-full items-center gap-3 rounded-xl border border-slate-300 border-b-2 border-b-slate-400/90 bg-gradient-to-b from-white to-slate-100 px-3.5 py-2.5 text-left shadow-sm transition-all hover:from-slate-50 hover:to-slate-200/80 active:translate-y-px"
          >
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-slate-300 bg-white text-slate-700">
              <Settings className="h-4 w-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold text-slate-900">Settings</span>
                <span
                  className={`h-2 w-2 rounded-full ${
                    health?.database_connected ? "bg-emerald-500" : "bg-rose-500"
                  }`}
                />
              </div>
              <p className="truncate text-xs font-medium text-slate-600">
                {health?.ollama_available
                  ? `${health.ollama_configured_model} · Safe Mode`
                  : "Runtime & AI details"}
              </p>
            </div>
          </button>

          {userEmail && onSignOut && (
            <div className="flex items-center justify-between gap-2 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2">
              <div className="min-w-0 flex-1">
                <p className="truncate text-xs font-medium text-slate-700" title={userEmail}>
                  {userEmail}
                </p>
                {userRole && (
                  <p className="truncate text-[10px] font-semibold text-emerald-700">{userRole}</p>
                )}
              </div>
              <button
                type="button"
                aria-label="Sign out"
                onClick={onSignOut}
                className="btn-tactile shrink-0 px-2.5 py-1 text-[11px]"
              >
                <LogOut className="h-3 w-3" />
                Sign out
              </button>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Ash Theme Header */}
        <header className="sticky top-0 z-20 flex items-center justify-between gap-4 border-b border-slate-300 bg-gradient-to-r from-slate-100 via-zinc-100/95 to-slate-200/80 px-4 py-3.5 backdrop-blur-md sm:px-6">
          {/* Site-wide Animated Loading Progress Bar */}
          {loading && (
            <div
              aria-label="Loading indicator"
              className="pointer-events-none absolute inset-x-0 bottom-0 h-0.5 overflow-hidden bg-slate-200/70"
            >
              <div className="animate-top-progress h-full w-1/3 rounded-full bg-slate-600" />
            </div>
          )}
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Open navigation"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-lg border border-slate-300 bg-white/85 p-1.5 text-slate-700 hover:bg-white lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div>
              <h2 className="text-base font-semibold text-slate-950 sm:text-lg">{currentItem.label}</h2>
              <p className="hidden text-xs font-medium text-slate-600 sm:block">{currentItem.subtitle}</p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* Real-Time SSE Live Status Pill */}
            <div
              title="Real-time Server-Sent Events stream"
              className={`hidden items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold sm:inline-flex ${
                streamStatus === "connected"
                  ? "border-emerald-200 bg-emerald-50/90 text-emerald-700"
                  : streamStatus === "connecting"
                    ? "border-amber-200 bg-amber-50/90 text-amber-700"
                    : "border-slate-300 bg-white/80 text-slate-500"
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  streamStatus === "connected"
                    ? "animate-pulse bg-emerald-500"
                    : streamStatus === "connecting"
                      ? "bg-amber-500"
                      : "bg-slate-400"
                }`}
              />
              <span>{streamStatus === "connected" ? "Live" : streamStatus === "connecting" ? "Syncing" : "Polling"}</span>
            </div>

            {/* Human vs Engineer Toggle */}
            <div className="inline-flex rounded-lg border border-slate-300 bg-white/85 p-0.5 shadow-sm">
              <button
                type="button"
                onClick={() => onChangeViewMode("human")}
                className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-medium transition ${
                  viewMode === "human"
                    ? "border border-slate-300 bg-slate-200/75 text-slate-900 font-semibold"
                    : "text-slate-700 hover:text-slate-950"
                }`}
              >
                <Eye className="h-3.5 w-3.5" />
                <span>Human View</span>
              </button>
              <button
                type="button"
                onClick={() => onChangeViewMode("engineer")}
                className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-medium transition ${
                  viewMode === "engineer"
                    ? "border border-slate-300 bg-slate-200/75 text-slate-900 font-semibold"
                    : "text-slate-700 hover:text-slate-950"
                }`}
              >
                <Code2 className="h-3.5 w-3.5" />
                <span>Engineer View</span>
              </button>
            </div>

            <button
              type="button"
              aria-label="Refresh data"
              onClick={onRefresh}
              disabled={loading}
              className="btn-tactile h-9 px-3 py-1.5 text-xs"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              <span className="hidden sm:inline">Refresh</span>
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6">
          <div key={activeTab} className="animate-page-in">
            {children}
          </div>
        </main>
      </div>

      {/* Settings & System Configuration Modal rendered via Portal directly on document.body */}
      {settingsOpen &&
        createPortal(
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Settings"
            className="fixed inset-0 z-[100] flex items-center justify-center bg-slate-900/45 p-4 backdrop-blur-sm"
            onClick={(e) => {
              if (e.target === e.currentTarget) setSettingsOpen(false);
            }}
          >
            <div className="animate-modal-in flex max-h-[88vh] w-full max-w-lg flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-elevated">
              <div className="flex shrink-0 items-center justify-between border-b border-slate-200 bg-gradient-to-r from-slate-100 to-slate-200/70 px-6 py-4">
                <div className="flex items-center gap-2.5">
                  <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-slate-300 bg-white text-slate-700">
                    <Settings className="h-4 w-4" />
                  </div>
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">System Settings & Runtime</h3>
                    <p className="text-[11px] text-slate-600">Local AI, database, safety guards & connectors</p>
                  </div>
                </div>
                <button
                  type="button"
                  aria-label="Close settings"
                  onClick={() => setSettingsOpen(false)}
                  className="rounded-lg border border-slate-200 bg-white p-1.5 text-slate-500 hover:bg-slate-50 hover:text-slate-900"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="flex-1 space-y-4 overflow-y-auto overscroll-contain p-6 text-xs">
                {/* Local AI Card */}
                <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-semibold text-slate-800">
                      <Cpu className="h-4 w-4 text-emerald-600" />
                      Local LLM Summarizer (Ollama)
                    </div>
                    <StatusPill
                      label={health?.ollama_available ? "Connected" : "Fallback Active"}
                      tone={health?.ollama_available ? "good" : "warn"}
                    />
                  </div>
                  <div className="mt-3 space-y-1.5 text-slate-600">
                    <div className="flex justify-between">
                      <span>Configured Model</span>
                      <span className="font-mono font-semibold text-slate-900">
                        {health?.ollama_configured_model ?? "qwen2.5:7b"}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span>Ollama Endpoint</span>
                      <span className="font-mono text-slate-700">
                        {health?.ollama_base_url ?? "http://localhost:11434"}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Infrastructure & Guardrails */}
                <div className="divide-y-2 divide-slate-200 rounded-xl border border-slate-300 bg-white">
                  <div className="flex items-center justify-between px-4 py-3">
                    <span className="font-medium text-slate-600">Database Storage</span>
                    <StatusPill
                      label={
                        health?.database_connected
                          ? health.database_backend === "postgresql"
                            ? "PostgreSQL Connected"
                            : "SQLite WAL Connected"
                          : "Offline"
                      }
                      tone={health?.database_connected ? "good" : "bad"}
                    />
                  </div>
                  <div className="flex items-center justify-between px-4 py-3">
                    <span className="font-medium text-slate-600">Alerting Delivery (Twilio / Slack)</span>
                    <StatusPill
                      label={health?.alert_dry_run !== false ? "Dry-Run Safe" : "Live Credentials Active"}
                      tone={health?.alert_dry_run !== false ? "info" : "warn"}
                    />
                  </div>
                  <div className="flex items-center justify-between px-4 py-3">
                    <span className="font-medium text-slate-600">Break-Glass SSM Automation</span>
                    <StatusPill
                      label={health?.break_glass_live_enabled ? "LIVE ARMED" : "Dry-Run Guarded"}
                      tone={health?.break_glass_live_enabled ? "bad" : "good"}
                    />
                  </div>
                  <div className="flex items-center justify-between px-4 py-3">
                    <span className="font-medium text-slate-600">AWS / Signal Ingestion</span>
                    <StatusPill
                      label={health?.aws_live_configured ? "AWS Connected" : "Local Simulator & Webhooks"}
                      tone={health?.aws_live_configured ? "good" : "neutral"}
                    />
                  </div>
                  <div className="flex items-center justify-between px-4 py-3">
                    <span className="font-medium text-slate-600">Session Security & RBAC</span>
                    <StatusPill
                      label={health?.rbac_enforced !== false ? `JWT HS256 · ${userRole ?? "Operator"}` : "Unenforced"}
                      tone="good"
                    />
                  </div>
                  <div className="flex items-center justify-between px-4 py-3">
                    <span className="font-medium text-slate-600">Alert Storm Cooldown</span>
                    <StatusPill label={`${health?.alert_cooldown_minutes ?? 15} min dedup`} tone="info" />
                  </div>
                  <div className="flex items-center justify-between px-4 py-3">
                    <span className="font-medium text-slate-600">Auto P3 Slack Digest</span>
                    <StatusPill
                      label={
                        health?.p3_digest_schedule_enabled !== false
                          ? `Scheduled (${health?.p3_digest_interval_minutes ?? 1440}m)`
                          : "Manual Only"
                      }
                      tone={health?.p3_digest_schedule_enabled !== false ? "good" : "neutral"}
                    />
                  </div>
                  <div className="flex items-center justify-between px-4 py-3">
                    <span className="font-medium text-slate-600">Live Stream (SSE)</span>
                    <StatusPill
                      label={`${health?.sse_clients_connected ?? (streamStatus === "connected" ? 1 : 0)} connected`}
                      tone={streamStatus === "connected" ? "good" : "neutral"}
                    />
                  </div>
                  <div className="flex items-center justify-between px-4 py-3">
                    <span className="font-medium text-slate-600">RAG Incident Memory</span>
                    <StatusPill
                      label={
                        health?.rag_enabled !== false
                          ? `ChromaDB · ${health?.rag_indexed_count ?? 0} docs`
                          : "Unavailable"
                      }
                      tone={health?.rag_enabled !== false ? "good" : "warn"}
                    />
                  </div>
                </div>

                <div className="flex items-start gap-2 rounded-xl border border-emerald-200 bg-emerald-50/70 p-3 text-[11px] text-emerald-900">
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
                  <span>
                    Deterministic rules always assign P1/P2/P3 first. Local Ollama generates plain-English summaries
                    only and cannot alter severity or trigger Break-Glass playbooks.
                  </span>
                </div>
              </div>
            </div>
          </div>,
          document.body,
        )}
    </div>
  );
}

import React, { useState } from "react";
import { GitBranch, Globe, Loader2, Plus, Shield, Sparkles, Trash2 } from "lucide-react";
import type { AssetOwner, DeployWindow, KnownIp } from "../types/api";
import { PaginationBar, usePagination } from "../components/Pagination";
import { StatusPill } from "../components/SeverityBadge";

interface ContextStorePageProps {
  knownIps: KnownIp[];
  assetOwners: AssetOwner[];
  deployWindows: DeployWindow[];
  userRole: string;
  onSeedDefaults: () => Promise<void>;
  onAddIp: (payload: { cidr_or_ip: string; label: string; category: string; trusted: boolean; notes?: string }) => Promise<void>;
  onDeleteIp: (id: number) => Promise<void>;
  onAddOwner: (payload: {
    resource_pattern: string;
    service_name: string;
    owner_team: string;
    owner_name: string;
    oncall_phone?: string;
    slack_channel?: string;
    is_pci_scope: boolean;
  }) => Promise<void>;
  onDeleteOwner: (id: number) => Promise<void>;
  onSimulateDeploy: (payload: Record<string, unknown>) => Promise<void>;
}

export function ContextStorePage({
  knownIps,
  assetOwners,
  deployWindows,
  userRole,
  onSeedDefaults,
  onAddIp,
  onDeleteIp,
  onAddOwner,
  onDeleteOwner,
  onSimulateDeploy,
}: ContextStorePageProps) {
  const [ipForm, setIpForm] = useState({ cidr_or_ip: "", label: "", category: "office_vpn", trusted: true });
  const [ownerForm, setOwnerForm] = useState({
    resource_pattern: "",
    service_name: "",
    owner_team: "",
    owner_name: "",
    oncall_phone: "+15550109999",
    slack_channel: "#secops",
    is_pci_scope: false,
  });
  const [error, setError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const busy = busyAction !== null;
  const canManage = userRole === "Incident Manager";

  const ipPagination = usePagination(knownIps, 5);
  const ownerPagination = usePagination(assetOwners, 5);
  const deployPagination = usePagination(deployWindows, 5);

  const handleAddIp = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusyAction("ip");
    try {
      await onAddIp(ipForm);
      setIpForm({ cidr_or_ip: "", label: "", category: "office_vpn", trusted: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add IP");
    } finally {
      setBusyAction(null);
    }
  };

  const handleAddOwner = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusyAction("owner");
    try {
      await onAddOwner(ownerForm);
      setOwnerForm({
        resource_pattern: "",
        service_name: "",
        owner_team: "",
        owner_name: "",
        oncall_phone: "+15550109999",
        slack_channel: "#secops",
        is_pci_scope: false,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add asset owner");
    } finally {
      setBusyAction(null);
    }
  };

  const handleOpenDeploy = async () => {
    setError(null);
    setBusyAction("deploy");
    try {
      await onSimulateDeploy({
        repository_slug: "payout-service",
        service_name: "payout-service",
        pipeline_uuid: `{manual-ui-${Date.now()}}`,
        build_number: Math.floor(Math.random() * 900) + 100,
        state: "IN_PROGRESS",
        actor_name: "lasya.dev",
        branch: "main",
        runner_ip: "34.199.54.11",
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to register deploy window");
    } finally {
      setBusyAction(null);
    }
  };

  const handleSeed = async () => {
    setError(null);
    setBusyAction("seed");
    try {
      await onSeedDefaults();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to seed defaults");
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-card">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Context Store (Known IPs · Bitbucket Deploys · Asset Owners)
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-slate-500">
            The brain that stops alert fatigue: alarms coming from a trusted IP during an open Bitbucket release are
            calmed to P3; payment services in PCI Scope stay strictly protected.
          </p>
        </div>

        <button type="button" onClick={handleSeed} disabled={!canManage || busy} className="btn-tactile-primary">
          {busyAction === "seed" ? (
            <Loader2 className="h-4 w-4 animate-spin text-slate-700" />
          ) : (
            <Sparkles className="h-4 w-4 text-slate-600" />
          )}
          {busyAction === "seed" ? "Seeding Defaults..." : "Seed Default Context Data"}
        </button>
      </div>

      {!canManage && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900">
          Signed in as <strong>{userRole}</strong> (read-only). Only an <strong>Incident Manager</strong> can edit Known
          IPs, Asset Owners, or simulate Bitbucket deploys.
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 p-3.5 text-sm text-rose-800">{error}</div>
      )}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        {/* Known IPs */}
        <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-card">
          <div className="flex items-center gap-2">
            <Globe className="h-4 w-4 text-emerald-600" />
            <h3 className="text-sm font-semibold text-slate-900">Known IPs & CIDRs ({knownIps.length})</h3>
          </div>

          <form onSubmit={handleAddIp} className="grid grid-cols-1 gap-2 sm:grid-cols-12">
            <input
              required
              value={ipForm.cidr_or_ip}
              onChange={(e) => setIpForm({ ...ipForm, cidr_or_ip: e.target.value })}
              placeholder="CIDR/IP (e.g. 198.51.100.0/24)"
              className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs text-slate-900 sm:col-span-5"
            />
            <input
              required
              value={ipForm.label}
              onChange={(e) => setIpForm({ ...ipForm, label: e.target.value })}
              placeholder="Label (e.g. Office VPN)"
              className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs text-slate-900 sm:col-span-5"
            />
            <button type="submit" disabled={!canManage || busy} className="btn-tactile-primary px-3 py-1.5 sm:col-span-2">
              {busyAction === "ip" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
              {busyAction === "ip" ? "Adding" : "Add"}
            </button>
          </form>

          <div className="overflow-hidden rounded-xl border border-slate-300 bg-slate-50/40">
            <div className="divide-y-2 divide-slate-200">
              {knownIps.length === 0 ? (
                <p className="p-4 text-xs text-slate-400">
                  No Known IPs configured yet. Click Seed Default Context Data.
                </p>
              ) : (
                ipPagination.pagedItems.map((ip) => (
                  <div key={ip.id} className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-medium text-slate-900">{ip.cidr_or_ip}</span>
                        <StatusPill label={ip.category} tone="neutral" />
                      </div>
                      <p className="mt-0.5 text-slate-500">{ip.label}</p>
                    </div>
                    <button
                      type="button"
                      disabled={!canManage}
                      onClick={() => onDeleteIp(ip.id)}
                      className="rounded-md p-1.5 text-slate-400 hover:bg-rose-50 hover:text-rose-600 disabled:pointer-events-none disabled:opacity-35"
                      title="Delete Known IP"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))
              )}
            </div>
            <PaginationBar
              page={ipPagination.page}
              totalPages={ipPagination.totalPages}
              totalItems={ipPagination.totalItems}
              pageSize={ipPagination.pageSize}
              onPageChange={ipPagination.setPage}
            />
          </div>
        </section>

        {/* Asset Owners */}
        <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-card">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-sky-600" />
            <h3 className="text-sm font-semibold text-slate-900">Asset Owners & PCI Scope ({assetOwners.length})</h3>
          </div>

          <form onSubmit={handleAddOwner} className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <input
              required
              value={ownerForm.resource_pattern}
              onChange={(e) => setOwnerForm({ ...ownerForm, resource_pattern: e.target.value })}
              placeholder="Resource pattern (e.g. payout-service)"
              className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs text-slate-900"
            />
            <input
              required
              value={ownerForm.service_name}
              onChange={(e) => setOwnerForm({ ...ownerForm, service_name: e.target.value })}
              placeholder="Service name"
              className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs text-slate-900"
            />
            <input
              required
              value={ownerForm.owner_team}
              onChange={(e) => setOwnerForm({ ...ownerForm, owner_team: e.target.value })}
              placeholder="Owner team"
              className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs text-slate-900"
            />
            <input
              required
              value={ownerForm.owner_name}
              onChange={(e) => setOwnerForm({ ...ownerForm, owner_name: e.target.value })}
              placeholder="On-call owner name"
              className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs text-slate-900"
            />
            <label className="flex items-center gap-2 text-xs text-slate-600">
              <input
                type="checkbox"
                checked={ownerForm.is_pci_scope}
                onChange={(e) => setOwnerForm({ ...ownerForm, is_pci_scope: e.target.checked })}
                className="rounded border-slate-300 text-rose-600"
              />
              Handles PCI / Cardholder Scope
            </label>
            <button type="submit" disabled={!canManage || busy} className="btn-tactile-primary px-3 py-1.5">
              {busyAction === "owner" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
              {busyAction === "owner" ? "Adding..." : "Add Owner"}
            </button>
          </form>

          <div className="overflow-hidden rounded-xl border border-slate-300 bg-slate-50/40">
            <div className="divide-y-2 divide-slate-200">
              {assetOwners.length === 0 ? (
                <p className="p-4 text-xs text-slate-400">No Asset Owners configured yet.</p>
              ) : (
                ownerPagination.pagedItems.map((owner) => (
                  <div key={owner.id} className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-slate-900">{owner.service_name}</span>
                        {owner.is_pci_scope && <StatusPill label="PCI Protected" tone="bad" />}
                      </div>
                      <p className="mt-0.5 text-slate-500">
                        {owner.owner_team} · {owner.owner_name} · {owner.oncall_phone ?? "no phone"}
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={!canManage}
                      onClick={() => onDeleteOwner(owner.id)}
                      className="rounded-md p-1.5 text-slate-400 hover:bg-rose-50 hover:text-rose-600 disabled:pointer-events-none disabled:opacity-35"
                      title="Delete Asset Owner"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))
              )}
            </div>
            <PaginationBar
              page={ownerPagination.page}
              totalPages={ownerPagination.totalPages}
              totalItems={ownerPagination.totalItems}
              pageSize={ownerPagination.pageSize}
              onPageChange={ownerPagination.setPage}
            />
          </div>
        </section>
      </div>

      {/* Bitbucket Deploy Windows */}
      <section className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-card">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <GitBranch className="h-4 w-4 text-amber-600" />
            <h3 className="text-sm font-semibold text-slate-900">
              Bitbucket Pipeline Deploy Schedule ({deployWindows.length})
            </h3>
          </div>
          <button type="button" onClick={handleOpenDeploy} disabled={!canManage || busy} className="btn-tactile-warn px-3 py-1.5">
            {busyAction === "deploy" && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {busyAction === "deploy" ? "Recording Deploy..." : "+ Simulate IN_PROGRESS Bitbucket Deploy (payout-service)"}
          </button>
        </div>

        <div className="overflow-hidden rounded-xl border border-slate-300">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y-2 divide-slate-300 text-left text-xs">
              <thead className="bg-slate-50 text-slate-600">
                <tr>
                  <th className="px-4 py-2.5 font-semibold">Service</th>
                  <th className="px-4 py-2.5 font-semibold">Build</th>
                  <th className="px-4 py-2.5 font-semibold">State</th>
                  <th className="px-4 py-2.5 font-semibold">Actor · Runner IP</th>
                  <th className="px-4 py-2.5 font-semibold">Started At</th>
                </tr>
              </thead>
              <tbody className="divide-y-2 divide-slate-200 text-slate-700">
                {deployWindows.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-6 text-center text-slate-400">
                      No Bitbucket deploy windows recorded yet.
                    </td>
                  </tr>
                ) : (
                  deployPagination.pagedItems.map((win) => (
                    <tr key={win.id} className="hover:bg-slate-50/60">
                      <td className="px-4 py-2.5 font-medium text-slate-900">{win.service_name}</td>
                      <td className="px-4 py-2.5 font-mono">#{win.build_number ?? "-"}</td>
                      <td className="px-4 py-2.5">
                        <StatusPill label={win.state} tone={win.state === "IN_PROGRESS" ? "good" : "neutral"} />
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-500">
                        {win.actor_name ?? "-"} · {win.runner_ip ?? "-"}
                      </td>
                      <td className="px-4 py-2.5 text-slate-500">{new Date(win.started_at).toLocaleString()}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
          <PaginationBar
            page={deployPagination.page}
            totalPages={deployPagination.totalPages}
            totalItems={deployPagination.totalItems}
            pageSize={deployPagination.pageSize}
            onPageChange={deployPagination.setPage}
          />
        </div>
      </section>
    </div>
  );
}

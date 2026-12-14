import { useEffect, useState } from "react";
import { RotateCcw, SlidersHorizontal } from "lucide-react";
import type { SecurityFinding } from "../types/api";
import { evaluateWhatIfContext } from "../utils/whatIfScorer";
import { SeverityBadge } from "./SeverityBadge";

interface WhatIfContextCardProps {
  finding: SecurityFinding;
}

export function WhatIfContextCard({ finding }: WhatIfContextCardProps) {
  const actualDeploy = finding.triage_result?.deploy_status === "active_deploy";
  const actualTrustedIp = finding.triage_result?.ip_status === "trusted_known_ip";

  const [deployActive, setDeployActive] = useState<boolean>(actualDeploy);
  const [trustedIp, setTrustedIp] = useState<boolean>(actualTrustedIp);

  useEffect(() => {
    setDeployActive(finding.triage_result?.deploy_status === "active_deploy");
    setTrustedIp(finding.triage_result?.ip_status === "trusted_known_ip");
  }, [finding.finding_uid, finding.triage_result?.deploy_status, finding.triage_result?.ip_status]);

  const modified = deployActive !== actualDeploy || trustedIp !== actualTrustedIp;
  const preview = evaluateWhatIfContext(finding, deployActive, trustedIp);

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-card">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <SlidersHorizontal className="h-4 w-4 text-slate-500" />
          <span className="text-xs font-semibold text-slate-800">Interactive What-If Context Sandbox</span>
          <span className="text-[11px] text-slate-400">Preview only · DB untouched</span>
        </div>

        {modified && (
          <button
            type="button"
            onClick={() => {
              setDeployActive(actualDeploy);
              setTrustedIp(actualTrustedIp);
            }}
            className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-medium text-slate-600 hover:bg-slate-100 hover:text-slate-900"
          >
            <RotateCcw className="h-3 w-3" />
            Reset to actual
          </button>
        )}
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-4">
        <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-700">
          <input
            type="checkbox"
            checked={deployActive}
            onChange={(e) => setDeployActive(e.target.checked)}
            className="h-4 w-4 rounded border-slate-300 text-emerald-600 focus:ring-emerald-500"
          />
          <span>Bitbucket Deploy Active</span>
        </label>

        <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-700">
          <input
            type="checkbox"
            checked={trustedIp}
            onChange={(e) => setTrustedIp(e.target.checked)}
            className="h-4 w-4 rounded border-slate-300 text-emerald-600 focus:ring-emerald-500"
          />
          <span>Trusted Office / Runner IP</span>
        </label>
      </div>

      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs">
        <div className="flex items-center gap-2">
          <span className="font-medium text-slate-600">Simulated Priority:</span>
          <SeverityBadge severity={preview.severity} />
          <span className="font-mono text-[11px] text-slate-500">{preview.matchedRule}</span>
        </div>
        <span className="text-[11px] text-slate-600">{preview.explanation}</span>
      </div>
    </div>
  );
}

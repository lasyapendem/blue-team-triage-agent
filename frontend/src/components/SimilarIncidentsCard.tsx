import { useEffect, useState } from "react";
import { BookOpenCheck, Loader2, Sparkles } from "lucide-react";
import { api } from "../services/api";
import type { RagMatch } from "../types/api";
import { SeverityBadge, StatusPill } from "./SeverityBadge";

interface SimilarIncidentsCardProps {
  findingUid: string;
}

export function SimilarIncidentsCard({ findingUid }: SimilarIncidentsCardProps) {
  const [matches, setMatches] = useState<RagMatch[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    api
      .getSimilarIncidents(findingUid, 3)
      .then((res) => {
        if (!cancelled) {
          setMatches(Array.isArray(res) ? res : []);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to search incident memory");
          setMatches([]);
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [findingUid]);

  return (
    <div className="rounded-xl border border-slate-200 bg-slate-50/60 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-800">
          <BookOpenCheck className="h-4 w-4 text-sky-600" />
          Similar Past Incidents & Runbooks (RAG)
        </div>
        <StatusPill label="ChromaDB · all-MiniLM-L6-v2" tone="info" />
      </div>

      {loading ? (
        <div className="mt-3 flex items-center gap-2 text-xs text-slate-500">
          <Loader2 className="h-3.5 w-3.5 animate-spin text-slate-500" />
          Searching vector memory for matching historical fixes...
        </div>
      ) : error ? (
        <p className="mt-2.5 text-xs text-amber-700">{error}</p>
      ) : matches.length === 0 ? (
        <p className="mt-2.5 text-xs text-slate-500">No historical matches found in vector memory yet.</p>
      ) : (
        <div className="mt-3 space-y-2.5">
          {matches.map((m) => (
            <div key={m.doc_id} className="rounded-lg border border-slate-200 bg-white p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <SeverityBadge severity={m.severity_score} />
                  <span className="font-mono text-[11px] font-semibold text-slate-700">{m.doc_id}</span>
                  <StatusPill
                    label={m.verified ? "Verified Runbook" : "Past Finding"}
                    tone={m.verified ? "good" : "neutral"}
                  />
                </div>
                <span className="tabular-nums rounded-full border border-sky-200 bg-sky-50 px-2 py-0.5 text-[11px] font-semibold text-sky-800">
                  {Math.round(m.similarity_score * 100)}% match
                </span>
              </div>
              <p className="mt-1.5 font-semibold text-slate-900">{m.title}</p>
              <p className="mt-1 text-slate-600">
                <span className="font-medium text-slate-700">Verified Fix:</span> {m.verified_fix}
              </p>
            </div>
          ))}
        </div>
      )}

      <div className="mt-3 flex items-center gap-1.5 text-[11px] text-slate-500">
        <Sparkles className="h-3 w-3 text-slate-400" />
        <span>Historical similarity guides investigation only — confirm against current AWS telemetry first.</span>
      </div>
    </div>
  );
}

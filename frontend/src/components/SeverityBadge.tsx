export function SeverityBadge({ severity }: { severity?: string | null }) {
  if (!severity) {
    return (
      <span className="inline-flex items-center rounded-full border border-slate-200 bg-slate-100 px-2.5 py-0.5 text-[11px] font-medium text-slate-600">
        Pending
      </span>
    );
  }
  const styles: Record<string, string> = {
    P1: "border-rose-200 bg-rose-50 text-rose-700",
    P2: "border-amber-200 bg-amber-50 text-amber-800",
    P3: "border-emerald-200 bg-emerald-50 text-emerald-700",
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide ${
        styles[severity] ?? "border-slate-200 bg-slate-100 text-slate-700"
      }`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          severity === "P1" ? "bg-rose-500" : severity === "P2" ? "bg-amber-500" : "bg-emerald-500"
        }`}
      />
      {severity}
    </span>
  );
}

export function StatusPill({
  label,
  tone = "neutral",
}: {
  label: string;
  tone?: "neutral" | "good" | "warn" | "bad" | "info";
}) {
  const tones: Record<string, string> = {
    neutral: "border-slate-200 bg-slate-50 text-slate-600",
    good: "border-emerald-200 bg-emerald-50 text-emerald-700",
    warn: "border-amber-200 bg-amber-50 text-amber-800",
    bad: "border-rose-200 bg-rose-50 text-rose-700",
    info: "border-sky-200 bg-sky-50 text-sky-700",
  };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${tones[tone]}`}>
      {label}
    </span>
  );
}

import type { NavTab } from "../layouts/DashboardLayout";

function ShimmerBar({ className }: { className: string }) {
  return <div className={`animate-pulse rounded-md bg-slate-200/80 ${className}`} />;
}

export function PageSkeleton({ tab }: { tab: NavTab }) {
  if (tab === "simulator") {
    return (
      <div className="animate-page-in space-y-6" aria-label="Loading simulator">
        <div className="flex items-center justify-between rounded-2xl border border-slate-200 bg-white p-6 shadow-card">
          <div className="space-y-2">
            <ShimmerBar className="h-5 w-52" />
            <ShimmerBar className="h-4 w-80" />
          </div>
          <ShimmerBar className="h-10 w-40 rounded-lg" />
        </div>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {Array.from({ length: 6 }).map((_, idx) => (
            <div key={idx} className="rounded-2xl border border-slate-200 bg-white p-5 shadow-card space-y-4">
              <div className="flex justify-between">
                <ShimmerBar className="h-5 w-24" />
                <ShimmerBar className="h-5 w-10 rounded-full" />
              </div>
              <ShimmerBar className="h-5 w-3/4" />
              <ShimmerBar className="h-10 w-full" />
              <ShimmerBar className="h-9 w-full rounded-lg" />
            </div>
          ))}
        </div>
      </div>
    );
  }

  return (
    <div className="animate-page-in space-y-6" aria-label="Loading page content">
      {/* KPI / Header Skeleton */}
      {tab === "triage" ? (
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          {Array.from({ length: 4 }).map((_, idx) => (
            <div key={idx} className="rounded-xl border border-slate-200 bg-white p-4 shadow-card space-y-2.5">
              <ShimmerBar className="h-3.5 w-28" />
              <ShimmerBar className="h-7 w-14" />
              <ShimmerBar className="h-3 w-24" />
            </div>
          ))}
        </div>
      ) : (
        <div className="flex items-center justify-between rounded-2xl border border-slate-200 bg-white p-6 shadow-card">
          <div className="space-y-2">
            <ShimmerBar className="h-5 w-64" />
            <ShimmerBar className="h-4 w-96" />
          </div>
          <ShimmerBar className="h-9 w-40 rounded-lg" />
        </div>
      )}

      {/* List / Table Skeleton Rows */}
      <div className="overflow-hidden rounded-2xl border border-slate-300 bg-white shadow-card">
        <div className="divide-y-2 divide-slate-200">
          {Array.from({ length: 5 }).map((_, idx) => (
            <div key={idx} className="flex items-center justify-between gap-4 px-5 py-4">
              <div className="flex-1 space-y-2">
                <div className="flex gap-2">
                  <ShimmerBar className="h-5 w-12 rounded-full" />
                  <ShimmerBar className="h-5 w-28" />
                </div>
                <ShimmerBar className="h-4 w-3/4" />
                <ShimmerBar className="h-3 w-1/2" />
              </div>
              <ShimmerBar className="h-8 w-20 rounded-lg" />
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

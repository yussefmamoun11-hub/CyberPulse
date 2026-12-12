export function DashboardPage() {
  return (
    <section className="mx-auto max-w-6xl px-6 py-10">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.22em] text-cyber-cyan">
            Security overview
          </p>
          <h1 className="mt-2 text-3xl font-semibold">Dashboard</h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-cyber-muted">
            The dashboard route and frontend foundation are ready. The dedicated
            Dashboard feature module will be implemented on the Yussef dashboard
            branch against the live dashboard APIs.
          </p>
        </div>
        <span className="rounded-full border border-cyber-border px-3 py-1.5 text-xs text-slate-400">
          UI handoff reserved
        </span>
      </div>
      <div className="mt-8 rounded-2xl border border-dashed border-cyber-border bg-cyber-panel/60 p-8">
        <p className="text-sm font-medium text-slate-200">Dashboard data APIs</p>
        <p className="mt-2 text-sm text-cyber-muted">
          Overview, severity, applicability, asset exposure, recent findings,
          recent alerts and threat-source health are available from the backend.
        </p>
        <code className="mt-4 inline-block rounded-lg bg-cyber-canvas px-3 py-2 text-xs text-cyan-200">
          /api/v1/dashboard/*
        </code>
      </div>
    </section>
  );
}

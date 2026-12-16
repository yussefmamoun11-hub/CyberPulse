import { useCallback, useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { useAuth } from "../../../app/providers/AuthProvider";
import { ErrorState } from "../../../components/common/ErrorState";
import { LoadingState } from "../../../components/common/LoadingState";
import { ApiError } from "../../../lib/api";
import type {
  DashboardAssetExposure,
  DashboardDistribution,
  DashboardOverview,
  DashboardRecentAlert,
  DashboardRecentFinding,
  DashboardThreatSource,
} from "../../../types/api";
import { dashboardService } from "../services/dashboardService";

interface DashboardData {
  overview: DashboardOverview;
  severity: DashboardDistribution[];
  applicability: DashboardDistribution[];
  assets: DashboardAssetExposure[];
  findings: DashboardRecentFinding[];
  alerts: DashboardRecentAlert[];
  sources: DashboardThreatSource[];
}

const severityColors: Record<string, string> = {
  critical: "#fb7185",
  high: "#f97316",
  medium: "#facc15",
  low: "#38bdf8",
};

const applicabilityColors: Record<string, string> = {
  affected: "#fb7185",
  not_affected: "#34d399",
  unknown: "#94a3b8",
  needs_review: "#facc15",
};

function formatDate(value: string | null) {
  if (!value) return "Never";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function humanize(value: string) {
  return value.replaceAll("_", " ");
}

function SeverityBadge({ value }: { value: string }) {
  const color = severityColors[value.toLowerCase()] ?? "#94a3b8";
  return (
    <span
      className="inline-flex rounded-full border px-2.5 py-1 text-xs font-medium capitalize"
      style={{ color, borderColor: `${color}66`, backgroundColor: `${color}15` }}
    >
      {value}
    </span>
  );
}

function MetricCard({
  label,
  value,
  detail,
}: {
  label: string;
  value: number;
  detail: string;
}) {
  return (
    <article className="rounded-2xl border border-cyber-border bg-cyber-panel p-5">
      <p className="text-sm text-cyber-muted">{label}</p>
      <p className="mt-3 text-3xl font-semibold tracking-tight text-white">
        {value.toLocaleString()}
      </p>
      <p className="mt-2 text-xs text-cyber-muted">{detail}</p>
    </article>
  );
}

function SectionTitle({
  title,
  description,
}: {
  title: string;
  description: string;
}) {
  return (
    <div className="mb-5">
      <h2 className="text-lg font-semibold text-white">{title}</h2>
      <p className="mt-1 text-xs text-cyber-muted">{description}</p>
    </div>
  );
}

export function DashboardPage() {
  const { token } = useAuth();
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [refreshKey, setRefreshKey] = useState(0);

  const loadDashboard = useCallback(async () => {
    if (!token) {
      setLoading(false);
      return;
    }

    setLoading(true);
    setError("");

    try {
      const [
        overview,
        severity,
        applicability,
        assets,
        findings,
        alerts,
        sources,
      ] = await Promise.all([
        dashboardService.overview(token),
        dashboardService.severityDistribution(token),
        dashboardService.applicabilityDistribution(token),
        dashboardService.assetExposure(token),
        dashboardService.recentFindings(token),
        dashboardService.recentAlerts(token),
        dashboardService.threatIntelligenceStatus(token),
      ]);

      setData({
        overview,
        severity,
        applicability,
        assets,
        findings,
        alerts,
        sources,
      });
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to load dashboard data.",
      );
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard, refreshKey]);

  if (loading && !data) return <LoadingState />;
  if (error && !data) {
    return (
      <ErrorState
        message={error}
        onRetry={() => setRefreshKey((value) => value + 1)}
      />
    );
  }
  if (!data) return null;

  const hasFindings = data.severity.some((item) => item.count > 0);
  const hasApplicability = data.applicability.some((item) => item.count > 0);

  return (
    <section className="mx-auto min-h-screen max-w-7xl px-5 py-8 sm:px-8 lg:px-10">
      <header className="mb-8 flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.22em] text-cyber-cyan">
            Security operations
          </p>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight text-white">
            Security Dashboard
          </h1>
          <p className="mt-2 text-sm text-cyber-muted">
            Live overview of your assets, vulnerabilities and threat intelligence.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setRefreshKey((value) => value + 1)}
          disabled={loading}
          className="rounded-xl border border-cyber-border px-4 py-2.5 text-sm font-medium text-slate-200 hover:border-cyber-cyan disabled:opacity-50"
        >
          {loading ? "Refreshing..." : "Refresh data"}
        </button>
      </header>

      {error && (
        <p role="alert" className="mb-5 rounded-xl border border-rose-400/30 bg-rose-400/10 p-3 text-sm text-rose-200">
          {error}
        </p>
      )}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        <MetricCard
          label="Monitored assets"
          value={data.overview.total_assets}
          detail={`${data.overview.total_technologies} technologies inventoried`}
        />
        <MetricCard
          label="Unique vulnerabilities"
          value={data.overview.total_unique_vulnerabilities}
          detail={`${data.overview.total_findings} findings recorded`}
        />
        <MetricCard
          label="Affected findings"
          value={data.overview.affected_findings}
          detail="Findings confirmed as applicable"
        />
        <MetricCard
          label="Open alerts"
          value={data.overview.open_alerts}
          detail="Alerts awaiting acknowledgement"
        />
        <MetricCard
          label="Total findings"
          value={data.overview.total_findings}
          detail="Across your registered assets"
        />
        <MetricCard
          label="Threat intelligence feeds"
          value={data.sources.filter((item) => item.status === "success").length}
          detail={`${data.sources.length} configured providers`}
        />
      </div>

      <div className="mt-6 grid gap-6 xl:grid-cols-2">
        <section className="rounded-2xl border border-cyber-border bg-cyber-panel p-5">
          <SectionTitle
            title="Findings by severity"
            description="Distribution of findings across severity levels."
          />
          {hasFindings ? (
            <div className="h-72">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.severity} margin={{ top: 10, right: 12, left: -18, bottom: 4 }}>
                  <CartesianGrid stroke="#334155" strokeDasharray="3 3" />
                  <XAxis dataKey="key" tick={{ fill: "#94a3b8", fontSize: 12 }} tickFormatter={humanize} />
                  <YAxis allowDecimals={false} tick={{ fill: "#94a3b8", fontSize: 12 }} />
                  <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid #334155", borderRadius: 12 }} />
                  <Bar dataKey="count" name="Findings" radius={[6, 6, 0, 0]}>
                    {data.severity.map((item) => (
                      <Cell key={item.key} fill={severityColors[item.key] ?? "#38bdf8"} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="py-16 text-center text-sm text-cyber-muted">No findings recorded yet.</p>
          )}
        </section>

        <section className="rounded-2xl border border-cyber-border bg-cyber-panel p-5">
          <SectionTitle
            title="Applicability status"
            description="Four distinct states from vulnerability matching."
          />
          {hasApplicability ? (
            <div className="h-72">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={data.applicability}
                    dataKey="count"
                    nameKey="key"
                    cx="50%"
                    cy="48%"
                    outerRadius={92}
                    innerRadius={48}
                    paddingAngle={3}
                    label={({ name, value }) => `${humanize(String(name))}: ${value}`}
                  >
                    {data.applicability.map((item) => (
                      <Cell key={item.key} fill={applicabilityColors[item.key] ?? "#94a3b8"} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid #334155", borderRadius: 12 }} />
                  <Legend formatter={(value) => humanize(String(value))} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="py-16 text-center text-sm text-cyber-muted">No applicability data available.</p>
          )}
        </section>
      </div>

      <section className="mt-6 rounded-2xl border border-cyber-border bg-cyber-panel p-5">
        <SectionTitle
          title="Asset exposure"
          description="Assets ranked by affected and critical/high findings."
        />
        {data.assets.length === 0 ? (
          <p className="py-8 text-center text-sm text-cyber-muted">No assets registered yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[650px] text-left text-sm">
              <thead className="text-xs text-cyber-muted">
                <tr className="border-b border-cyber-border">
                  <th className="pb-3 pr-4 font-medium">Asset</th>
                  <th className="pb-3 pr-4 font-medium">Type</th>
                  <th className="pb-3 pr-4 font-medium">Criticality</th>
                  <th className="pb-3 pr-4 font-medium">Affected</th>
                  <th className="pb-3 pr-4 font-medium">Critical / High</th>
                  <th className="pb-3 font-medium">Latest finding</th>
                </tr>
              </thead>
              <tbody>
                {data.assets.slice(0, 8).map((asset) => (
                  <tr key={asset.asset_id} className="border-b border-cyber-border/60 last:border-0">
                    <td className="py-3 pr-4 font-medium text-white">{asset.asset_name}</td>
                    <td className="py-3 pr-4 capitalize text-slate-300">{humanize(asset.asset_type)}</td>
                    <td className="py-3 pr-4 capitalize text-slate-300">{asset.criticality}</td>
                    <td className="py-3 pr-4 text-slate-200">{asset.affected_findings}</td>
                    <td className="py-3 pr-4 text-slate-200">{asset.critical_high_findings}</td>
                    <td className="py-3 text-xs text-cyber-muted">{formatDate(asset.latest_finding_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="mt-6 grid gap-6 xl:grid-cols-2">
        <section className="rounded-2xl border border-cyber-border bg-cyber-panel p-5">
          <SectionTitle
            title="Recent findings"
            description="Latest vulnerability findings across your assets."
          />
          {data.findings.length === 0 ? (
            <p className="py-8 text-center text-sm text-cyber-muted">No findings to display.</p>
          ) : (
            <div className="space-y-3">
              {data.findings.map((finding) => (
                <article key={finding.finding_id} className="rounded-xl border border-cyber-border bg-cyber-canvas/50 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-cyber-cyan">{finding.cve_id}</span>
                    <SeverityBadge value={finding.severity} />
                  </div>
                  <p className="mt-2 text-sm font-medium text-white">{finding.title}</p>
                  <p className="mt-1 text-xs text-cyber-muted">
                    {finding.asset_name} · {finding.product ?? "Unknown product"} {finding.version ?? ""}
                  </p>
                  <div className="mt-3 flex flex-wrap gap-2 text-xs text-slate-400">
                    <span>{humanize(finding.applicability_status)}</span>
                    <span>·</span>
                    <span>{humanize(finding.workflow_status)}</span>
                    <span>·</span>
                    <span>Applicability assessment</span>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>

        <section className="rounded-2xl border border-cyber-border bg-cyber-panel p-5">
          <SectionTitle
            title="Recent alerts"
            description="Latest security alerts and acknowledgement status."
          />
          {data.alerts.length === 0 ? (
            <p className="py-8 text-center text-sm text-cyber-muted">No alerts to display.</p>
          ) : (
            <div className="space-y-3">
              {data.alerts.map((alert) => (
                <article key={alert.alert_id} className="rounded-xl border border-cyber-border bg-cyber-canvas/50 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-sm font-semibold text-white">{alert.title}</p>
                    <SeverityBadge value={alert.severity} />
                  </div>
                  <p className="mt-2 text-sm text-slate-300">{alert.message}</p>
                  <p className="mt-2 text-xs text-cyber-muted">
                    {alert.asset_name ?? "Unassigned asset"} · {formatDate(alert.created_at)}
                  </p>
                  <p className={`mt-2 text-xs ${alert.is_acknowledged ? "text-emerald-300" : "text-amber-300"}`}>
                    {alert.is_acknowledged ? "Acknowledged" : "Awaiting acknowledgement"}
                  </p>
                </article>
              ))}
            </div>
          )}
        </section>
      </div>

      <section className="mt-6 rounded-2xl border border-cyber-border bg-cyber-panel p-5">
        <SectionTitle
          title="Threat intelligence sources"
          description="Latest synchronization status for connected intelligence providers."
        />
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {data.sources.map((source) => (
            <article key={source.provider} className="rounded-xl border border-cyber-border bg-cyber-canvas/50 p-4">
              <p className="text-sm font-semibold text-white">{source.provider}</p>
              <p className={`mt-2 text-xs font-medium ${source.status === "success" ? "text-emerald-300" : source.status === "failed" ? "text-rose-300" : "text-amber-300"}`}>
                {humanize(source.status)}
              </p>
              <p className="mt-2 text-xs text-cyber-muted">
                Last success: {formatDate(source.last_successful_sync)}
              </p>
              <p className="mt-1 text-xs text-cyber-muted">
                Records processed: {source.records_processed.toLocaleString()}
              </p>
              {source.latest_error && (
                <p className="mt-2 break-words text-xs text-rose-300">{source.latest_error}</p>
              )}
            </article>
          ))}
        </div>
      </section>
    </section>
  );
}

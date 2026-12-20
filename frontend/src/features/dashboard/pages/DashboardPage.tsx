import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { useAuth } from "../../../app/providers/AuthProvider";
import { apiRequest } from "../../../lib/api";
import "./DashboardPage.css";

type Overview = {
  total_assets: number;
  total_technologies: number;
  total_unique_vulnerabilities: number;
  total_findings: number;
  affected_findings: number;
  open_alerts: number;
};

type DistributionItem = { key: string; count: number };
type AssetExposure = {
  asset_id: number;
  asset_name: string;
  asset_type: string;
  criticality: string;
  affected_findings: number;
  critical_high_findings: number;
  latest_finding_at: string | null;
};
type RecentFinding = {
  finding_id: number;
  asset_id: number;
  asset_name: string;
  product: string | null;
  version: string | null;
  cve_id: string;
  title: string;
  severity: string;
  applicability_status: string;
  confidence_score: number;
  workflow_status: string;
  updated_at: string;
};
type RecentAlert = {
  alert_id: number;
  asset_id: number | null;
  asset_name: string | null;
  finding_id: number | null;
  severity: string;
  title: string;
  message: string;
  is_acknowledged: boolean;
  created_at: string;
};
type ThreatSource = {
  provider: string;
  last_successful_sync: string | null;
  last_attempt: string | null;
  status: string;
  records_processed: number;
  latest_error: string | null;
};

type LiveSecurityEvent = {
  id: number;
  event_id: string;
  run_id: string;
  target: string;
  test_id: string;
  category: string;
  title: string;
  status: string;
  severity: string;
  summary: string;
  evidence: Record<string, unknown>;
  recommendation: string | null;
  duration_ms: number;
  executed: boolean;
  source: string;
  created_at: string;
};

type DashboardData = {
  overview: Overview;
  severity: DistributionItem[];
  applicability: DistributionItem[];
  exposure: AssetExposure[];
  findings: RecentFinding[];
  alerts: RecentAlert[];
  threatSources: ThreatSource[];
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#22c55e",
};

const APPLICABILITY_LABELS: Record<string, string> = {
  affected: "Affected",
  not_affected: "Not affected",
  unknown: "Unknown",
  needs_review: "Needs review",
};

const APPLICABILITY_COLORS: Record<string, string> = {
  affected: "#ef4444",
  not_affected: "#22c55e",
  unknown: "#8b5cf6",
  needs_review: "#eab308",
};

function formatNumber(value: number) {
  return new Intl.NumberFormat().format(value);
}

function formatDate(value: string | null) {
  if (!value) return "Not available";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Not available";
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

function titleCase(value: string) {
  return value.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function getErrorMessage(error: unknown) {
  if (error instanceof Error && error.message) return error.message;
  return "The dashboard data could not be loaded. Check the API connection and try again.";
}

function SeverityBadge({ value }: { value: string }) {
  const severity = value.toLowerCase();
  return <span className={`cp-dash-badge cp-dash-badge--${severity}`}>{titleCase(value)}</span>;
}

function EmptyState({ children }: { children: string }) {
  return <div className="cp-dash-empty">{children}</div>;
}

type DashboardThreatIntelSummary = {
  total_advisories: number;
  distinct_cves: number;
  known_exploited_advisories: number;
  package_advisories: number;
  by_provider: { provider: string; count: number }[];
};

type DashboardAdvisory = {
  id: number;
  source_name: string;
  native_id: string;
  cve_id: string | null;
  title: string | null;
  summary: string | null;
  severity: string | null;
  known_exploited: boolean | null;
  date_added: string | null;
  modified_at: string | null;
};

type DashboardThreatIntelData = {
  summary: DashboardThreatIntelSummary;
  advisories: DashboardAdvisory[];
};

export function DashboardPage() {
  const { token, user } = useAuth();
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [liveEvents, setLiveEvents] = useState<LiveSecurityEvent[]>([]);
  const [liveEventsError, setLiveEventsError] = useState<string | null>(null);
  const [threatIntel, setThreatIntel] =
    useState<DashboardThreatIntelData | null>(null);
  const [threatIntelError, setThreatIntelError] =
    useState<string | null>(null);


  const loadDashboard = useCallback(async (silent = false) => {
    if (!token) {
      setError("Your session is unavailable. Please sign in again.");
      setLoading(false);
      return;
    }

    if (!silent) setLoading(true);
    setError(null);

    try {
      const [overview, severity, applicability, exposure, findings, alerts, threatSources] =
        await Promise.all([
          apiRequest<Overview>("/api/v1/dashboard/overview", {}, token),
          apiRequest<DistributionItem[]>("/api/v1/dashboard/severity-distribution", {}, token),
          apiRequest<DistributionItem[]>("/api/v1/dashboard/applicability-distribution", {}, token),
          apiRequest<AssetExposure[]>("/api/v1/dashboard/asset-exposure", {}, token),
          apiRequest<RecentFinding[]>("/api/v1/dashboard/recent-findings?limit=8", {}, token),
          apiRequest<RecentAlert[]>("/api/v1/dashboard/recent-alerts?limit=8", {}, token),
          apiRequest<ThreatSource[]>("/api/v1/dashboard/threat-intelligence-status", {}, token),
        ]);

      setData({ overview, severity, applicability, exposure, findings, alerts, threatSources });
      setLastUpdated(new Date());
    } catch (caught) {
      setError(getErrorMessage(caught));
    } finally {
      setLoading(false);
    }
  }, [token]);

  const loadLiveEvents = useCallback(async () => {
    if (!token) return;
    try {
      const events = await apiRequest<LiveSecurityEvent[]>(
        "/api/v1/dashboard/live-events?limit=25",
        {},
        token,
      );
      setLiveEvents(events);
      setLiveEventsError(null);
    } catch (caught) {
      setLiveEventsError(getErrorMessage(caught));
    }
  }, [token]);

  const loadThreatIntelligence = useCallback(async () => {
    if (!token) return;

    try {
      const [summary, catalog] = await Promise.all([
        apiRequest<DashboardThreatIntelSummary>(
          "/api/v1/threat-intelligence/summary",
          {},
          token,
        ),
        apiRequest<{ items: DashboardAdvisory[] }>(
          "/api/v1/threat-intelligence/advisories?page=1&page_size=5",
          {},
          token,
        ),
      ]);

      setThreatIntel({
        summary,
        advisories: catalog.items ?? [],
      });
      setThreatIntelError(null);
    } catch (caught) {
      setThreatIntelError(getErrorMessage(caught));
    }
  }, [token]);

  useEffect(() => {
    void loadDashboard();
    void loadLiveEvents();
    void loadThreatIntelligence();

    const dashboardTimer = window.setInterval(
      () => void loadDashboard(true), 30000
    );
    const eventTimer = window.setInterval(
      () => void loadLiveEvents(), 5000
    );
    const intelTimer = window.setInterval(
      () => void loadThreatIntelligence(), 30000
    );

    return () => {
      window.clearInterval(dashboardTimer);
      window.clearInterval(eventTimer);
      window.clearInterval(intelTimer);
    };
  }, [loadDashboard, loadLiveEvents, loadThreatIntelligence]);

  const severityTotal = (data?.severity ?? []).reduce((sum, item) => sum + item.count, 0);
  const applicabilityTotal = (data?.applicability ?? []).reduce((sum, item) => sum + item.count, 0);
  const livePassCount = liveEvents.filter((event) => event.status === "PASS").length;
  const liveReviewCount = liveEvents.filter((event) => event.status === "REVIEW" || event.status === "ERROR").length;
  const liveFindingCount = liveEvents.filter((event) => event.status === "FINDING").length;

  const metrics = data
    ? [
        { label: "Total assets", value: data.overview.total_assets, icon: "◈", tone: "violet" },
        { label: "Technologies", value: data.overview.total_technologies, icon: "▤", tone: "cyan" },
        { label: "Unique vulnerabilities", value: data.overview.total_unique_vulnerabilities, icon: "⌁", tone: "blue" },
        { label: "Security findings", value: data.overview.total_findings, icon: "◎", tone: "purple" },
        { label: "Affected findings", value: data.overview.affected_findings, icon: "⚠", tone: "orange" },
        { label: "Open alerts", value: data.overview.open_alerts, icon: "♢", tone: "red" },
      ]
    : [];

  return (
    <div className="cp-dashboard">
      <header className="cp-dash-header">
        <div>
          <p className="cp-dash-eyebrow">Security operations</p>
          <h1>Security Overview</h1>
          <p className="cp-dash-description">
            Your assets, vulnerability exposure and response activity in one place.
          </p>
        </div>
        <div className="cp-dash-header-actions">
          <div className="cp-dash-user">
            <span className="cp-dash-avatar" aria-hidden="true">
              {(user?.full_name || user?.email || "CP").slice(0, 1).toUpperCase()}
            </span>
            <span>{user?.full_name || user?.email || "Security Analyst"}</span>
          </div>
          <button className="cp-dash-refresh" onClick={() => void loadDashboard()} disabled={loading}>
            <span aria-hidden="true">↻</span> {loading ? "Refreshing…" : "Refresh data"}
          </button>
        </div>
      </header>

      <div className="cp-dash-status-row">
        <span className="cp-dash-live"><i /> Live backend data</span>
        <span className="cp-dash-updated">
          {lastUpdated ? `Updated ${formatDate(lastUpdated.toISOString())}` : "Waiting for first sync"}
        </span>
      </div>

      {error && (
        <div className="cp-dash-error" role="alert">
          <div>
            <strong>Unable to load dashboard data</strong>
            <p>{error}</p>
          </div>
          <button onClick={() => void loadDashboard()} disabled={loading}>Retry</button>
        </div>
      )}

      {!loading && !error && data && data.overview.total_assets === 0 && (
        <div className="cp-dash-onboarding">
          <div>
            <strong>Your security workspace is ready. Start by registering an asset.</strong>
            <p>Zero counts are real account data, not sample records. Add an asset and its installed software to begin vulnerability analysis.</p>
          </div>
          <Link to="/assets">Register your first asset →</Link>
        </div>
      )}

      <section className="cp-dash-metrics" aria-label="Security metrics">
        {metrics.map((metric) => (
          <article className={`cp-dash-metric cp-dash-metric--${metric.tone}`} key={metric.label}>
            <span className="cp-dash-metric-icon" aria-hidden="true">{metric.icon}</span>
            <div>
              <p>{metric.label}</p>
              <strong>{loading && !data ? "—" : formatNumber(metric.value)}</strong>
            </div>
          </article>
        ))}
      </section>

      <section className="cp-dash-panel cp-dash-live-panel" aria-label="Live Red Team activity">
        <div className="cp-dash-panel-heading">
          <div>
            <h2>Live Red Team Activity</h2>
            <p>Every completed attack check is stored by the API and appears here automatically.</p>
          </div>
          <span className="cp-dash-panel-total">Auto refresh · 5s</span>
        </div>
        <div className="cp-dash-live-stats">
          <span><strong>{liveEvents.length}</strong> recent events</span>
          <span className="cp-dash-live-stat--pass"><strong>{livePassCount}</strong> pass</span>
          <span className="cp-dash-live-stat--review"><strong>{liveReviewCount}</strong> review/error</span>
          <span className="cp-dash-live-stat--finding"><strong>{liveFindingCount}</strong> findings</span>
        </div>
        {liveEventsError ? (
          <div className="cp-dash-live-empty" role="status">
            <strong>Live event feed unavailable</strong>
            <span>{liveEventsError}</span>
            <small>Check that the telemetry API migration and backend deployment completed.</small>
          </div>
        ) : liveEvents.length === 0 ? (
          <div className="cp-dash-live-empty">
            <strong>Ready for live Red Team telemetry</strong>
            <span>Run <code>cyberpulse attack</code> with an authenticated analyst token. Run start, each completed check, and run completion will appear here automatically.</span>
          </div>
        ) : (
          <div className="cp-dash-live-feed" aria-live="polite">
            {liveEvents.map((event) => (
              <article className="cp-dash-live-event" key={event.event_id}>
                <div className="cp-dash-live-event-top">
                  <div>
                    <strong>{event.title}</strong>
                    <small>{event.category} · {event.test_id} · {event.target}</small>
                  </div>
                  <span className={`cp-dash-event-badge cp-dash-event-badge--${event.status.toLowerCase()}`}>{event.status}</span>
                </div>
                <p>{event.summary}</p>
                <div className="cp-dash-live-event-meta">
                  <span>Severity: {titleCase(event.severity)}</span>
                  <span>{formatNumber(event.duration_ms)} ms</span>
                  <span>{formatDate(event.created_at)}</span>
                  <span>Run {event.run_id.slice(0, 8)}</span>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>


      <section
        className="cp-dash-panel cp-dash-intel-panel"
        aria-label="Threat Intelligence Snapshot"
      >
        <div className="cp-dash-panel-heading">
          <div>
            <h2>Threat Intelligence Snapshot</h2>
            <p>
              Imported security advisories from connected threat intelligence
              providers. These records are separate from confirmed asset findings.
            </p>
          </div>
          <Link
            className="cp-dash-intel-link"
            to="/threat-intelligence/catalog"
          >
            Open full catalog →
          </Link>
        </div>

        {threatIntelError ? (
          <div className="cp-dash-live-empty" role="alert">
            <strong>Threat Intelligence data unavailable</strong>
            <span>{threatIntelError}</span>
          </div>
        ) : !threatIntel ? (
          <div className="cp-dash-live-empty">
            Loading imported threat intelligence...
          </div>
        ) : (
          <>
            <div className="cp-dash-intel-stats">
              {[
                {
                  label: "Provider advisories",
                  value: threatIntel.summary.total_advisories,
                },
                {
                  label: "Distinct CVEs",
                  value: threatIntel.summary.distinct_cves,
                },
                {
                  label: "Known exploited",
                  value: threatIntel.summary.known_exploited_advisories,
                },
                {
                  label: "Package advisories",
                  value: threatIntel.summary.package_advisories,
                },
              ].map((item) => (
                <article className="cp-dash-intel-stat" key={item.label}>
                  <span>{item.label}</span>
                  <strong>{formatNumber(item.value)}</strong>
                </article>
              ))}
            </div>

            <div className="cp-dash-intel-providers">
              <h3>Imported records by provider</h3>
              {threatIntel.summary.by_provider.length === 0 ? (
                <p>No provider records are currently available.</p>
              ) : (
                threatIntel.summary.by_provider.map((provider) => (
                  <div className="cp-dash-intel-provider" key={provider.provider}>
                    <span>{provider.provider}</span>
                    <strong>{formatNumber(provider.count)}</strong>
                  </div>
                ))
              )}
            </div>

            <div className="cp-dash-intel-list">
              <h3>Advisory catalog preview</h3>
              {threatIntel.advisories.length === 0 ? (
                <p>No imported advisories are available.</p>
              ) : (
                threatIntel.advisories.map((advisory) => (
                  <article className="cp-dash-intel-row" key={advisory.id}>
                    <div>
                      <strong>
                        {advisory.cve_id || advisory.native_id}
                      </strong>
                      <p>
                        {advisory.title ||
                          advisory.summary ||
                          "No description supplied by provider."}
                      </p>
                      <small>
                        {advisory.source_name} ·{" "}
                        {advisory.severity || "Severity not supplied"} ·{" "}
                        {advisory.modified_at ||
                          advisory.date_added ||
                          "Date unavailable"}
                      </small>
                    </div>
                    <span>
                      {advisory.known_exploited === true
                        ? "Known exploited"
                        : advisory.known_exploited === false
                          ? "Not marked KEV"
                          : "KEV status unavailable"}
                    </span>
                  </article>
                ))
              )}
            </div>
          </>
        )}
      </section>

      <section className="cp-dash-grid cp-dash-grid--charts">
        <article className="cp-dash-panel">
          <div className="cp-dash-panel-heading">
            <div><h2>Findings by severity</h2><p>Distribution across your vulnerability findings</p></div>
            <span className="cp-dash-panel-total">{formatNumber(severityTotal)} total</span>
          </div>
          {loading && !data ? <EmptyState>Loading severity distribution…</EmptyState> :
            (data?.severity.length ?? 0) === 0 || severityTotal === 0 ? <EmptyState>No confirmed asset findings are available to classify. Imported advisories are displayed separately above.</EmptyState> : (
              <div className="cp-dash-chart-wrap">
                <ResponsiveContainer width="100%" height={230}>
                  <PieChart>
                    <Pie data={data!.severity} dataKey="count" nameKey="key" innerRadius={62} outerRadius={88} paddingAngle={3} stroke="none">
                      {data!.severity.map((item) => <Cell key={item.key} fill={SEVERITY_COLORS[item.key.toLowerCase()] ?? "#8b5cf6"} />)}
                    </Pie>
                    <Tooltip formatter={(value) => [formatNumber(Number(value)), "Findings"]} contentStyle={{ background: "#10131d", border: "1px solid #38336b", borderRadius: 10, color: "#e8eaf3" }} />
                  </PieChart>
                </ResponsiveContainer>
                <div className="cp-dash-legend">
                  {data!.severity.map((item) => (
                    <div key={item.key}><span><i style={{ background: SEVERITY_COLORS[item.key.toLowerCase()] ?? "#8b5cf6" }} />{titleCase(item.key)}</span><strong>{formatNumber(item.count)}</strong></div>
                  ))}
                </div>
              </div>
            )}
        </article>

        <article className="cp-dash-panel">
          <div className="cp-dash-panel-heading">
            <div><h2>Applicability status</h2><p>How findings map to your registered software</p></div>
            <span className="cp-dash-panel-total">{formatNumber(applicabilityTotal)} total</span>
          </div>
          {loading && !data ? <EmptyState>Loading applicability data…</EmptyState> :
            (data?.applicability.length ?? 0) === 0 || applicabilityTotal === 0 ? <EmptyState>No confirmed matches between imported advisories and installed asset software are available yet.</EmptyState> : (
              <div className="cp-dash-bar-wrap">
                <ResponsiveContainer width="100%" height={230}>
                  <BarChart data={data!.applicability} layout="vertical" margin={{ top: 8, right: 12, bottom: 4, left: 10 }}>
                    <CartesianGrid stroke="#252943" horizontal={false} />
                    <XAxis type="number" tick={{ fill: "#8b90a7", fontSize: 11 }} axisLine={false} tickLine={false} allowDecimals={false} />
                    <YAxis type="category" dataKey="key" width={104} tickFormatter={(value) => APPLICABILITY_LABELS[value] ?? titleCase(value)} tick={{ fill: "#a9aec2", fontSize: 11 }} axisLine={false} tickLine={false} />
                    <Tooltip formatter={(value) => [formatNumber(Number(value)), "Findings"]} contentStyle={{ background: "#10131d", border: "1px solid #38336b", borderRadius: 10, color: "#e8eaf3" }} />
                    <Bar dataKey="count" radius={[0, 6, 6, 0]} barSize={17}>
                      {data!.applicability.map((item) => <Cell key={item.key} fill={APPLICABILITY_COLORS[item.key] ?? "#8b5cf6"} />)}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
        </article>
      </section>

      <section className="cp-dash-grid cp-dash-grid--main">
        <article className="cp-dash-panel">
          <div className="cp-dash-panel-heading">
            <div><h2>Asset exposure</h2><p>Assets ranked by critical and high findings</p></div>
            <span className="cp-dash-panel-total">{data?.exposure.length ?? 0} assets</span>
          </div>
          {loading && !data ? <EmptyState>Loading asset exposure…</EmptyState> : !data?.exposure.length ? <EmptyState>No registered assets with exposure data yet.</EmptyState> : (
            <div className="cp-dash-table-scroll">
              <table className="cp-dash-table">
                <thead><tr><th>Asset</th><th>Type</th><th>Critical / High</th><th>Affected</th><th>Last finding</th></tr></thead>
                <tbody>
                  {data.exposure.slice(0, 8).map((asset) => (
                    <tr key={asset.asset_id}>
                      <td><strong>{asset.asset_name}</strong><small>{asset.criticality || "Unrated"} criticality</small></td>
                      <td>{titleCase(asset.asset_type)}</td>
                      <td><span className="cp-dash-count cp-dash-count--hot">{asset.critical_high_findings}</span></td>
                      <td>{asset.affected_findings}</td>
                      <td>{formatDate(asset.latest_finding_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </article>

        <article className="cp-dash-panel cp-dash-panel--assistant">
          <span className="cp-dash-assistant-icon" aria-hidden="true">✦</span>
          <p className="cp-dash-eyebrow">AI security assistant</p>
          <h2>Turn security signals into clear next steps.</h2>
          <p>Ask about a CVE, understand the evidence behind a finding, or get remediation guidance based on your registered technologies.</p>
          <Link to="/chat" className="cp-dash-assistant-link">Open AI Assistant <span aria-hidden="true">→</span></Link>
        </article>
      </section>

      <section className="cp-dash-grid cp-dash-grid--lower">
        <article className="cp-dash-panel">
          <div className="cp-dash-panel-heading"><div><h2>Recent findings</h2><p>Latest vulnerability findings across your assets</p></div></div>
          {loading && !data ? <EmptyState>Loading recent findings…</EmptyState> : !data?.findings.length ? <EmptyState>No findings have been recorded yet.</EmptyState> : (
            <div className="cp-dash-table-scroll">
              <table className="cp-dash-table">
                <thead><tr><th>Vulnerability</th><th>Asset</th><th>Severity</th><th>Applicability</th><th>Updated</th></tr></thead>
                <tbody>
                  {data.findings.map((finding) => (
                    <tr key={finding.finding_id}>
                      <td><strong>{finding.cve_id}</strong><small>{finding.title}</small></td>
                      <td>{finding.asset_name}</td>
                      <td><SeverityBadge value={finding.severity} /></td>
                      <td>{APPLICABILITY_LABELS[finding.applicability_status] ?? titleCase(finding.applicability_status)}</td>
                      <td>{formatDate(finding.updated_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </article>

        <article className="cp-dash-panel">
          <div className="cp-dash-panel-heading"><div><h2>Recent alerts</h2><p>Latest security events that need attention</p></div></div>
          {loading && !data ? <EmptyState>Loading alerts…</EmptyState> : !data?.alerts.length ? <EmptyState>No alerts are available.</EmptyState> : (
            <div className="cp-dash-alert-list">
              {data.alerts.map((alert) => (
                <div className="cp-dash-alert" key={alert.alert_id}>
                  <span className={`cp-dash-alert-dot cp-dash-alert-dot--${alert.severity.toLowerCase()}`} />
                  <div><div className="cp-dash-alert-title"><strong>{alert.title}</strong><SeverityBadge value={alert.severity} /></div><p>{alert.message}</p><small>{alert.asset_name || "Unlinked asset"} · {formatDate(alert.created_at)}</small></div>
                </div>
              ))}
            </div>
          )}
        </article>
      </section>

      <section className="cp-dash-panel cp-dash-threat-panel">
        <div className="cp-dash-panel-heading"><div><h2>Threat intelligence sources</h2><p>Synchronization health for connected intelligence providers</p></div></div>
        {loading && !data ? <EmptyState>Loading threat intelligence status…</EmptyState> : !data?.threatSources.length ? <EmptyState>No threat intelligence status is available.</EmptyState> : (
          <div className="cp-dash-threat-grid">
            {data.threatSources.map((source) => (
              <div className="cp-dash-threat" key={source.provider}>
                <div><strong>{source.provider}</strong><span className={`cp-dash-source-status cp-dash-source-status--${source.status.toLowerCase().replaceAll("_", "-")}`}>{titleCase(source.status)}</span></div>
                <p>{formatNumber(source.records_processed)} records processed</p>
                <small>Last successful sync: {formatDate(source.last_successful_sync)}</small>
                {source.latest_error && <small className="cp-dash-source-error">{source.latest_error}</small>}
              </div>
            ))}
          </div>
        )}
      </section>

      <footer className="cp-dash-footer">CyberPulse · Evidence-backed vulnerability intelligence</footer>
    </div>
  );
}

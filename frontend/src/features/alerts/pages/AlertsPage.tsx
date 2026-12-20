import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useAuth } from "../../../app/providers/AuthProvider";
import { ErrorState } from "../../../components/common/ErrorState";
import { LoadingState } from "../../../components/common/LoadingState";
import { ApiError } from "../../../lib/api";
import type {
  Alert,
  AlertCreate,
  AlertSeverity,
  Asset,
  Finding,
  Vulnerability,
} from "../../../types/api";
import { assetsService } from "../../assets/services/assetsService";
import { vulnerabilitiesService } from "../../vulnerabilities/services/vulnerabilitiesService";
import { alertsService } from "../services/alertsService";

const inputClass =
  "w-full rounded-xl border border-cyber-border bg-cyber-canvas px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-cyber-cyan";

const severityStyles: Record<string, string> = {
  critical: "border-rose-400/30 bg-rose-400/10 text-rose-200",
  high: "border-orange-400/30 bg-orange-400/10 text-orange-200",
  medium: "border-amber-400/30 bg-amber-400/10 text-amber-200",
  low: "border-emerald-400/30 bg-emerald-400/10 text-emerald-200",
  info: "border-sky-400/30 bg-sky-400/10 text-sky-200",
};

function formatDate(value: string | null) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span
      className={`inline-flex rounded-full border px-2.5 py-1 text-xs font-medium ${
        severityStyles[severity] ?? "border-cyber-border bg-white/5 text-slate-300"
      }`}
    >
      {severity}
    </span>
  );
}

export function AlertsPage() {
  const { token } = useAuth();

  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [refreshKey, setRefreshKey] = useState(0);

  const [modalOpen, setModalOpen] = useState(false);
  const [targetType, setTargetType] = useState<"asset" | "finding">("asset");
  const [targetId, setTargetId] = useState("");
  const [formSeverity, setFormSeverity] = useState<AlertSeverity>("medium");
  const [title, setTitle] = useState("");
  const [message, setMessage] = useState("");
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState("");
  const [updatingId, setUpdatingId] = useState<number | null>(null);
  const [actionError, setActionError] = useState("");
  const [selected, setSelected] = useState<Alert | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const loadData = useCallback(async () => {
    if (!token) return;

    setLoading(true);
    setError("");

    try {
      const [alertData, assetData, findingData, vulnerabilityData] =
        await Promise.all([
          alertsService.list(token, {
            severity: severityFilter || undefined,
            status: statusFilter as "acknowledged" | "unacknowledged" | "" || undefined,
          }),
          assetsService.list(token),
          vulnerabilitiesService.listFindings(token),
          vulnerabilitiesService.list(token),
        ]);

      setAlerts(alertData);
      setAssets(assetData);
      setFindings(findingData);
      setVulnerabilities(vulnerabilityData);
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to load alerts. Please try again.",
      );
    } finally {
      setLoading(false);
    }
  }, [token, severityFilter, statusFilter, refreshKey]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const assetMap = useMemo(
    () => new Map(assets.map((asset) => [asset.id, asset])),
    [assets],
  );
  const vulnerabilityMap = useMemo(
    () => new Map(vulnerabilities.map((item) => [item.id, item])),
    [vulnerabilities],
  );
  const findingMap = useMemo(
    () => new Map(findings.map((item) => [item.id, item])),
    [findings],
  );

  const summary = useMemo(
    () => ({
      total: alerts.length,
      unacknowledged: alerts.filter((item) => !item.is_acknowledged).length,
      critical: alerts.filter((item) => item.severity === "critical").length,
      acknowledged: alerts.filter((item) => item.is_acknowledged).length,
    }),
    [alerts],
  );

  function openCreate() {
    setTargetType("asset");
    setTargetId(assets[0] ? String(assets[0].id) : "");
    setFormSeverity("medium");
    setTitle("");
    setMessage("");
    setFormError("");
    setModalOpen(true);
  }

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!token || !targetId) return;

    setSaving(true);
    setFormError("");

    const payload: AlertCreate = {
      severity: formSeverity,
      title: title.trim(),
      message: message.trim(),
      ...(targetType === "asset"
        ? { asset_id: Number(targetId) }
        : { finding_id: Number(targetId) }),
    };

    try {
      await alertsService.create(token, payload);
      setModalOpen(false);
      setRefreshKey((value) => value + 1);
    } catch (caught) {
      setFormError(
        caught instanceof ApiError ? caught.message : "Unable to create alert.",
      );
    } finally {
      setSaving(false);
    }
  }

  async function acknowledge(alert: Alert) {
    if (!token || alert.is_acknowledged) return;

    setUpdatingId(alert.id);
    setActionError("");

    try {
      const updated = await alertsService.acknowledge(token, alert.id);
      setAlerts((current) =>
        current.map((item) => (item.id === alert.id ? updated : item)),
      );
      setSelected((current) => current?.id === alert.id ? updated : current);
    } catch (caught) {
      setActionError(
        caught instanceof ApiError ? caught.message : "Unable to acknowledge alert.",
      );
    } finally {
      setUpdatingId(null);
    }
  }

  async function openDetails(alert: Alert) {
    if (!token) return;

    setSelected(null);
    setDetailLoading(true);

    try {
      const result = await alertsService.get(token, alert.id);
      setSelected(result);
    } catch (caught) {
      setActionError(
        caught instanceof ApiError ? caught.message : "Unable to load alert details.",
      );
    } finally {
      setDetailLoading(false);
    }
  }

  function relatedResource(alert: Alert) {
    if (alert.finding_id !== null) {
      const finding = findingMap.get(alert.finding_id);
      const asset = finding ? assetMap.get(finding.asset_id) : null;
      const vulnerability = finding
        ? vulnerabilityMap.get(finding.vulnerability_id)
        : null;
      return `Finding #${alert.finding_id}${asset ? ` · ${asset.name}` : ""}${vulnerability ? ` · ${vulnerability.cve_id}` : ""}`;
    }

    if (alert.asset_id !== null) {
      return assetMap.get(alert.asset_id)?.name ?? `Asset #${alert.asset_id}`;
    }

    return "No linked resource";
  }

  const targetOptions = targetType === "asset" ? assets : findings;
  const hasTarget = targetOptions.length > 0;

  if (loading) return <LoadingState />;
  if (error) return <ErrorState message={error} onRetry={loadData} />;

  return (
    <div className="min-h-screen px-5 py-8 sm:px-8 lg:px-10">
      <header className="mb-8 flex flex-col justify-between gap-5 sm:flex-row sm:items-center">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.24em] text-cyber-cyan">
            Security operations
          </p>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight text-white">
            Alerts & Monitoring
          </h1>
          <p className="mt-2 text-sm text-cyber-muted">
            Review security alerts, investigate events, and acknowledge handled notifications.
          </p>
        </div>
        <button
          type="button"
          onClick={openCreate}
          disabled={assets.length === 0 && findings.length === 0}
          className="rounded-xl bg-cyber-cyan px-5 py-3 text-sm font-semibold text-slate-950 transition hover:bg-cyan-200 disabled:cursor-not-allowed disabled:opacity-40"
        >
          + Create alert
        </button>
      </header>

      <section className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[
          { label: "Total alerts", value: summary.total, detail: "Matching current filters" },
          { label: "Unacknowledged", value: summary.unacknowledged, detail: "Awaiting attention" },
          { label: "Critical alerts", value: summary.critical, detail: "Highest severity" },
          { label: "Acknowledged", value: summary.acknowledged, detail: "Marked as handled" },
        ].map((item) => (
          <div key={item.label} className="rounded-2xl border border-cyber-border bg-cyber-panel p-5">
            <p className="text-sm text-cyber-muted">{item.label}</p>
            <p className="mt-3 text-3xl font-semibold text-white">{item.value}</p>
            <p className="mt-1 text-xs text-slate-500">{item.detail}</p>
          </div>
        ))}
      </section>

      <section className="overflow-hidden rounded-2xl border border-cyber-border bg-cyber-panel">
        <div className="border-b border-cyber-border p-5">
          <div className="mb-4">
            <h2 className="font-semibold text-white">Alert center</h2>
            <p className="mt-1 text-xs text-cyber-muted">
              Alerts associated with your assets and findings.
            </p>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <label className="text-xs font-medium text-cyber-muted">
              Severity
              <select
                value={severityFilter}
                onChange={(event) => setSeverityFilter(event.target.value)}
                className={`${inputClass} mt-2`}
              >
                <option value="">All severities</option>
                {["critical", "high", "medium", "low", "info"].map((value) => (
                  <option key={value} value={value}>{value.toUpperCase()}</option>
                ))}
              </select>
            </label>
            <label className="text-xs font-medium text-cyber-muted">
              Status
              <select
                value={statusFilter}
                onChange={(event) => setStatusFilter(event.target.value)}
                className={`${inputClass} mt-2`}
              >
                <option value="">All statuses</option>
                <option value="unacknowledged">Unacknowledged</option>
                <option value="acknowledged">Acknowledged</option>
              </select>
            </label>
          </div>
        </div>

        {actionError && (
          <p role="alert" className="border-b border-cyber-border px-5 py-3 text-sm text-rose-300">
            {actionError}
          </p>
        )}

        {alerts.length === 0 ? (
          <div className="p-12 text-center">
            <p className="font-medium text-white">No alerts found</p>
            <p className="mt-2 text-sm text-cyber-muted">
              Try changing the filters or create a new alert.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-white/[0.03] text-xs uppercase tracking-wider text-cyber-muted">
                <tr>
                  <th className="px-5 py-4">Alert</th>
                  <th className="px-5 py-4">Severity</th>
                  <th className="px-5 py-4">Related resource</th>
                  <th className="px-5 py-4">Created</th>
                  <th className="px-5 py-4">Status</th>
                  <th className="px-5 py-4">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyber-border">
                {alerts.map((alert) => (
                  <tr key={alert.id} className="transition hover:bg-white/[0.02]">
                    <td className="max-w-xs px-5 py-4">
                      <p className="font-medium text-white">{alert.title}</p>
                      <p className="mt-1 truncate text-xs text-cyber-muted">{alert.message}</p>
                    </td>
                    <td className="px-5 py-4"><SeverityBadge severity={alert.severity} /></td>
                    <td className="px-5 py-4 text-slate-300">{relatedResource(alert)}</td>
                    <td className="whitespace-nowrap px-5 py-4 text-slate-400">
                      {formatDate(alert.created_at)}
                    </td>
                    <td className="px-5 py-4">
                      <span className={alert.is_acknowledged ? "text-emerald-300" : "text-amber-300"}>
                        {alert.is_acknowledged ? "Acknowledged" : "Pending"}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-5 py-4">
                      <button
                        type="button"
                        onClick={() => void openDetails(alert)}
                        className="mr-3 font-medium text-cyber-cyan hover:text-cyan-200"
                      >
                        Details
                      </button>
                      {!alert.is_acknowledged && (
                        <button
                          type="button"
                          disabled={updatingId === alert.id}
                          onClick={() => void acknowledge(alert)}
                          className="font-medium text-emerald-300 hover:text-emerald-200 disabled:opacity-50"
                        >
                          {updatingId === alert.id ? "Saving..." : "Acknowledge"}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/70 p-4">
          <form
            onSubmit={handleCreate}
            className="my-8 w-full max-w-xl rounded-2xl border border-cyber-border bg-cyber-panel p-6 shadow-2xl"
          >
            <div className="mb-6 flex items-center justify-between">
              <div>
                <h2 className="text-xl font-semibold text-white">Create alert</h2>
                <p className="mt-1 text-sm text-cyber-muted">Link this alert to one of your resources.</p>
              </div>
              <button type="button" onClick={() => setModalOpen(false)} className="text-xl text-slate-400 hover:text-white" aria-label="Close">×</button>
            </div>

            <label className="block text-sm font-medium text-slate-300">
              Resource type
              <select
                value={targetType}
                onChange={(event) => {
                  const next = event.target.value as "asset" | "finding";
                  setTargetType(next);
                  setTargetId(next === "asset" ? String(assets[0]?.id ?? "") : String(findings[0]?.id ?? ""));
                }}
                className={`${inputClass} mt-2`}
              >
                <option value="asset">Asset</option>
                <option value="finding" disabled={findings.length === 0}>Finding</option>
              </select>
            </label>

            <label className="mt-4 block text-sm font-medium text-slate-300">
              Related resource
              <select required value={targetId} onChange={(event) => setTargetId(event.target.value)} className={`${inputClass} mt-2`}>
                <option value="">Select resource</option>
                {assets.map((asset) => targetType === "asset" && (
                  <option key={asset.id} value={asset.id}>#{asset.id} · {asset.name}</option>
                ))}
                {findings.map((finding) => targetType === "finding" && (
                  <option key={finding.id} value={finding.id}>
                    #{finding.id} · {assetMap.get(finding.asset_id)?.name ?? `Asset ${finding.asset_id}`} · {vulnerabilityMap.get(finding.vulnerability_id)?.cve_id ?? `Finding ${finding.id}`}
                  </option>
                ))}
              </select>
            </label>

            <label className="mt-4 block text-sm font-medium text-slate-300">
              Severity
              <select value={formSeverity} onChange={(event) => setFormSeverity(event.target.value as AlertSeverity)} className={`${inputClass} mt-2`}>
                {["info", "low", "medium", "high", "critical"].map((value) => (
                  <option key={value} value={value}>{value.toUpperCase()}</option>
                ))}
              </select>
            </label>

            <label className="mt-4 block text-sm font-medium text-slate-300">
              Title
              <input required maxLength={255} value={title} onChange={(event) => setTitle(event.target.value)} className={`${inputClass} mt-2`} />
            </label>

            <label className="mt-4 block text-sm font-medium text-slate-300">
              Message
              <textarea required rows={4} value={message} onChange={(event) => setMessage(event.target.value)} className={`${inputClass} mt-2`} />
            </label>

            {!hasTarget && (
              <p className="mt-3 text-sm text-amber-300">No resources available for this alert.</p>
            )}
            {formError && <p role="alert" className="mt-4 text-sm text-rose-300">{formError}</p>}

            <div className="mt-6 flex justify-end gap-3">
              <button type="button" onClick={() => setModalOpen(false)} className="rounded-xl border border-cyber-border px-4 py-2.5 text-sm text-slate-300 hover:bg-white/5">
                Cancel
              </button>
              <button type="submit" disabled={saving || !targetId} className="rounded-xl bg-cyber-cyan px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-200 disabled:opacity-50">
                {saving ? "Creating..." : "Create alert"}
              </button>
            </div>
          </form>
        </div>
      )}

      {(selected || detailLoading) && (
        <div className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/70 p-4">
          <div className="my-8 w-full max-w-xl rounded-2xl border border-cyber-border bg-cyber-panel p-6 shadow-2xl">
            <div className="mb-5 flex items-center justify-between">
              <h2 className="text-xl font-semibold text-white">Alert details</h2>
              <button type="button" onClick={() => setSelected(null)} className="text-xl text-slate-400 hover:text-white" aria-label="Close">×</button>
            </div>
            {detailLoading && <LoadingState />}
            {selected && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center gap-3">
                  <SeverityBadge severity={selected.severity} />
                  <span className={selected.is_acknowledged ? "text-sm text-emerald-300" : "text-sm text-amber-300"}>
                    {selected.is_acknowledged ? "Acknowledged" : "Unacknowledged"}
                  </span>
                </div>
                <h3 className="text-lg font-semibold text-white">{selected.title}</h3>
                <p className="whitespace-pre-wrap break-words text-sm text-slate-300">{selected.message}</p>
                <div className="grid gap-3 rounded-xl bg-white/[0.03] p-4 sm:grid-cols-2">
                  <div><p className="text-xs text-cyber-muted">Alert ID</p><p className="mt-1 text-white">#{selected.id}</p></div>
                  <div><p className="text-xs text-cyber-muted">Resource</p><p className="mt-1 text-white">{relatedResource(selected)}</p></div>
                  <div><p className="text-xs text-cyber-muted">Created</p><p className="mt-1 text-white">{formatDate(selected.created_at)}</p></div>
                  <div><p className="text-xs text-cyber-muted">Acknowledged at</p><p className="mt-1 text-white">{formatDate(selected.acknowledged_at)}</p></div>
                </div>
                {!selected.is_acknowledged && (
                  <button
                    type="button"
                    disabled={updatingId === selected.id}
                    onClick={() => void acknowledge(selected)}
                    className="rounded-xl bg-cyber-cyan px-4 py-2.5 text-sm font-semibold text-slate-950 disabled:opacity-50"
                  >
                    {updatingId === selected.id ? "Saving..." : "Acknowledge alert"}
                  </button>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

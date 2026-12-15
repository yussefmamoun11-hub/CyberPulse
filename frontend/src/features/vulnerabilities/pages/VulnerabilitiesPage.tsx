import { useCallback, useEffect, useMemo, useState } from "react";
import { useAuth } from "../../../app/providers/AuthProvider";
import { ErrorState } from "../../../components/common/ErrorState";
import { LoadingState } from "../../../components/common/LoadingState";
import { ApiError } from "../../../lib/api";
import type {
  ApplicabilityStatus,
  Asset,
  Finding,
  FindingStatus,
  Vulnerability,
  VulnerabilityDetail,
} from "../../../types/api";
import { assetsService } from "../../assets/services/assetsService";
import { vulnerabilitiesService } from "../services/vulnerabilitiesService";

const inputClass =
  "w-full rounded-xl border border-cyber-border bg-cyber-canvas px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-cyber-cyan";

const severityStyle: Record<string, string> = {
  critical: "border-rose-400/30 bg-rose-400/10 text-rose-200",
  high: "border-orange-400/30 bg-orange-400/10 text-orange-200",
  medium: "border-amber-400/30 bg-amber-400/10 text-amber-200",
  low: "border-emerald-400/30 bg-emerald-400/10 text-emerald-200",
};

function Badge({ value, styles }: { value: string; styles: Record<string, string> }) {
  return (
    <span
      className={`inline-flex rounded-full border px-2.5 py-1 text-xs font-medium ${
        styles[value] ?? "border-cyber-border bg-white/5 text-slate-300"
      }`}
    >
      {value.replaceAll("_", " ")}
    </span>
  );
}

function formatDate(value: string | null) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleDateString();
}

export function VulnerabilitiesPage() {
  const { token } = useAuth();

  const [tab, setTab] = useState<"vulnerabilities" | "findings">("vulnerabilities");
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [assetFilter, setAssetFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");

  const [selected, setSelected] = useState<VulnerabilityDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState("");
  const [updatingId, setUpdatingId] = useState<number | null>(null);
  const [updateError, setUpdateError] = useState("");

  const loadData = useCallback(async () => {
    if (!token) return;

    setLoading(true);
    setError("");

    try {
      const [vulnerabilityData, findingData, assetData] = await Promise.all([
        vulnerabilitiesService.list(
          token,
          tab === "vulnerabilities"
            ? {
                cve_id: search.trim() || undefined,
                severity: severity || undefined,
              }
            : {},
        ),
        vulnerabilitiesService.listFindings(token, {
          asset_id: assetFilter ? Number(assetFilter) : undefined,
          status: statusFilter || undefined,
          severity: severity || undefined,
        }),
        assetsService.list(token),
      ]);

      setVulnerabilities(vulnerabilityData);
      setFindings(findingData);
      setAssets(assetData);
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to load vulnerability data. Please try again.",
      );
    } finally {
      setLoading(false);
    }
  }, [token, search, severity, assetFilter, statusFilter]);

  useEffect(() => {
    const timeout = window.setTimeout(() => {
      void loadData();
    }, search ? 300 : 0);

    return () => window.clearTimeout(timeout);
  }, [loadData, search]);

  const vulnerabilityMap = useMemo(
    () => new Map(vulnerabilities.map((item) => [item.id, item])),
    [vulnerabilities],
  );

  const assetMap = useMemo(
    () => new Map(assets.map((item) => [item.id, item])),
    [assets],
  );

  const summary = useMemo(
    () => ({
      vulnerabilities: vulnerabilities.length,
      findings: findings.length,
      critical: findings.filter(
        (finding) =>
          vulnerabilityMap.get(finding.vulnerability_id)?.severity === "critical",
      ).length,
      open: findings.filter((finding) => finding.status === "open").length,
    }),
    [vulnerabilities, findings, vulnerabilityMap],
  );

  async function openDetails(cveId: string) {
    if (!token) return;

    setSelected(null);
    setDetailError("");
    setDetailLoading(true);

    try {
      const result = await vulnerabilitiesService.getByCve(token, cveId);
      setSelected(result);
    } catch (caught) {
      setDetailError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to load vulnerability details.",
      );
    } finally {
      setDetailLoading(false);
    }
  }

  async function updateFinding(
    finding: Finding,
    payload: {
      status?: FindingStatus;
      applicability_status?: ApplicabilityStatus;
    },
  ) {
    if (!token) return;

    setUpdatingId(finding.id);
    setUpdateError("");

    try {
      const updated = await vulnerabilitiesService.updateFinding(
        token,
        finding.id,
        payload,
      );

      setFindings((current) =>
        current.map((item) => (item.id === finding.id ? updated : item)),
      );
    } catch (caught) {
      setUpdateError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to update finding.",
      );
    } finally {
      setUpdatingId(null);
    }
  }

  return (
    <div className="min-h-screen px-5 py-8 sm:px-8 lg:px-10">
      <header className="mb-8">
        <p className="text-xs font-semibold uppercase tracking-[0.24em] text-cyber-cyan">
          Threat intelligence
        </p>
        <h1 className="mt-2 text-3xl font-semibold tracking-tight text-white">
          Vulnerabilities & Findings
        </h1>
        <p className="mt-2 text-sm text-cyber-muted">
          Monitor known vulnerabilities and manage security findings across your assets.
        </p>
      </header>

      <section className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[
          { label: "Vulnerabilities", value: summary.vulnerabilities, detail: "Threat intelligence records" },
          { label: "Findings", value: summary.findings, detail: "Your detected findings" },
          { label: "Critical findings", value: summary.critical, detail: "Highest severity" },
          { label: "Open findings", value: summary.open, detail: "Awaiting review" },
        ].map((item) => (
          <div
            key={item.label}
            className="rounded-2xl border border-cyber-border bg-cyber-panel p-5"
          >
            <p className="text-sm text-cyber-muted">{item.label}</p>
            <p className="mt-3 text-3xl font-semibold text-white">{item.value}</p>
            <p className="mt-1 text-xs text-slate-500">{item.detail}</p>
          </div>
        ))}
      </section>

      <div className="mb-5 flex gap-2 border-b border-cyber-border">
        <button
          type="button"
          onClick={() => setTab("vulnerabilities")}
          className={`border-b-2 px-4 py-3 text-sm font-medium transition ${
            tab === "vulnerabilities"
              ? "border-cyber-cyan text-cyber-cyan"
              : "border-transparent text-cyber-muted hover:text-white"
          }`}
        >
          Vulnerabilities
        </button>
        <button
          type="button"
          onClick={() => setTab("findings")}
          className={`border-b-2 px-4 py-3 text-sm font-medium transition ${
            tab === "findings"
              ? "border-cyber-cyan text-cyber-cyan"
              : "border-transparent text-cyber-muted hover:text-white"
          }`}
        >
          Findings
        </button>
      </div>

      <section className="rounded-2xl border border-cyber-border bg-cyber-panel">
        <div className="border-b border-cyber-border p-5">
          <div className="mb-4">
            <h2 className="font-semibold text-white">
              {tab === "vulnerabilities" ? "Vulnerability database" : "Detected findings"}
            </h2>
            <p className="mt-1 text-xs text-cyber-muted">
              {tab === "vulnerabilities"
                ? "Search CVEs and inspect provider intelligence."
                : "Review findings associated with your registered assets."}
            </p>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
            {tab === "vulnerabilities" ? (
              <input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search CVE ID..."
                aria-label="Search CVE"
                className={inputClass}
              />
            ) : (
              <select
                value={assetFilter}
                onChange={(event) => setAssetFilter(event.target.value)}
                aria-label="Filter by asset"
                className={inputClass}
              >
                <option value="">All assets</option>
                {assets.map((asset) => (
                  <option key={asset.id} value={asset.id}>
                    {asset.name}
                  </option>
                ))}
              </select>
            )}

            <select
              value={severity}
              onChange={(event) => setSeverity(event.target.value)}
              aria-label="Filter by severity"
              className={inputClass}
            >
              <option value="">All severity levels</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            {tab === "findings" && (
              <select
                value={statusFilter}
                onChange={(event) => setStatusFilter(event.target.value)}
                aria-label="Filter by finding status"
                className={inputClass}
              >
                <option value="">All statuses</option>
                <option value="open">Open</option>
                <option value="confirmed">Confirmed</option>
                <option value="mitigated">Mitigated</option>
                <option value="false_positive">False positive</option>
              </select>
            )}
          </div>
        </div>

        <div className="p-5">
          {error && <ErrorState message={error} onRetry={() => void loadData()} />}

          {updateError && (
            <div className="mb-4 rounded-xl border border-rose-400/30 bg-rose-400/10 p-3 text-sm text-rose-200">
              {updateError}
            </div>
          )}

          {loading ? (
            <LoadingState label="Loading threat intelligence..." />
          ) : tab === "vulnerabilities" ? (
            vulnerabilities.length === 0 ? (
              <div className="py-14 text-center">
                <p className="font-medium text-white">No vulnerabilities found</p>
                <p className="mt-2 text-sm text-cyber-muted">
                  Try changing your search or severity filter.
                </p>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[650px] text-left text-sm">
                  <thead className="text-xs uppercase tracking-wider text-cyber-muted">
                    <tr className="border-b border-cyber-border">
                      <th className="px-3 py-3">CVE</th>
                      <th className="px-3 py-3">Title</th>
                      <th className="px-3 py-3">Severity</th>
                      <th className="px-3 py-3">CVSS</th>
                      <th className="px-3 py-3">Published</th>
                      <th className="px-3 py-3">Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {vulnerabilities.map((item) => (
                      <tr
                        key={item.id}
                        className="border-b border-cyber-border/70 transition hover:bg-white/[0.025]"
                      >
                        <td className="px-3 py-4 font-mono text-xs text-cyber-cyan">
                          {item.cve_id}
                        </td>
                        <td className="max-w-xs px-3 py-4 text-slate-200">
                          <p className="line-clamp-2">{item.title}</p>
                        </td>
                        <td className="px-3 py-4">
                          <Badge value={item.severity} styles={severityStyle} />
                        </td>
                        <td className="px-3 py-4 tabular-nums text-white">
                          {item.cvss_score ?? "—"}
                        </td>
                        <td className="px-3 py-4 text-cyber-muted">
                          {formatDate(item.published_at)}
                        </td>
                        <td className="px-3 py-4">
                          <button
                            type="button"
                            onClick={() => void openDetails(item.cve_id)}
                            className="rounded-lg border border-cyber-border px-3 py-2 text-xs text-cyber-cyan transition hover:bg-cyan-400/10"
                          >
                            View details
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          ) : findings.length === 0 ? (
            <div className="py-14 text-center">
              <p className="font-medium text-white">No findings found</p>
              <p className="mt-2 text-sm text-cyber-muted">
                Findings linked to your assets will appear here.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[850px] text-left text-sm">
                <thead className="text-xs uppercase tracking-wider text-cyber-muted">
                  <tr className="border-b border-cyber-border">
                    <th className="px-3 py-3">Finding</th>
                    <th className="px-3 py-3">Asset</th>
                    <th className="px-3 py-3">Vulnerability</th>
                    <th className="px-3 py-3">Severity</th>
                    <th className="px-3 py-3">Status</th>
                    <th className="px-3 py-3">Applicability</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((finding) => {
                    const vulnerability = vulnerabilityMap.get(finding.vulnerability_id);
                    const asset = assetMap.get(finding.asset_id);

                    return (
                      <tr
                        key={finding.id}
                        className="border-b border-cyber-border/70 hover:bg-white/[0.025]"
                      >
                        <td className="px-3 py-4 font-mono text-xs text-cyber-muted">
                          #{finding.id}
                        </td>
                        <td className="px-3 py-4 text-slate-200">
                          {asset?.name ?? `Asset #${finding.asset_id}`}
                        </td>
                        <td className="px-3 py-4">
                          <p className="font-mono text-xs text-cyber-cyan">
                            {vulnerability?.cve_id ?? `Vulnerability #${finding.vulnerability_id}`}
                          </p>
                          <p className="mt-1 max-w-xs truncate text-xs text-cyber-muted">
                            {vulnerability?.title ?? "Details unavailable"}
                          </p>
                        </td>
                        <td className="px-3 py-4">
                          {vulnerability ? (
                            <Badge value={vulnerability.severity} styles={severityStyle} />
                          ) : "—"}
                        </td>
                        <td className="px-3 py-4">
                          <select
                            value={finding.status}
                            disabled={updatingId === finding.id}
                            onChange={(event) =>
                              void updateFinding(finding, {
                                status: event.target.value as FindingStatus,
                              })
                            }
                            aria-label={`Status for finding ${finding.id}`}
                            className="max-w-36 rounded-lg border border-cyber-border bg-cyber-canvas px-2 py-2 text-xs text-slate-200 disabled:opacity-50"
                          >
                            <option value="open">Open</option>
                            <option value="confirmed">Confirmed</option>
                            <option value="mitigated">Mitigated</option>
                            <option value="false_positive">False positive</option>
                          </select>
                        </td>
                        <td className="px-3 py-4">
                          <select
                            value={finding.applicability_status}
                            disabled={updatingId === finding.id}
                            onChange={(event) =>
                              void updateFinding(finding, {
                                applicability_status: event.target.value as ApplicabilityStatus,
                              })
                            }
                            aria-label={`Applicability for finding ${finding.id}`}
                            className="max-w-40 rounded-lg border border-cyber-border bg-cyber-canvas px-2 py-2 text-xs text-slate-200 disabled:opacity-50"
                          >
                            <option value="unknown">Unknown</option>
                            <option value="affected">Affected</option>
                            <option value="not_affected">Not affected</option>
                            <option value="needs_review">Needs review</option>
                          </select>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      {(detailLoading || detailError || selected) && (
        <div className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/70 p-4">
          <div className="my-auto max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-cyber-border bg-cyber-panel p-6 shadow-2xl">
            <div className="mb-5 flex items-center justify-between gap-4">
              <h2 className="text-lg font-semibold text-white">Vulnerability intelligence</h2>
              <button
                type="button"
                onClick={() => {
                  setSelected(null);
                  setDetailError("");
                }}
                className="rounded-lg px-3 py-2 text-sm text-cyber-muted hover:bg-white/5 hover:text-white"
              >
                Close
              </button>
            </div>

            {detailLoading ? (
              <LoadingState label="Loading vulnerability details..." />
            ) : detailError ? (
              <p className="text-sm text-rose-300">{detailError}</p>
            ) : selected ? (
              <>
                <div className="flex flex-wrap items-center gap-3">
                  <span className="font-mono text-sm text-cyber-cyan">{selected.cve_id}</span>
                  <Badge value={selected.severity} styles={severityStyle} />
                  <span className="text-sm text-cyber-muted">
                    CVSS: {selected.cvss_score ?? "—"}
                  </span>
                </div>

                <h3 className="mt-4 text-xl font-semibold text-white">{selected.title}</h3>
                <p className="mt-3 whitespace-pre-wrap text-sm leading-7 text-slate-300">
                  {selected.description}
                </p>

                {selected.cvss_vector && (
                  <div className="mt-4 rounded-xl border border-cyber-border bg-cyber-canvas p-3">
                    <p className="text-xs text-cyber-muted">CVSS Vector</p>
                    <p className="mt-1 break-all font-mono text-xs text-slate-300">
                      {selected.cvss_vector}
                    </p>
                  </div>
                )}

                {selected.affected_cpes?.length ? (
                  <div className="mt-5">
                    <h4 className="mb-2 text-sm font-semibold text-white">Affected CPEs</h4>
                    <ul className="space-y-2">
                      {selected.affected_cpes.map((cpe) => (
                        <li key={cpe} className="break-all rounded-lg bg-cyber-canvas p-3 font-mono text-xs text-slate-300">
                          {cpe}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                {selected.references?.length ? (
                  <div className="mt-5">
                    <h4 className="mb-2 text-sm font-semibold text-white">References</h4>
                    <ul className="space-y-2">
                      {selected.references.map((reference) => (
                        <li key={reference} className="break-all text-xs text-cyber-cyan">
                          <a href={reference} target="_blank" rel="noreferrer" className="hover:underline">
                            {reference}
                          </a>
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                <div className="mt-6 border-t border-cyber-border pt-5">
                  <h4 className="mb-3 font-semibold text-white">
                    Provider advisories ({selected.advisories.length})
                  </h4>

                  {selected.advisories.length === 0 ? (
                    <p className="text-sm text-cyber-muted">No provider advisories available.</p>
                  ) : (
                    <div className="space-y-3">
                      {selected.advisories.map((advisory) => (
                        <article key={advisory.id} className="rounded-xl border border-cyber-border bg-cyber-canvas p-4">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <p className="font-medium text-white">
                              {advisory.source.name}
                            </p>
                            {advisory.severity && (
                              <Badge value={advisory.severity.toLowerCase()} styles={severityStyle} />
                            )}
                          </div>
                          <p className="mt-2 text-sm text-slate-300">
                            {advisory.title ?? advisory.native_id}
                          </p>
                          {advisory.summary && (
                            <p className="mt-2 text-xs leading-6 text-cyber-muted">
                              {advisory.summary}
                            </p>
                          )}
                          {advisory.known_exploited && (
                            <p className="mt-3 text-xs font-semibold text-rose-300">
                              Known exploited vulnerability
                            </p>
                          )}
                        </article>
                      ))}
                    </div>
                  )}
                </div>
              </>
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
}

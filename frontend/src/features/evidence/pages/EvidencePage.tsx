import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useAuth } from "../../../app/providers/AuthProvider";
import { ErrorState } from "../../../components/common/ErrorState";
import { LoadingState } from "../../../components/common/LoadingState";
import { ApiError } from "../../../lib/api";
import type { Asset, Evidence, EvidenceCreate, Finding, Vulnerability } from "../../../types/api";
import { assetsService } from "../../assets/services/assetsService";
import { vulnerabilitiesService } from "../../vulnerabilities/services/vulnerabilitiesService";
import { evidenceService } from "../services/evidenceService";

const inputClass =
  "mt-2 w-full rounded-xl border border-cyber-border bg-cyber-canvas px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-cyber-cyan";
const labelClass = "block text-sm font-medium text-slate-300";

function displayDate(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export function EvidencePage() {
  const { token } = useAuth();

  const [findings, setFindings] = useState<Finding[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [selectedFindingId, setSelectedFindingId] = useState<number | null>(null);
  const [evidence, setEvidence] = useState<Evidence[]>([]);
  const [loading, setLoading] = useState(true);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [error, setError] = useState("");
  const [evidenceError, setEvidenceError] = useState("");

  const [modalOpen, setModalOpen] = useState(false);
  const [detail, setDetail] = useState<Evidence | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState("");
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState("");

  const [evidenceType, setEvidenceType] = useState("config_snippet");
  const [sourceTool, setSourceTool] = useState("");
  const [rawData, setRawData] = useState("");
  const [structuredData, setStructuredData] = useState("");

  const selectedFinding = findings.find((item) => item.id === selectedFindingId) ?? null;

  const assetMap = useMemo(
    () => new Map(assets.map((item) => [item.id, item])),
    [assets],
  );

  const vulnerabilityMap = useMemo(
    () => new Map(vulnerabilities.map((item) => [item.id, item])),
    [vulnerabilities],
  );

  const loadInitialData = useCallback(async () => {
    if (!token) return;

    setLoading(true);
    setError("");

    try {
      const [findingData, assetData, vulnerabilityData] = await Promise.all([
        vulnerabilitiesService.listFindings(token),
        assetsService.list(token),
        vulnerabilitiesService.list(token),
      ]);

      setFindings(findingData);
      setAssets(assetData);
      setVulnerabilities(vulnerabilityData);

      setSelectedFindingId((current) => {
        if (current && findingData.some((item) => item.id === current)) return current;
        return findingData[0]?.id ?? null;
      });
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to load evidence workspace.",
      );
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void loadInitialData();
  }, [loadInitialData]);

  const loadEvidence = useCallback(async () => {
    if (!token || selectedFindingId === null) {
      setEvidence([]);
      return;
    }

    setEvidenceLoading(true);
    setEvidenceError("");

    try {
      const result = await evidenceService.listForFinding(token, selectedFindingId);
      setEvidence(result);
    } catch (caught) {
      setEvidenceError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to load evidence for this finding.",
      );
    } finally {
      setEvidenceLoading(false);
    }
  }, [token, selectedFindingId]);

  useEffect(() => {
    void loadEvidence();
  }, [loadEvidence]);

  function openCreate() {
    setEvidenceType("config_snippet");
    setSourceTool("");
    setRawData("");
    setStructuredData("");
    setFormError("");
    setModalOpen(true);
  }

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!token || selectedFindingId === null) return;

    setSaving(true);
    setFormError("");

    let parsedData: Record<string, unknown> | null = null;

    if (structuredData.trim()) {
      try {
        const parsed: unknown = JSON.parse(structuredData);
        if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error("Structured data must be a JSON object.");
        }
        parsedData = parsed as Record<string, unknown>;
      } catch (caught) {
        setFormError(
          caught instanceof Error
            ? caught.message
            : "Structured data must contain valid JSON.",
        );
        setSaving(false);
        return;
      }
    }

    const payload: EvidenceCreate = {
      finding_id: selectedFindingId,
      evidence_type: evidenceType.trim(),
      source_tool: sourceTool.trim() || null,
      raw_data: rawData,
      structured_data: parsedData,
    };

    try {
      await evidenceService.create(token, selectedFindingId, payload);
      setModalOpen(false);
      await loadEvidence();
    } catch (caught) {
      setFormError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to save evidence. Please try again.",
      );
    } finally {
      setSaving(false);
    }
  }

  async function openDetails(item: Evidence) {
    if (!token) return;

    setDetail(null);
    setDetailError("");
    setDetailLoading(true);

    try {
      const result = await evidenceService.get(token, item.id);
      setDetail(result);
    } catch (caught) {
      setDetailError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to load evidence details.",
      );
    } finally {
      setDetailLoading(false);
    }
  }

  if (loading) return <LoadingState />;
  if (error) return <ErrorState message={error} onRetry={loadInitialData} />;

  return (
    <div className="min-h-screen px-5 py-8 sm:px-8 lg:px-10">
      <header className="mb-8 flex flex-col justify-between gap-5 sm:flex-row sm:items-center">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.24em] text-cyber-cyan">
            Security investigations
          </p>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight text-white">
            Evidence Management
          </h1>
          <p className="mt-2 text-sm text-cyber-muted">
            Collect and review evidence attached to your security findings.
          </p>
        </div>
        <button
          type="button"
          onClick={openCreate}
          disabled={!selectedFinding}
          className="rounded-xl bg-cyber-cyan px-5 py-3 text-sm font-semibold text-slate-950 transition hover:bg-cyan-200 disabled:cursor-not-allowed disabled:opacity-40"
        >
          + Add evidence
        </button>
      </header>

      <section className="mb-6 grid gap-4 sm:grid-cols-3">
        {[
          { label: "Your findings", value: findings.length },
          { label: "Evidence records", value: evidence.length },
          { label: "Selected finding", value: selectedFinding ? `#${selectedFinding.id}` : "—" },
        ].map((item) => (
          <div key={item.label} className="rounded-2xl border border-cyber-border bg-cyber-panel p-5">
            <p className="text-sm text-cyber-muted">{item.label}</p>
            <p className="mt-3 text-2xl font-semibold text-white">{item.value}</p>
          </div>
        ))}
      </section>

      <section className="mb-6 rounded-2xl border border-cyber-border bg-cyber-panel p-5">
        <label className={labelClass} htmlFor="finding-select">Select finding</label>
        <select
          id="finding-select"
          value={selectedFindingId ?? ""}
          onChange={(event) => setSelectedFindingId(event.target.value ? Number(event.target.value) : null)}
          className={inputClass}
        >
          {findings.length === 0 && <option value="">No findings available</option>}
          {findings.map((finding) => {
            const asset = assetMap.get(finding.asset_id);
            const vulnerability = vulnerabilityMap.get(finding.vulnerability_id);
            return (
              <option key={finding.id} value={finding.id}>
                #{finding.id} · {asset?.name ?? `Asset ${finding.asset_id}`} · {vulnerability?.cve_id ?? `Vulnerability ${finding.vulnerability_id}`}
              </option>
            );
          })}
        </select>

        {selectedFinding && (
          <div className="mt-4 grid gap-3 sm:grid-cols-3">
            <div className="rounded-xl bg-white/[0.03] p-4">
              <p className="text-xs text-cyber-muted">Asset</p>
              <p className="mt-1 font-medium text-white">
                {assetMap.get(selectedFinding.asset_id)?.name ?? `Asset #${selectedFinding.asset_id}`}
              </p>
            </div>
            <div className="rounded-xl bg-white/[0.03] p-4">
              <p className="text-xs text-cyber-muted">Vulnerability</p>
              <p className="mt-1 font-medium text-white">
                {vulnerabilityMap.get(selectedFinding.vulnerability_id)?.cve_id ?? `Vulnerability #${selectedFinding.vulnerability_id}`}
              </p>
            </div>
            <div className="rounded-xl bg-white/[0.03] p-4">
              <p className="text-xs text-cyber-muted">Finding status</p>
              <p className="mt-1 font-medium capitalize text-white">
                {selectedFinding.status.replaceAll("_", " ")}
              </p>
            </div>
          </div>
        )}
      </section>

      <section className="overflow-hidden rounded-2xl border border-cyber-border bg-cyber-panel">
        <div className="border-b border-cyber-border p-5">
          <h2 className="font-semibold text-white">Collected evidence</h2>
          <p className="mt-1 text-xs text-cyber-muted">
            Evidence records associated with the selected finding.
          </p>
        </div>

        {evidenceError && (
          <div className="p-5">
            <ErrorState message={evidenceError} onRetry={loadEvidence} />
          </div>
        )}

        {evidenceLoading ? (
          <LoadingState />
        ) : !evidenceError && evidence.length === 0 ? (
          <div className="p-12 text-center">
            <p className="font-medium text-white">No evidence collected yet</p>
            <p className="mt-2 text-sm text-cyber-muted">
              Add evidence to support the investigation of this finding.
            </p>
          </div>
        ) : !evidenceError ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-white/[0.03] text-xs uppercase tracking-wider text-cyber-muted">
                <tr>
                  <th className="px-5 py-4">Type</th>
                  <th className="px-5 py-4">Source tool</th>
                  <th className="px-5 py-4">Collected</th>
                  <th className="px-5 py-4">Record</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyber-border">
                {evidence.map((item) => (
                  <tr key={item.id} className="transition hover:bg-white/[0.02]">
                    <td className="px-5 py-4 font-medium text-white">
                      {item.evidence_type.replaceAll("_", " ")}
                    </td>
                    <td className="px-5 py-4 text-slate-300">{item.source_tool || "—"}</td>
                    <td className="px-5 py-4 text-slate-400">{displayDate(item.collected_at)}</td>
                    <td className="px-5 py-4">
                      <button
                        type="button"
                        onClick={() => void openDetails(item)}
                        className="font-medium text-cyber-cyan hover:text-cyan-200"
                      >
                        View details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>

      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/70 p-4">
          <form
            onSubmit={handleCreate}
            className="my-8 w-full max-w-2xl rounded-2xl border border-cyber-border bg-cyber-panel p-6 shadow-2xl"
          >
            <div className="mb-6 flex items-center justify-between">
              <div>
                <h2 className="text-xl font-semibold text-white">Add evidence</h2>
                <p className="mt-1 text-sm text-cyber-muted">For finding #{selectedFindingId}</p>
              </div>
              <button type="button" onClick={() => setModalOpen(false)} className="text-xl text-slate-400 hover:text-white" aria-label="Close">×</button>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <label className={labelClass}>
                Evidence type *
                <input required maxLength={100} value={evidenceType} onChange={(event) => setEvidenceType(event.target.value)} className={inputClass} placeholder="config_snippet" />
              </label>
              <label className={labelClass}>
                Source tool
                <input maxLength={100} value={sourceTool} onChange={(event) => setSourceTool(event.target.value)} className={inputClass} placeholder="Nmap, OpenVAS..." />
              </label>
            </div>

            <label className={`${labelClass} mt-4`}>
              Raw data *
              <textarea required rows={6} value={rawData} onChange={(event) => setRawData(event.target.value)} className={inputClass} placeholder="Paste the original scan output, configuration, or observation..." />
            </label>

            <label className={`${labelClass} mt-4`}>
              Structured data (JSON object)
              <textarea rows={5} value={structuredData} onChange={(event) => setStructuredData(event.target.value)} className={`${inputClass} font-mono`} placeholder={'{\n  "port": 443,\n  "protocol": "https"\n}'} />
            </label>

            {formError && <p role="alert" className="mt-4 text-sm text-rose-300">{formError}</p>}

            <div className="mt-6 flex justify-end gap-3">
              <button type="button" onClick={() => setModalOpen(false)} className="rounded-xl border border-cyber-border px-4 py-2.5 text-sm text-slate-300 hover:bg-white/5">
                Cancel
              </button>
              <button type="submit" disabled={saving} className="rounded-xl bg-cyber-cyan px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-200 disabled:opacity-50">
                {saving ? "Saving..." : "Save evidence"}
              </button>
            </div>
          </form>
        </div>
      )}

      {(detail || detailLoading || detailError) && (
        <div className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/70 p-4">
          <div className="my-8 w-full max-w-2xl rounded-2xl border border-cyber-border bg-cyber-panel p-6 shadow-2xl">
            <div className="mb-5 flex items-center justify-between">
              <h2 className="text-xl font-semibold text-white">Evidence details</h2>
              <button type="button" onClick={() => { setDetail(null); setDetailError(""); }} className="text-xl text-slate-400 hover:text-white" aria-label="Close">×</button>
            </div>

            {detailLoading && <LoadingState />}
            {detailError && <p role="alert" className="text-sm text-rose-300">{detailError}</p>}
            {detail && (
              <div className="space-y-4">
                <div className="grid gap-3 sm:grid-cols-2">
                  <div><p className="text-xs text-cyber-muted">Evidence ID</p><p className="mt-1 text-white">#{detail.id}</p></div>
                  <div><p className="text-xs text-cyber-muted">Finding ID</p><p className="mt-1 text-white">#{detail.finding_id}</p></div>
                  <div><p className="text-xs text-cyber-muted">Type</p><p className="mt-1 text-white">{detail.evidence_type}</p></div>
                  <div><p className="text-xs text-cyber-muted">Source tool</p><p className="mt-1 text-white">{detail.source_tool || "—"}</p></div>
                  <div className="sm:col-span-2"><p className="text-xs text-cyber-muted">Collected at</p><p className="mt-1 text-white">{displayDate(detail.collected_at)}</p></div>
                </div>
                {detail.evidence_type === "cpe_match" && (
                  <section className="rounded-xl border border-cyber-border bg-cyber-canvas p-4">
                    <h3 className="font-medium text-white">CPE match assessment</h3>
                    <p className="mt-2 text-sm text-slate-300">
                      Specificity:{" "}
                      <span className="font-semibold text-white">
                        {detail.structured_data?.match_specificity === "exact"
                          ? "Exact"
                          : "Wildcard"}
                      </span>
                    </p>
                    {typeof detail.structured_data?.assessment_scope === "string" && (
                      <p className="mt-2 text-sm text-slate-300">
                        {detail.structured_data.assessment_scope}
                      </p>
                    )}
                    {Array.isArray(detail.structured_data?.wildcard_attributes) && (
                      <p className="mt-2 text-sm text-slate-400">
                        Wildcard attributes:{" "}
                        {detail.structured_data.wildcard_attributes.length
                          ? detail.structured_data.wildcard_attributes
                              .map((attribute) => String(attribute))
                              .join(", ")
                          : "None"}
                      </p>
                    )}
                    {typeof detail.structured_data?.confidence_semantics === "string" && (
                      <p className="mt-2 text-xs text-amber-200">
                        {detail.structured_data.confidence_semantics}
                      </p>
                    )}
                  </section>
                )}
                <div>
                  <p className="mb-2 text-xs text-cyber-muted">Raw data</p>
                  <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-xl border border-cyber-border bg-cyber-canvas p-4 text-xs text-slate-200">{detail.raw_data}</pre>
                </div>
                {detail.structured_data && (
                  <div>
                    <p className="mb-2 text-xs text-cyber-muted">Structured data</p>
                    <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-xl border border-cyber-border bg-cyber-canvas p-4 text-xs text-slate-200">{JSON.stringify(detail.structured_data, null, 2)}</pre>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

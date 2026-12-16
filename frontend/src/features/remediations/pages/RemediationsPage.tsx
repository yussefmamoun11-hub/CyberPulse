import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useAuth } from "../../../app/providers/AuthProvider";
import { ErrorState } from "../../../components/common/ErrorState";
import { LoadingState } from "../../../components/common/LoadingState";
import { ApiError } from "../../../lib/api";
import type {
  Asset,
  Finding,
  Remediation,
  RemediationCreate,
  RemediationStatus,
  Verification,
  VerificationCreate,
  VerificationMethod,
  VerificationOutcome,
  Vulnerability,
} from "../../../types/api";
import { assetsService } from "../../assets/services/assetsService";
import { vulnerabilitiesService } from "../../vulnerabilities/services/vulnerabilitiesService";
import { remediationsService } from "../services/remediationsService";

const inputClass =
  "w-full rounded-xl border border-cyber-border bg-cyber-canvas px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-cyber-cyan";

const statusStyles: Record<string, string> = {
  planned: "border-slate-400/30 bg-slate-400/10 text-slate-300",
  in_progress: "border-cyan-400/30 bg-cyan-400/10 text-cyan-200",
  completed: "border-emerald-400/30 bg-emerald-400/10 text-emerald-200",
  failed: "border-rose-400/30 bg-rose-400/10 text-rose-200",
};

function formatDate(value: string | null) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function StatusBadge({ status }: { status: string }) {
  return (
    <span className={`inline-flex rounded-full border px-2.5 py-1 text-xs font-medium ${statusStyles[status] ?? "border-cyber-border text-slate-300"}`}>
      {status.replaceAll("_", " ")}
    </span>
  );
}

export function RemediationsPage() {
  const { token } = useAuth();

  const [findings, setFindings] = useState<Finding[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [remediations, setRemediations] = useState<Remediation[]>([]);
  const [verifications, setVerifications] = useState<Verification[]>([]);
  const [selectedFindingId, setSelectedFindingId] = useState("");
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [refreshKey, setRefreshKey] = useState(0);

  const [showCreate, setShowCreate] = useState(false);
  const [actionType, setActionType] = useState("patch");
  const [actionSource, setActionSource] = useState<"recommended" | "user_reported">("recommended");
  const [summary, setSummary] = useState("");
  const [stepsTaken, setStepsTaken] = useState("");
  const [performedBy, setPerformedBy] = useState("");
  const [initialStatus, setInitialStatus] = useState<RemediationStatus>("planned");
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState("");

  const [editingId, setEditingId] = useState<number | null>(null);
  const [editStatus, setEditStatus] = useState<RemediationStatus>("planned");
  const [updatingId, setUpdatingId] = useState<number | null>(null);

  const [verificationMethod, setVerificationMethod] = useState<VerificationMethod>("rescan");
  const [verificationRemediationId, setVerificationRemediationId] = useState("");
  const [verificationOutcome, setVerificationOutcome] = useState<VerificationOutcome>("NEEDS_REVIEW");
  const [verificationNotes, setVerificationNotes] = useState("");
  const [verifiedBy, setVerifiedBy] = useState("");
  const [verificationSaving, setVerificationSaving] = useState(false);
  const [verificationError, setVerificationError] = useState("");

  const loadBaseData = useCallback(async () => {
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

      if (findingData.length) {
        setSelectedFindingId((current) => current || String(findingData[0].id));
      }
    } catch (caught) {
      setError(caught instanceof ApiError ? caught.message : "Unable to load remediation data.");
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void loadBaseData();
  }, [loadBaseData]);

  const selectedFinding = findings.find((item) => item.id === Number(selectedFindingId));

  const loadWorkflow = useCallback(async () => {
    if (!token || !selectedFindingId) {
      setRemediations([]);
      setVerifications([]);
      return;
    }

    setDetailLoading(true);
    setActionError("");
    setRemediations([]);
    setVerifications([]);

    try {
      const [remediationData, verificationData] = await Promise.all([
        remediationsService.listForFinding(token, Number(selectedFindingId)),
        remediationsService.listVerifications(token, Number(selectedFindingId)),
      ]);
      setRemediations(remediationData);
      setVerifications(verificationData);
    } catch (caught) {
      setActionError(caught instanceof ApiError ? caught.message : "Unable to load workflow records.");
    } finally {
      setDetailLoading(false);
    }
  }, [token, selectedFindingId, refreshKey]);

  useEffect(() => {
    void loadWorkflow();
  }, [loadWorkflow]);

  const assetMap = useMemo(() => new Map(assets.map((item) => [item.id, item])), [assets]);
  const vulnerabilityMap = useMemo(
    () => new Map(vulnerabilities.map((item) => [item.id, item])),
    [vulnerabilities],
  );

  const summaryCounts = useMemo(() => ({
    total: remediations.length,
    planned: remediations.filter((item) => item.status === "planned").length,
    inProgress: remediations.filter((item) => item.status === "in_progress").length,
    completed: remediations.filter((item) => item.status === "completed").length,
  }), [remediations]);

  function resetCreateForm() {
    setActionType("patch");
    setActionSource("recommended");
    setSummary("");
    setStepsTaken("");
    setPerformedBy("");
    setInitialStatus("planned");
    setFormError("");
  }

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!token || !selectedFindingId) return;

    setSaving(true);
    setFormError("");

    const payload: RemediationCreate = {
      action_type: actionType.trim(),
      action_source: actionSource,
      summary: summary.trim(),
      steps_taken: stepsTaken.trim() || null,
      performed_by: performedBy.trim() || null,
      status: initialStatus,
    };

    try {
      await remediationsService.create(token, Number(selectedFindingId), payload);
      setShowCreate(false);
      resetCreateForm();
      setRefreshKey((value) => value + 1);
    } catch (caught) {
      setFormError(caught instanceof ApiError ? caught.message : "Unable to create remediation.");
    } finally {
      setSaving(false);
    }
  }

  async function saveStatus(remediation: Remediation) {
    if (!token) return;

    setUpdatingId(remediation.id);
    setActionError("");

    try {
      const updated = await remediationsService.update(token, remediation.id, {
        status: editStatus,
      });
      setRemediations((current) =>
        current.map((item) => item.id === updated.id ? updated : item),
      );
      setEditingId(null);
    } catch (caught) {
      setActionError(caught instanceof ApiError ? caught.message : "Unable to update remediation.");
    } finally {
      setUpdatingId(null);
    }
  }

  async function handleVerification(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!token || !selectedFindingId) return;

    setVerificationSaving(true);
    setVerificationError("");

    const payload: VerificationCreate = {
      verification_method: verificationMethod,
      outcome: verificationOutcome,
      remediation_id: verificationRemediationId ? Number(verificationRemediationId) : null,
      notes: verificationNotes.trim() || null,
      verified_by: verifiedBy.trim() || null,
    };

    try {
      await remediationsService.createVerification(
        token,
        Number(selectedFindingId),
        payload,
      );
      setVerificationNotes("");
      setVerifiedBy("");
      setVerificationOutcome("NEEDS_REVIEW");
      setVerificationRemediationId("");
      setRefreshKey((value) => value + 1);
    } catch (caught) {
      setVerificationError(caught instanceof ApiError ? caught.message : "Unable to save verification.");
    } finally {
      setVerificationSaving(false);
    }
  }

  if (loading) return <LoadingState />;
  if (error) return <ErrorState message={error} onRetry={loadBaseData} />;

  return (
    <div className="min-h-screen px-5 py-8 sm:px-8 lg:px-10">
      <header className="mb-8 flex flex-col justify-between gap-5 sm:flex-row sm:items-center">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.24em] text-cyber-cyan">
            Security operations
          </p>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight text-white">
            Remediation Workflow
          </h1>
          <p className="mt-2 text-sm text-cyber-muted">
            Track corrective actions and verify whether security findings are resolved.
          </p>
        </div>
        <button
          type="button"
          onClick={() => { resetCreateForm(); setShowCreate(true); }}
          disabled={!selectedFinding}
          className="rounded-xl bg-cyber-cyan px-5 py-3 text-sm font-semibold text-slate-950 transition hover:bg-cyan-200 disabled:cursor-not-allowed disabled:opacity-40"
        >
          + Add remediation
        </button>
      </header>

      <section className="mb-6 rounded-2xl border border-cyber-border bg-cyber-panel p-5">
        <label className="mb-2 block text-sm font-medium text-slate-300" htmlFor="finding-select">
          Select finding
        </label>
        <select
          id="finding-select"
          className={inputClass}
          value={selectedFindingId}
          onChange={(event) => setSelectedFindingId(event.target.value)}
        >
          {findings.length === 0 && <option value="">No findings available</option>}
          {findings.map((finding) => {
            const vulnerability = vulnerabilityMap.get(finding.vulnerability_id);
            const asset = assetMap.get(finding.asset_id);
            return (
              <option key={finding.id} value={finding.id}>
                Finding #{finding.id} · {vulnerability?.cve_id ?? "Unknown CVE"} · {asset?.name ?? `Asset #${finding.asset_id}`}
              </option>
            );
          })}
        </select>

        {selectedFinding && (
          <div className="mt-4 grid gap-3 text-sm sm:grid-cols-3">
            <div>
              <p className="text-xs text-cyber-muted">Asset</p>
              <p className="mt-1 font-medium text-white">
                {assetMap.get(selectedFinding.asset_id)?.name ?? `Asset #${selectedFinding.asset_id}`}
              </p>
            </div>
            <div>
              <p className="text-xs text-cyber-muted">Vulnerability</p>
              <p className="mt-1 font-medium text-white">
                {vulnerabilityMap.get(selectedFinding.vulnerability_id)?.cve_id ?? `Vulnerability #${selectedFinding.vulnerability_id}`}
              </p>
            </div>
            <div>
              <p className="text-xs text-cyber-muted">Finding status</p>
              <p className="mt-1 font-medium text-white">{selectedFinding.status.replaceAll("_", " ")}</p>
            </div>
          </div>
        )}
      </section>

      {!selectedFinding ? (
        <div className="rounded-2xl border border-dashed border-cyber-border p-10 text-center">
          <p className="text-lg font-medium text-white">No findings available</p>
          <p className="mt-2 text-sm text-cyber-muted">Create or detect a finding before starting a remediation workflow.</p>
        </div>
      ) : (
        <>
          <section className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {[
              { label: "Total actions", value: summaryCounts.total },
              { label: "Planned", value: summaryCounts.planned },
              { label: "In progress", value: summaryCounts.inProgress },
              { label: "Completed", value: summaryCounts.completed },
            ].map((item) => (
              <div key={item.label} className="rounded-2xl border border-cyber-border bg-cyber-panel p-5">
                <p className="text-sm text-cyber-muted">{item.label}</p>
                <p className="mt-3 text-3xl font-semibold text-white">{item.value}</p>
              </div>
            ))}
          </section>

          {actionError && (
            <div role="alert" className="mb-5 rounded-xl border border-rose-400/30 bg-rose-400/10 px-4 py-3 text-sm text-rose-200">
              {actionError}
            </div>
          )}

          <section className="mb-8 rounded-2xl border border-cyber-border bg-cyber-panel p-5 sm:p-6">
            <div className="mb-5 flex items-center justify-between gap-3">
              <div>
                <h2 className="text-lg font-semibold text-white">Remediation actions</h2>
                <p className="mt-1 text-xs text-cyber-muted">Corrective actions recorded for this finding.</p>
              </div>
              <span className="text-xs text-cyber-muted">{remediations.length} records</span>
            </div>

            {detailLoading ? (
              <LoadingState />
            ) : remediations.length === 0 ? (
              <div className="rounded-xl border border-dashed border-cyber-border px-5 py-10 text-center">
                <p className="font-medium text-white">No remediation actions yet</p>
                <p className="mt-1 text-sm text-cyber-muted">Add an action to start tracking the resolution.</p>
              </div>
            ) : (
              <div className="space-y-4">
                {remediations.map((item) => (
                  <article key={item.id} className="rounded-xl border border-cyber-border bg-cyber-canvas/60 p-4">
                    <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-start">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="font-semibold text-white">{item.action_type.replaceAll("_", " ")}</h3>
                          <StatusBadge status={item.status} />
                          <span className="rounded-full border border-cyber-border px-2.5 py-1 text-xs text-cyber-muted">
                            {item.action_source.replaceAll("_", " ")}
                          </span>
                        </div>
                        <p className="mt-2 text-sm text-slate-300">{item.summary}</p>
                      </div>
                      <button
                        type="button"
                        onClick={() => { setEditingId(editingId === item.id ? null : item.id); setEditStatus(item.status); }}
                        className="shrink-0 rounded-lg border border-cyber-border px-3 py-2 text-xs text-slate-300 hover:border-cyber-cyan hover:text-cyan-200"
                      >
                        Update status
                      </button>
                    </div>

                    {editingId === item.id && (
                      <div className="mt-4 flex flex-col gap-2 border-t border-cyber-border pt-4 sm:flex-row">
                        <select className={inputClass} value={editStatus} onChange={(event) => setEditStatus(event.target.value as RemediationStatus)}>
                          <option value="planned">Planned</option>
                          <option value="in_progress">In progress</option>
                          <option value="completed">Completed</option>
                          <option value="failed">Failed</option>
                        </select>
                        <button
                          type="button"
                          disabled={updatingId === item.id}
                          onClick={() => void saveStatus(item)}
                          className="rounded-xl bg-cyber-cyan px-4 py-2 text-sm font-semibold text-slate-950 disabled:opacity-50"
                        >
                          {updatingId === item.id ? "Saving..." : "Save"}
                        </button>
                        <button type="button" onClick={() => setEditingId(null)} className="rounded-xl border border-cyber-border px-4 py-2 text-sm text-slate-300">
                          Cancel
                        </button>
                      </div>
                    )}

                    {item.steps_taken && <p className="mt-3 whitespace-pre-wrap text-sm text-slate-400">{item.steps_taken}</p>}
                    <div className="mt-4 flex flex-wrap gap-x-5 gap-y-2 text-xs text-cyber-muted">
                      <span>Performed by: {item.performed_by || "Not specified"}</span>
                      <span>Created: {formatDate(item.created_at)}</span>
                      <span>Completed: {formatDate(item.completed_at)}</span>
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>

          <section className="mb-8 rounded-2xl border border-cyber-border bg-cyber-panel p-5 sm:p-6">
            <div className="mb-5">
              <h2 className="text-lg font-semibold text-white">Verify remediation</h2>
              <p className="mt-1 text-xs text-cyber-muted">Record a rescan, version check, or manual review result.</p>
            </div>

            <form onSubmit={handleVerification} className="grid gap-4 md:grid-cols-2">
              <div>
                <label className="mb-2 block text-sm text-slate-300">Verification method</label>
                <select className={inputClass} value={verificationMethod} onChange={(event) => setVerificationMethod(event.target.value as VerificationMethod)}>
                  <option value="rescan">Rescan</option>
                  <option value="version_check">Version check</option>
                  <option value="manual_review">Manual review</option>
                </select>
              </div>
              <div>
                <label className="mb-2 block text-sm text-slate-300">Related remediation</label>
                <select className={inputClass} value={verificationRemediationId} onChange={(event) => setVerificationRemediationId(event.target.value)}>
                  <option value="">Finding-level verification</option>
                  {remediations.map((item) => (
                    <option key={item.id} value={item.id}>#{item.id} · {item.action_type}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-2 block text-sm text-slate-300">Verified by</label>
                <input className={inputClass} value={verifiedBy} onChange={(event) => setVerifiedBy(event.target.value)} placeholder="Analyst name (optional)" />
              </div>
              <div>
                <label className="mb-2 block text-sm text-slate-300">Verification outcome</label>
                <select
                  className={inputClass}
                  value={verificationOutcome}
                  onChange={(event) => setVerificationOutcome(event.target.value as VerificationOutcome)}
                >
                  <option value="VERIFIED_FIXED">Verified fixed</option>
                  <option value="STILL_AFFECTED">Still affected</option>
                  <option value="UNABLE_TO_VERIFY">Unable to verify</option>
                  <option value="NEEDS_REVIEW">Needs review</option>
                </select>
              </div>
              <div className="md:col-span-2">
                <label className="mb-2 block text-sm text-slate-300">Verification notes</label>
                <textarea className={inputClass} rows={3} value={verificationNotes} onChange={(event) => setVerificationNotes(event.target.value)} placeholder="Describe the verification evidence or result..." />
              </div>
              {verificationError && <p role="alert" className="text-sm text-rose-300 md:col-span-2">{verificationError}</p>}
              <div className="md:col-span-2">
                <button type="submit" disabled={verificationSaving} className="rounded-xl bg-cyber-cyan px-5 py-3 text-sm font-semibold text-slate-950 disabled:opacity-50">
                  {verificationSaving ? "Saving..." : "Record verification"}
                </button>
              </div>
            </form>
          </section>

          <section className="rounded-2xl border border-cyber-border bg-cyber-panel p-5 sm:p-6">
            <div className="mb-5">
              <h2 className="text-lg font-semibold text-white">Verification history</h2>
              <p className="mt-1 text-xs text-cyber-muted">Previously recorded verification results for this finding.</p>
            </div>
            {verifications.length === 0 ? (
              <p className="rounded-xl border border-dashed border-cyber-border px-5 py-8 text-center text-sm text-cyber-muted">
                No verification records yet.
              </p>
            ) : (
              <div className="space-y-3">
                {verifications.map((item) => (
                  <article key={item.id} className="flex flex-col justify-between gap-3 rounded-xl border border-cyber-border bg-cyber-canvas/60 p-4 sm:flex-row sm:items-center">
                    <div>
                      <p className="font-medium text-white">{item.verification_method.replaceAll("_", " ")}</p>
                      <p className="mt-1 text-xs text-cyber-muted">
                        {item.remediation_id ? `Remediation #${item.remediation_id}` : "Finding-level"} · {item.verified_by || "Unknown analyst"}
                      </p>
                      {item.notes && <p className="mt-2 text-sm text-slate-400">{item.notes}</p>}
                      <p className="mt-2 text-xs text-cyber-muted">{formatDate(item.verified_at)}</p>
                    </div>
                    <span className={`inline-flex rounded-full border px-3 py-1.5 text-xs font-medium ${
                      item.outcome === "VERIFIED_FIXED"
                        ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-200"
                        : item.outcome === "STILL_AFFECTED"
                          ? "border-rose-400/30 bg-rose-400/10 text-rose-200"
                          : item.outcome === "UNABLE_TO_VERIFY"
                            ? "border-slate-400/30 bg-slate-400/10 text-slate-300"
                            : "border-amber-400/30 bg-amber-400/10 text-amber-200"
                    }`}>
                      {item.outcome.replaceAll("_", " ")}
                    </span>
                  </article>
                ))}
              </div>
            )}
          </section>
        </>
      )}

      {showCreate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/70 p-4">
          <form onSubmit={handleCreate} className="my-8 w-full max-w-2xl rounded-2xl border border-cyber-border bg-cyber-panel p-6 shadow-2xl">
            <div className="mb-5 flex items-center justify-between">
              <div>
                <h2 className="text-xl font-semibold text-white">New remediation action</h2>
                <p className="mt-1 text-xs text-cyber-muted">Record a corrective action for Finding #{selectedFindingId}.</p>
              </div>
              <button type="button" onClick={() => setShowCreate(false)} className="rounded-lg px-3 py-2 text-slate-400 hover:bg-white/5 hover:text-white">✕</button>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-2 block text-sm text-slate-300">Action type</label>
                <input required maxLength={100} className={inputClass} value={actionType} onChange={(event) => setActionType(event.target.value)} placeholder="patch, config_change..." />
              </div>
              <div>
                <label className="mb-2 block text-sm text-slate-300">Action source</label>
                <select className={inputClass} value={actionSource} onChange={(event) => setActionSource(event.target.value as "recommended" | "user_reported")}>
                  <option value="recommended">Recommended</option>
                  <option value="user_reported">User reported</option>
                </select>
              </div>
              <div className="sm:col-span-2">
                <label className="mb-2 block text-sm text-slate-300">Summary</label>
                <textarea required maxLength={500} rows={3} className={inputClass} value={summary} onChange={(event) => setSummary(event.target.value)} placeholder="Describe the corrective action..." />
              </div>
              <div className="sm:col-span-2">
                <label className="mb-2 block text-sm text-slate-300">Steps taken</label>
                <textarea rows={3} className={inputClass} value={stepsTaken} onChange={(event) => setStepsTaken(event.target.value)} placeholder="Implementation details (optional)..." />
              </div>
              <div>
                <label className="mb-2 block text-sm text-slate-300">Performed by</label>
                <input maxLength={255} className={inputClass} value={performedBy} onChange={(event) => setPerformedBy(event.target.value)} placeholder="Analyst or team" />
              </div>
              <div>
                <label className="mb-2 block text-sm text-slate-300">Initial status</label>
                <select className={inputClass} value={initialStatus} onChange={(event) => setInitialStatus(event.target.value as RemediationStatus)}>
                  <option value="planned">Planned</option>
                  <option value="in_progress">In progress</option>
                  <option value="completed">Completed</option>
                  <option value="failed">Failed</option>
                </select>
              </div>
            </div>

            {formError && <p role="alert" className="mt-4 text-sm text-rose-300">{formError}</p>}
            <div className="mt-6 flex justify-end gap-3">
              <button type="button" onClick={() => setShowCreate(false)} className="rounded-xl border border-cyber-border px-4 py-2.5 text-sm text-slate-300">Cancel</button>
              <button type="submit" disabled={saving} className="rounded-xl bg-cyber-cyan px-5 py-2.5 text-sm font-semibold text-slate-950 disabled:opacity-50">
                {saving ? "Creating..." : "Create remediation"}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

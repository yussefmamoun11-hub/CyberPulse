import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useAuth } from "../../app/providers/AuthProvider";
import { apiRequest } from "../../lib/api";
import "./WorkspacePage.css";

type Row = Record<string, any>;
type Section =
  | "assets" | "software" | "vulnerabilities" | "findings" | "evidence"
  | "threat-intelligence" | "alerts" | "jobs" | "remediations"
  | "verification" | "reports" | "settings" | "search";
type Option = { value: string; label: string };
type Field = {
  name: string;
  label: string;
  type?: "text" | "number" | "textarea" | "select";
  required?: boolean;
  placeholder?: string;
  options?: Option[];
};

const SECTION_META: Record<Section, { title: string; subtitle: string; endpoint?: string }> = {
  assets: { title: "Asset Management", subtitle: "Register and maintain the assets owned by your account.", endpoint: "/api/v1/assets" },
  software: { title: "Software Inventory", subtitle: "Track software technologies and installed versions across your assets.", endpoint: "/api/v1/software-versions" },
  vulnerabilities: { title: "Vulnerability Management", subtitle: "Review vulnerability records and CVE intelligence stored in CyberPulse.", endpoint: "/api/v1/vulnerabilities" },
  findings: { title: "Security Findings", subtitle: "Review asset-scoped vulnerability findings and applicability decisions.", endpoint: "/api/v1/findings" },
  evidence: { title: "Evidence Center", subtitle: "Inspect and attach evidence to a specific security finding." },
  "threat-intelligence": { title: "Threat Intelligence", subtitle: "Review provider synchronization status and request intelligence updates." },
  alerts: { title: "Security Alerts", subtitle: "Review security events and acknowledge alerts that have been handled.", endpoint: "/api/v1/alerts" },
  jobs: { title: "Monitoring & Background Jobs", subtitle: "Monitor background tasks and run supported catalog maintenance jobs.", endpoint: "/api/v1/background-jobs" },
  remediations: { title: "Remediation Center", subtitle: "Record remediation actions and update their operational status." },
  verification: { title: "Verification Center", subtitle: "Identify completed remediation actions that still need verification evidence." },
  reports: { title: "Reports", subtitle: "Export a snapshot of real CyberPulse records for analysis or handoff." },
  settings: { title: "Settings", subtitle: "Manage your CyberPulse account profile and password." },
  search: { title: "Search CyberPulse", subtitle: "Search across assets, software, vulnerabilities, findings and alerts." },
};

const DEFAULT_FORM: Record<string, string> = {
  environment: "production",
  criticality: "medium",
  severity: "medium",
  status: "open",
  applicability_status: "unknown",
  confidence_score: "0",
  action_source: "recommended",
  remediation_status: "planned",
};

function toRows(value: unknown): Row[] {
  return Array.isArray(value) ? value.filter((item) => item && typeof item === "object") as Row[] : [];
}

function displayValue(value: unknown): string {
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function errorText(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  return "The request failed. Check the API connection and try again.";
}

function downloadFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

function makeCsv(rows: Row[]) {
  if (!rows.length) return "";
  const headers = Array.from(new Set(rows.flatMap((row) => Object.keys(row))));
  const cell = (value: unknown) => `"${displayValue(value).replaceAll('"', '""')}"`;
  return [headers.map(cell).join(","), ...rows.map((row) => headers.map((key) => cell(row[key])).join(","))].join("\r\n");
}

export function WorkspacePage({ section }: { section: Section }) {
  const { token, user } = useAuth();
  const [searchParams] = useSearchParams();
  const query = searchParams.get("q")?.trim() ?? "";
  const [records, setRecords] = useState<Row[]>([]);
  const [assets, setAssets] = useState<Row[]>([]);
  const [technologies, setTechnologies] = useState<Row[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<Row[]>([]);
  const [findings, setFindings] = useState<Row[]>([]);
  const [reportData, setReportData] = useState<Row>({});
  const [profile, setProfile] = useState({ full_name: user?.full_name ?? "", email: user?.email ?? "" });
  const [technologyOpen, setTechnologyOpen] = useState(false);
  const [technologyForm, setTechnologyForm] = useState({ name: "", vendor: "", category: "", cpe_prefix: "" });
  const [passwordForm, setPasswordForm] = useState({ current_password: "", new_password: "" });
  const [form, setForm] = useState<Record<string, string>>(DEFAULT_FORM);
  const [osvQueryJson, setOsvQueryJson] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [formOpen, setFormOpen] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const meta = SECTION_META[section];

  const loadData = useCallback(async () => {
    if (!token) {
      setError("Your session is unavailable. Please sign in again.");
      setLoading(false);
      return;
    }
    setLoading(true);
    setError("");
    try {
      let rows: Row[] = [];
      if (section === "assets") {
        rows = toRows(await apiRequest("/api/v1/assets", {}, token));
      } else if (section === "software") {
        const [versions, assetRows, techRows] = await Promise.all([
          apiRequest<unknown>("/api/v1/software-versions", {}, token),
          apiRequest<unknown>("/api/v1/assets", {}, token),
          apiRequest<unknown>("/api/v1/technologies", {}, token),
        ]);
        setAssets(toRows(assetRows));
        setTechnologies(toRows(techRows));
        const assetMap = new Map<string, string>(toRows(assetRows).map((item): [string, string] => [String(item.id), String(item.name ?? "Unknown asset")]));
        const techMap = new Map<string, string>(toRows(techRows).map((item): [string, string] => [String(item.id), String(item.name ?? "Unknown technology")]));
        rows = toRows(versions).map((item) => ({ ...item, asset_name: assetMap.get(String(item.asset_id)) ?? "Unknown asset", technology_name: techMap.get(String(item.technology_id)) ?? "Unknown technology" }));
      } else if (section === "vulnerabilities") {
        rows = toRows(await apiRequest("/api/v1/vulnerabilities", {}, token));
      } else if (section === "findings") {
        const [items, assetRows, vulnRows] = await Promise.all([
          apiRequest<unknown>("/api/v1/findings", {}, token),
          apiRequest<unknown>("/api/v1/assets", {}, token),
          apiRequest<unknown>("/api/v1/vulnerabilities", {}, token),
        ]);
        setAssets(toRows(assetRows));
        setVulnerabilities(toRows(vulnRows));
        const assetMap = new Map<string, string>(toRows(assetRows).map((item): [string, string] => [String(item.id), String(item.name ?? "Unknown asset")]));
        const vulnMap = new Map<string, string>(toRows(vulnRows).map((item): [string, string] => [String(item.id), String(item.cve_id ?? "Unknown CVE")]));
        rows = toRows(items).map((item) => ({ ...item, asset_name: assetMap.get(String(item.asset_id)) ?? "Unknown asset", cve_id: vulnMap.get(String(item.vulnerability_id)) ?? "Unknown CVE" }));
        setFindings(rows);
      } else if (section === "evidence") {
        const findingRows = toRows(await apiRequest("/api/v1/findings", {}, token));
        setFindings(findingRows);
        const result = await Promise.all(findingRows.slice(0, 100).map(async (finding) => {
          try {
            const evidence = toRows(await apiRequest(`/api/v1/findings/${finding.id}/evidence`, {}, token));
            return evidence.map((entry) => ({ ...entry, finding_cve: finding.vulnerability_id, parent_finding_id: finding.id }));
          } catch {
            return [];
          }
        }));
        rows = result.flat();
      } else if (section === "alerts") {
        rows = toRows(await apiRequest("/api/v1/alerts", {}, token));
      } else if (section === "jobs") {
        rows = toRows(await apiRequest("/api/v1/background-jobs?limit=100", {}, token));
      } else if (section === "threat-intelligence") {
        const [statusRows, jobs] = await Promise.all([
          apiRequest<unknown>("/api/v1/dashboard/threat-intelligence-status", {}, token),
          apiRequest<unknown>("/api/v1/background-jobs?limit=30", {}, token),
        ]);
        rows = toRows(statusRows);
        setReportData({ recentJobs: toRows(jobs) });
      } else if (section === "remediations" || section === "verification") {
        const findingRows = toRows(await apiRequest("/api/v1/findings", {}, token));
        setFindings(findingRows);
        const results = await Promise.all(findingRows.slice(0, 100).map(async (finding) => {
          try {
            const remediationRows = toRows(await apiRequest(`/api/v1/findings/${finding.id}/remediations`, {}, token));
            return remediationRows.map((item) => ({ ...item, parent_finding_id: finding.id, finding_status: finding.status }));
          } catch {
            return [];
          }
        }));
        rows = results.flat();
        if (section === "verification") rows = rows.filter((item) => item.status === "completed");
      } else if (section === "settings") {
        const current = await apiRequest<Row>("/api/v1/auth/me", {}, token);
        setProfile({ full_name: current.full_name ?? "", email: current.email ?? "" });
        rows = [current];
      } else if (section === "reports") {
        const [overview, assetRows, findingRows, alertRows, jobRows] = await Promise.all([
          apiRequest<Row>("/api/v1/dashboard/overview", {}, token),
          apiRequest<unknown>("/api/v1/assets", {}, token),
          apiRequest<unknown>("/api/v1/findings", {}, token),
          apiRequest<unknown>("/api/v1/alerts", {}, token),
          apiRequest<unknown>("/api/v1/background-jobs?limit=100", {}, token),
        ]);
        const assetsList = toRows(assetRows);
        const findingsList = toRows(findingRows);
        const alertsList = toRows(alertRows);
        const jobsList = toRows(jobRows);
        setReportData({ overview, assets: assetsList, findings: findingsList, alerts: alertsList, jobs: jobsList });
        rows = [
          { report_section: "Assets", records: assetsList.length },
          { report_section: "Security findings", records: findingsList.length },
          { report_section: "Security alerts", records: alertsList.length },
          { report_section: "Background jobs", records: jobsList.length },
        ];
      } else if (section === "search") {
        const [assetRows, softwareRows, vulnRows, findingRows, alertRows] = await Promise.all([
          apiRequest<unknown>("/api/v1/assets", {}, token),
          apiRequest<unknown>("/api/v1/software-versions", {}, token),
          apiRequest<unknown>("/api/v1/vulnerabilities", {}, token),
          apiRequest<unknown>("/api/v1/findings", {}, token),
          apiRequest<unknown>("/api/v1/alerts", {}, token),
        ]);
        rows = [
          ...toRows(assetRows).map((item) => ({ ...item, record_type: "Asset" })),
          ...toRows(softwareRows).map((item) => ({ ...item, record_type: "Software version" })),
          ...toRows(vulnRows).map((item) => ({ ...item, record_type: "Vulnerability" })),
          ...toRows(findingRows).map((item) => ({ ...item, record_type: "Finding" })),
          ...toRows(alertRows).map((item) => ({ ...item, record_type: "Alert" })),
        ];
        const normalized = query.toLowerCase();
        rows = normalized ? rows.filter((item) => JSON.stringify(item).toLowerCase().includes(normalized)) : [];
      }
      setRecords(rows);
    } catch (caught) {
      setError(errorText(caught));
      setRecords([]);
    } finally {
      setLoading(false);
    }
  }, [token, section, query]);

  useEffect(() => { void loadData(); }, [loadData]);

  const fields: Field[] = useMemo(() => {
    const optionList = (items: Row[], value: string, label: string): Option[] => items.map((item) => ({ value: String(item[value]), label: `${item[label] ?? item[value]} (#${item[value]})` }));
    switch (section) {
      case "assets": return [
        { name: "name", label: "Asset name", required: true },
        { name: "asset_type", label: "Asset type", required: true, placeholder: "server, workstation, cloud..." },
        { name: "hostname", label: "Hostname" },
        { name: "ip_address", label: "IP address" },
        { name: "environment", label: "Environment", type: "select", options: ["production", "staging", "development", "testing"].map((value) => ({ value, label: value })) },
        { name: "criticality", label: "Criticality", type: "select", options: ["low", "medium", "high", "critical"].map((value) => ({ value, label: value })) },
        { name: "description", label: "Description", type: "textarea" },
      ];
      case "software": return [
        { name: "asset_id", label: "Asset", type: "select", required: true, options: optionList(assets, "id", "name") },
        { name: "technology_id", label: "Technology", type: "select", required: true, options: optionList(technologies, "id", "name") },
        { name: "version", label: "Installed version", required: true },
        { name: "cpe", label: "CPE (optional)" },
        { name: "install_path", label: "Install path (optional)" },
      ];
      case "vulnerabilities": return [
        { name: "cve_id", label: "CVE ID", required: true, placeholder: "CVE-2026-12345" },
        { name: "title", label: "Title", required: true },
        { name: "description", label: "Description", type: "textarea", required: true },
        { name: "severity", label: "Severity", type: "select", options: ["critical", "high", "medium", "low"].map((value) => ({ value, label: value })) },
        { name: "cvss_score", label: "CVSS score (0–10)", type: "number" },
      ];
      case "findings": return [
        { name: "asset_id", label: "Asset", type: "select", required: true, options: optionList(assets, "id", "name") },
        { name: "vulnerability_id", label: "Vulnerability", type: "select", required: true, options: optionList(vulnerabilities, "id", "cve_id") },
        { name: "software_version_id", label: "Software version ID (optional)", type: "number" },
        { name: "applicability_status", label: "Applicability", type: "select", options: ["unknown", "affected", "not_affected", "needs_review"].map((value) => ({ value, label: value.replaceAll("_", " ") })) },
        { name: "confidence_score", label: "Confidence (0–1)", type: "number" },
        { name: "applicability_reason", label: "Applicability reason", type: "textarea" },
      ];
      case "evidence": return [
        { name: "finding_id", label: "Finding", type: "select", required: true, options: findings.map((item) => ({ value: String(item.id), label: `Finding #${item.id} — ${item.cve_id ?? "CVE"}` })) },
        { name: "evidence_type", label: "Evidence type", required: true, placeholder: "scan_result, package_manifest..." },
        { name: "source_tool", label: "Source tool (optional)" },
        { name: "raw_data", label: "Evidence content", type: "textarea", required: true },
      ];
      case "alerts": return [
        { name: "asset_id", label: "Asset ID (optional)", type: "number" },
        { name: "finding_id", label: "Finding ID (optional)", type: "number" },
        { name: "severity", label: "Severity", type: "select", options: ["critical", "high", "medium", "low", "info"].map((value) => ({ value, label: value })) },
        { name: "title", label: "Alert title", required: true },
        { name: "message", label: "Message", type: "textarea", required: true },
      ];
      case "remediations": return [
        { name: "finding_id", label: "Finding", type: "select", required: true, options: findings.map((item) => ({ value: String(item.id), label: `Finding #${item.id} — ${item.cve_id ?? "Vulnerability"}` })) },
        { name: "action_type", label: "Action type", required: true, placeholder: "upgrade_package, patch, configuration_change..." },
        { name: "action_source", label: "Action source", type: "select", options: ["recommended", "user_reported"].map((value) => ({ value, label: value.replaceAll("_", " ") })) },
        { name: "summary", label: "Summary", type: "textarea", required: true },
        { name: "steps_taken", label: "Steps taken", type: "textarea" },
        { name: "remediation_status", label: "Status", type: "select", options: ["planned", "in_progress", "completed", "failed"].map((value) => ({ value, label: value.replaceAll("_", " ") })) },
        { name: "performed_by", label: "Performed by" },
      ];
      default: return [];
    }
  }, [section, assets, technologies, vulnerabilities, findings]);

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!token) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      let path = "";
      let payload: Row = {};
      if (section === "assets") {
        path = "/api/v1/assets";
        payload = { name: form.name, asset_type: form.asset_type, environment: form.environment || "production", criticality: form.criticality || "medium", hostname: form.hostname || null, ip_address: form.ip_address || null, description: form.description || null };
      } else if (section === "software") {
        path = "/api/v1/software-versions";
        payload = { asset_id: Number(form.asset_id), technology_id: Number(form.technology_id), version: form.version, cpe: form.cpe || null, install_path: form.install_path || null };
      } else if (section === "vulnerabilities") {
        path = "/api/v1/vulnerabilities";
        payload = { cve_id: form.cve_id, title: form.title, description: form.description, severity: form.severity || "medium", cvss_score: form.cvss_score ? Number(form.cvss_score) : null };
      } else if (section === "findings") {
        path = "/api/v1/findings";
        payload = { asset_id: Number(form.asset_id), vulnerability_id: Number(form.vulnerability_id), status: "open", applicability_status: form.applicability_status || "unknown", confidence_score: Number(form.confidence_score || 0), applicability_reason: form.applicability_reason || null, ...(form.software_version_id ? { software_version_id: Number(form.software_version_id) } : {}) };
      } else if (section === "evidence") {
        const findingId = Number(form.finding_id);
        path = `/api/v1/findings/${findingId}/evidence`;
        payload = { finding_id: findingId, evidence_type: form.evidence_type, source_tool: form.source_tool || null, raw_data: form.raw_data };
      } else if (section === "alerts") {
        path = "/api/v1/alerts";
        payload = { asset_id: form.asset_id ? Number(form.asset_id) : null, finding_id: form.finding_id ? Number(form.finding_id) : null, severity: form.severity || "medium", title: form.title, message: form.message };
      } else if (section === "remediations") {
        const findingId = Number(form.finding_id);
        path = `/api/v1/findings/${findingId}/remediations`;
        payload = { action_type: form.action_type, action_source: form.action_source || "recommended", summary: form.summary, steps_taken: form.steps_taken || null, status: form.remediation_status || "planned", performed_by: form.performed_by || null };
      }
      if (!path) return;
      await apiRequest(path, { method: "POST", body: JSON.stringify(payload) }, token);
      setNotice("Record created successfully.");
      setForm(DEFAULT_FORM);
      setFormOpen(false);
      await loadData();
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  async function createTechnology(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!token) return;
    setBusy(true); setError(""); setNotice("");
    try {
      await apiRequest("/api/v1/technologies", {
        method: "POST",
        body: JSON.stringify({
          name: technologyForm.name.trim(),
          vendor: technologyForm.vendor.trim() || null,
          category: technologyForm.category.trim(),
          cpe_prefix: technologyForm.cpe_prefix.trim() || null,
        }),
      }, token);
      setTechnologyForm({ name: "", vendor: "", category: "", cpe_prefix: "" });
      setTechnologyOpen(false);
      setNotice("Technology added to the inventory.");
      await loadData();
    } catch (caught) { setError(errorText(caught)); }
    finally { setBusy(false); }
  }

  async function deleteRecord(id: number, label: string) {
    if (!token) return;
    const endpoints: Partial<Record<Section, string>> = {
      assets: "/api/v1/assets",
      software: "/api/v1/software-versions",
      vulnerabilities: "/api/v1/vulnerabilities",
      findings: "/api/v1/findings",
    };
    const endpoint = endpoints[section];
    if (!endpoint) return;
    if (!window.confirm(`Delete ${label} #${id}? This action cannot be undone.`)) return;

    setBusy(true);
    setError("");
    setNotice("");
    try {
      await apiRequest(`${endpoint}/${id}`, { method: "DELETE" }, token);
      setNotice(`${label} #${id} deleted successfully.`);
      await loadData();
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setBusy(false);
    }
  }

  async function acknowledgeAlert(id: number) {
    if (!token) return;
    setBusy(true);
    setError("");
    try {
      await apiRequest(`/api/v1/alerts/${id}/acknowledge`, { method: "PATCH" }, token);
      setNotice(`Alert #${id} acknowledged.`);
      await loadData();
    } catch (caught) { setError(errorText(caught)); }
    finally { setBusy(false); }
  }

  async function updateRemediation(id: number, status: string) {
    if (!token) return;
    setBusy(true);
    setError("");
    try {
      await apiRequest(`/api/v1/remediations/${id}`, { method: "PATCH", body: JSON.stringify({ status }) }, token);
      setNotice(`Remediation #${id} updated to ${status.replaceAll("_", " ")}.`);
      await loadData();
    } catch (caught) { setError(errorText(caught)); }
    finally { setBusy(false); }
  }

  async function runJob(path: string, payload?: Row) {
    if (!token) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await apiRequest<Row>(path, { method: "POST", ...(payload ? { body: JSON.stringify(payload) } : {}) }, token);
      setNotice(`Job request accepted${result.job_id ? ` (ID: ${result.job_id})` : ""}. Check Monitoring & Background Jobs for its status.`);
      await loadData();
    } catch (caught) { setError(errorText(caught)); }
    finally { setBusy(false); }
  }

  async function saveProfile(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!token) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const updated = await apiRequest<Row>("/api/v1/users/me", { method: "PATCH", body: JSON.stringify(profile) }, token);
      setProfile({ full_name: updated.full_name ?? profile.full_name, email: updated.email ?? profile.email });
      setNotice("Profile updated successfully.");
    } catch (caught) { setError(errorText(caught)); }
    finally { setBusy(false); }
  }

  async function savePassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!token) return;
    if (passwordForm.new_password.length < 8) { setError("New password must contain at least 8 characters."); return; }
    setBusy(true); setError(""); setNotice("");
    try {
      await apiRequest("/api/v1/users/me/password", { method: "PATCH", body: JSON.stringify(passwordForm) }, token);
      setPasswordForm({ current_password: "", new_password: "" });
      setNotice("Password updated successfully.");
    } catch (caught) { setError(errorText(caught)); }
    finally { setBusy(false); }
  }

  function exportReport(format: "json" | "csv") {
    const payload = { generated_at: new Date().toISOString(), account: user?.email ?? null, overview: reportData.overview, assets: reportData.assets ?? [], findings: reportData.findings ?? [], alerts: reportData.alerts ?? [], background_jobs: reportData.jobs ?? [] };
    if (format === "json") downloadFile(`cyberpulse-report-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(payload, null, 2), "application/json");
    else {
      const allRows = [
        ...((payload.assets as Row[]).map((item) => ({ record_type: "asset", ...item }))),
        ...((payload.findings as Row[]).map((item) => ({ record_type: "finding", ...item }))),
        ...((payload.alerts as Row[]).map((item) => ({ record_type: "alert", ...item }))),
        ...((payload.background_jobs as Row[]).map((item) => ({ record_type: "background_job", ...item }))),
      ];
      downloadFile(`cyberpulse-report-${new Date().toISOString().slice(0, 10)}.csv`, makeCsv(allRows), "text/csv;charset=utf-8");
    }
  }

  const columnKeys: Record<Section, string[]> = {
    assets: ["id", "name", "asset_type", "hostname", "ip_address", "environment", "criticality", "created_at"],
    software: ["id", "asset_name", "technology_name", "version", "cpe", "install_path", "detected_at"],
    vulnerabilities: ["id", "cve_id", "title", "severity", "cvss_score", "published_at"],
    findings: ["id", "asset_name", "cve_id", "status", "applicability_status", "confidence_score", "updated_at"],
    evidence: ["id", "parent_finding_id", "evidence_type", "source_tool", "raw_data", "collected_at"],
    "threat-intelligence": ["provider", "status", "records_processed", "last_successful_sync", "last_attempt", "latest_error"],
    alerts: ["id", "severity", "title", "message", "is_acknowledged", "created_at"],
    jobs: ["job_id", "provider", "status", "processed_records", "failed_records", "error_summary", "created_at"],
    remediations: ["id", "parent_finding_id", "action_type", "summary", "status", "performed_by", "created_at"],
    verification: ["id", "parent_finding_id", "action_type", "summary", "status", "completed_at"],
    reports: ["report_section", "records"],
    settings: ["id", "full_name", "email", "role", "is_active", "created_at"],
    search: ["record_type", "id", "name", "cve_id", "title", "hostname", "severity", "status", "version"],
  };

  const columnLabels: Record<string, string> = {
    id: "ID", job_id: "Job ID", parent_finding_id: "Finding ID", asset_name: "Asset", technology_name: "Technology",
    asset_type: "Type", ip_address: "IP address", environment: "Environment", criticality: "Criticality",
    cve_id: "CVE", cvss_score: "CVSS", applicability_status: "Applicability", confidence_score: "Confidence",
    evidence_type: "Evidence type", source_tool: "Source tool", raw_data: "Evidence", collected_at: "Collected",
    records_processed: "Records processed", failed_records: "Failed records", error_summary: "Latest error",
    last_successful_sync: "Last successful sync", last_attempt: "Last attempt", is_acknowledged: "Acknowledged",
    action_type: "Action", performed_by: "Performed by", completed_at: "Completed", report_section: "Report section",
    record_type: "Record type", created_at: "Created", updated_at: "Updated", published_at: "Published",
    detected_at: "Detected", install_path: "Install path", raw_data_placeholder: "Evidence",
  };

  const createEnabled = ["assets", "software", "vulnerabilities", "findings", "evidence", "alerts", "remediations"].includes(section);
  const deleteEnabled = ["assets", "software", "vulnerabilities", "findings"].includes(section);
  const hasRowActions = deleteEnabled || section === "alerts" || section === "remediations";
  const isOperationalActionPage = section === "jobs" || section === "threat-intelligence";

  return (
    <div className="cp-workspace">
      <div className="cp-workspace__heading">
        <div>
          <p className="cp-workspace__eyebrow">CyberPulse workspace</p>
          <h1>{meta.title}</h1>
          <p>{section === "search" && query ? `Search results for “${query}”. ` : ""}{meta.subtitle}</p>
        </div>
        <div className="cp-workspace__heading-actions">
          <button type="button" className="cp-workspace__button cp-workspace__button--ghost" onClick={() => void loadData()} disabled={loading || busy}>↻ Refresh</button>
          {createEnabled && <button type="button" className="cp-workspace__button" onClick={() => setFormOpen((value) => !value)}>{formOpen ? "Close form" : "+ New record"}</button>}
          {section === "software" && <button type="button" className="cp-workspace__button cp-workspace__button--ghost" onClick={() => setTechnologyOpen((value) => !value)}>{technologyOpen ? "Close technology form" : "+ Add technology"}</button>}
          {section === "reports" && <><button type="button" className="cp-workspace__button cp-workspace__button--ghost" onClick={() => exportReport("csv")}>Export CSV</button><button type="button" className="cp-workspace__button" onClick={() => exportReport("json")}>Export JSON</button></>}
        </div>
      </div>

      {error && <div className="cp-workspace__alert cp-workspace__alert--error" role="alert"><strong>Request failed</strong><span>{error}</span><button type="button" onClick={() => void loadData()}>Retry</button></div>}
      {notice && <div className="cp-workspace__alert cp-workspace__alert--success" role="status">{notice}<button type="button" onClick={() => setNotice("")}>Dismiss</button></div>}

      {technologyOpen && section === "software" && (
        <form className="cp-workspace__form" onSubmit={createTechnology}>
          <div className="cp-workspace__form-heading"><div><h2>Add technology catalog entry</h2><p>Create the technology first, then attach its installed version to an asset.</p></div></div>
          <div className="cp-workspace__form-grid">
            <label><span>Technology name *</span><input required value={technologyForm.name} onChange={(event) => setTechnologyForm((current) => ({ ...current, name: event.target.value }))} /></label>
            <label><span>Category *</span><input required value={technologyForm.category} placeholder="Operating system, web server, database..." onChange={(event) => setTechnologyForm((current) => ({ ...current, category: event.target.value }))} /></label>
            <label><span>Vendor</span><input value={technologyForm.vendor} onChange={(event) => setTechnologyForm((current) => ({ ...current, vendor: event.target.value }))} /></label>
            <label><span>CPE prefix</span><input value={technologyForm.cpe_prefix} placeholder="cpe:2.3:a:vendor:product" onChange={(event) => setTechnologyForm((current) => ({ ...current, cpe_prefix: event.target.value }))} /></label>
          </div>
          <div className="cp-workspace__form-actions"><button className="cp-workspace__button" type="submit" disabled={busy}>{busy ? "Saving…" : "Save technology"}</button><button className="cp-workspace__button cp-workspace__button--ghost" type="button" onClick={() => setTechnologyOpen(false)}>Cancel</button></div>
        </form>
      )}

      {formOpen && fields.length > 0 && (
        <form className="cp-workspace__form" onSubmit={handleCreate}>
          <div className="cp-workspace__form-heading"><div><h2>Create {meta.title.replace(/Management|Center/g, "record").toLowerCase()}</h2><p>Required fields are validated by the Backend API.</p></div></div>
          <div className="cp-workspace__form-grid">
            {fields.map((field) => (
              <label className={field.type === "textarea" ? "is-wide" : ""} key={field.name}>
                <span>{field.label}{field.required ? " *" : ""}</span>
                {field.type === "textarea" ? (
                  <textarea required={field.required} value={form[field.name] ?? ""} placeholder={field.placeholder} onChange={(event) => setForm((current) => ({ ...current, [field.name]: event.target.value }))} rows={3} />
                ) : field.type === "select" ? (
                  <select required={field.required} value={form[field.name] ?? ""} onChange={(event) => setForm((current) => ({ ...current, [field.name]: event.target.value }))}>
                    <option value="">Select {field.label.toLowerCase()}</option>
                    {(field.options ?? []).map((option) => <option value={option.value} key={option.value}>{option.label}</option>)}
                  </select>
                ) : (
                  <input type={field.type ?? "text"} required={field.required} min={field.type === "number" && field.name === "confidence_score" ? 0 : undefined} max={field.type === "number" && field.name === "confidence_score" ? 1 : undefined} step={field.type === "number" ? "any" : undefined} value={form[field.name] ?? ""} placeholder={field.placeholder} onChange={(event) => setForm((current) => ({ ...current, [field.name]: event.target.value }))} />
                )}
              </label>
            ))}
          </div>
          {((section === "software" && (!assets.length || !technologies.length)) || (section === "findings" && (!assets.length || !vulnerabilities.length)) || ((section === "evidence" || section === "remediations") && !findings.length)) && (
            <p className="cp-workspace__hint">You need existing related records first. Add the required asset, technology, vulnerability or finding, then return to this form.</p>
          )}
          <div className="cp-workspace__form-actions"><button className="cp-workspace__button" type="submit" disabled={busy}>{busy ? "Saving…" : "Save record"}</button><button className="cp-workspace__button cp-workspace__button--ghost" type="button" onClick={() => setFormOpen(false)}>Cancel</button></div>
        </form>
      )}

      {section === "settings" && (
        <div className="cp-workspace__settings-grid">
          <form className="cp-workspace__form" onSubmit={saveProfile}>
            <h2>Account profile</h2>
            <p>Update your display name and email address.</p>
            <label><span>Full name</span><input required minLength={2} value={profile.full_name} onChange={(event) => setProfile((current) => ({ ...current, full_name: event.target.value }))} /></label>
            <label><span>Email</span><input type="email" required value={profile.email} onChange={(event) => setProfile((current) => ({ ...current, email: event.target.value }))} /></label>
            <button className="cp-workspace__button" disabled={busy}>Save profile</button>
          </form>
          <form className="cp-workspace__form" onSubmit={savePassword}>
            <h2>Change password</h2>
            <p>Use your current password to authorize the change.</p>
            <label><span>Current password</span><input type="password" required minLength={8} autoComplete="current-password" value={passwordForm.current_password} onChange={(event) => setPasswordForm((current) => ({ ...current, current_password: event.target.value }))} /></label>
            <label><span>New password</span><input type="password" required minLength={8} autoComplete="new-password" value={passwordForm.new_password} onChange={(event) => setPasswordForm((current) => ({ ...current, new_password: event.target.value }))} /></label>
            <button className="cp-workspace__button" disabled={busy}>Update password</button>
          </form>
        </div>
      )}

      {isOperationalActionPage && (
        <section className="cp-workspace__panel">
          <div className="cp-workspace__panel-heading"><div><h2>Intelligence operations</h2><p>These actions enqueue real background jobs. A running Celery worker and Redis service are required.</p></div></div>
          <div className="cp-workspace__operation-buttons">
            <button type="button" className="cp-workspace__button" disabled={busy} onClick={() => void runJob("/api/v1/background-jobs/sync/nvd")}>Sync NVD</button>
            <button type="button" className="cp-workspace__button" disabled={busy} onClick={() => void runJob("/api/v1/background-jobs/sync/cisa-kev")}>Sync CISA KEV</button>
            <button type="button" className="cp-workspace__button" disabled={busy} onClick={() => void runJob("/api/v1/background-jobs/sync/github")}>Sync GitHub Advisories</button>
            <button type="button" className="cp-workspace__button cp-workspace__button--ghost" disabled={busy} onClick={() => void runJob("/api/v1/background-jobs/normalize")}>Normalize data</button>
            <button type="button" className="cp-workspace__button cp-workspace__button--ghost" disabled={busy} onClick={() => void runJob("/api/v1/background-jobs/deduplicate")}>Deduplicate</button>
          </div>
          <form className="cp-workspace__osv-form" onSubmit={(event) => { event.preventDefault(); try { const parsed = JSON.parse(osvQueryJson); if (!Array.isArray(parsed) || !parsed.length) throw new Error("OSV query must be a non-empty JSON array."); void runJob("/api/v1/background-jobs/sync/osv", { queries: parsed }); } catch (caught) { setError(errorText(caught)); } }}>
            <label><span>OSV package queries (JSON array)</span><textarea rows={2} value={osvQueryJson} onChange={(event) => setOsvQueryJson(event.target.value)} placeholder={'[{"package":{"name":"package-name","ecosystem":"PyPI"},"version":"1.2.3"}]'} /></label>
            <button type="submit" className="cp-workspace__button cp-workspace__button--ghost" disabled={busy || !osvQueryJson.trim()}>Run OSV sync</button>
          </form>
        </section>
      )}

      {section === "verification" && (
        <div className="cp-workspace__notice-panel">
          <strong>Verification API is not implemented in the current Backend contract.</strong>
          <p>The records below are remediations marked as completed. They are candidates for verification, not proof that a fix has been independently validated. Attach validation output in Evidence Center and do not treat completion as verified closure.</p>
          <Link to="/evidence" className="cp-workspace__inline-link">Open Evidence Center →</Link>
        </div>
      )}

      {section === "reports" && (
        <div className="cp-workspace__report-summary">
          <div><span>Total assets</span><strong>{displayValue(reportData.overview?.total_assets ?? 0)}</strong></div>
          <div><span>Security findings</span><strong>{displayValue(reportData.overview?.total_findings ?? 0)}</strong></div>
          <div><span>Affected findings</span><strong>{displayValue(reportData.overview?.affected_findings ?? 0)}</strong></div>
          <div><span>Open alerts</span><strong>{displayValue(reportData.overview?.open_alerts ?? 0)}</strong></div>
        </div>
      )}

      {section === "threat-intelligence" && Array.isArray(reportData.recentJobs) && reportData.recentJobs.length > 0 && (
        <div className="cp-workspace__hint">Recent background jobs: {reportData.recentJobs.length}. <Link to="/jobs" className="cp-workspace__inline-link">Open monitoring →</Link></div>
      )}

      {section === "search" && !query && <div className="cp-workspace__empty">Enter a term in the search bar above to search across your CyberPulse records.</div>}

      {section !== "settings" && (
        <section className="cp-workspace__panel">
          <div className="cp-workspace__panel-heading">
            <div><h2>{section === "search" ? "Matching records" : section === "verification" ? "Completed remediations awaiting validation" : section === "jobs" ? "Recent background jobs" : section === "threat-intelligence" ? "Provider synchronization status" : section === "reports" ? "Report data sources" : meta.title}</h2><p>{loading ? "Loading records…" : `${records.length.toLocaleString()} record${records.length === 1 ? "" : "s"} returned by the Backend`}</p></div>
            {section !== "reports" && <span className="cp-workspace__count">{records.length} records</span>}
          </div>
          {loading ? <div className="cp-workspace__empty">Loading live Backend records…</div> : records.length === 0 ? (
            <div className="cp-workspace__empty">
              <strong>{section === "search" ? "No matching records" : "No records available yet"}</strong>
              <p>{section === "assets" ? "Register your first asset to begin building your security inventory." : section === "software" ? "Add an asset and a technology before recording installed software versions." : section === "findings" ? "Findings appear when vulnerability records are linked to your registered assets." : section === "verification" ? "No completed remediation records are waiting for verification." : "The Backend returned an empty collection for this section. This is not demo data."}</p>
              {section === "assets" && <Link className="cp-workspace__inline-link" to="/assets">Create your first asset ↑</Link>}
              {section === "software" && <Link className="cp-workspace__inline-link" to="/assets">Start with Asset Management →</Link>}
            </div>
          ) : (
            <div className="cp-workspace__table-wrap">
              <table className="cp-workspace__table">
                <thead><tr>{columnKeys[section].map((key) => <th key={key}>{columnLabels[key] ?? key.replaceAll("_", " ")}</th>)}{hasRowActions && <th>Action</th>}</tr></thead>
                <tbody>
                  {records.map((row, index) => {
                    const rowId = Number(row.id ?? row.job_id ?? index);
                    return (
                      <tr key={String(row.id ?? row.job_id ?? `${section}-${index}`)}>
                        {columnKeys[section].map((key) => <td key={key} title={displayValue(row[key])}>{displayValue(row[key])}</td>)}
                        {section === "alerts" && <td>{row.is_acknowledged ? <span className="cp-workspace__status cp-workspace__status--success">Acknowledged</span> : <button type="button" className="cp-workspace__small-button" disabled={busy} onClick={() => void acknowledgeAlert(rowId)}>Acknowledge</button>}</td>}
                        {section === "remediations" && <td><select aria-label={`Update remediation ${rowId}`} value={row.status ?? "planned"} disabled={busy} onChange={(event) => void updateRemediation(rowId, event.target.value)}><option value="planned">Planned</option><option value="in_progress">In progress</option><option value="completed">Completed</option><option value="failed">Failed</option></select></td>}
                        {deleteEnabled && <td><button type="button" className="cp-workspace__small-button cp-workspace__small-button--danger" disabled={busy} onClick={() => void deleteRecord(rowId, meta.title.replace(/ Management| Inventory/g, " record"))}>Delete</button></td>}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      <p className="cp-workspace__footer">CyberPulse · Evidence-backed vulnerability intelligence · Live authenticated API data</p>
    </div>
  );
}

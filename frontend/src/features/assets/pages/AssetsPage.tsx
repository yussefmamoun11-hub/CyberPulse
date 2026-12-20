import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { useAuth } from "../../../app/providers/AuthProvider";
import { ErrorState } from "../../../components/common/ErrorState";
import { LoadingState } from "../../../components/common/LoadingState";
import { ApiError } from "../../../lib/api";
import type {
  Asset,
  AssetCriticality,
  AssetEnvironment,
  AssetPayload,
  AssetType,
} from "../../../types/api";
import { assetsService } from "../services/assetsService";

const inputClass =
  "mt-2 w-full rounded-xl border border-cyber-border bg-cyber-canvas px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-cyber-cyan";
const labelClass = "block text-sm font-medium text-slate-300";

const emptyForm: AssetPayload = {
  name: "",
  asset_type: "server",
  ip_address: "",
  hostname: "",
  environment: "production",
  criticality: "medium",
  description: "",
};

function criticalityStyle(value: string) {
  const styles: Record<string, string> = {
    critical: "border-rose-400/30 bg-rose-400/10 text-rose-200",
    high: "border-orange-400/30 bg-orange-400/10 text-orange-200",
    medium: "border-amber-400/30 bg-amber-400/10 text-amber-200",
    low: "border-emerald-400/30 bg-emerald-400/10 text-emerald-200",
  };
  return styles[value] ?? "border-cyber-border bg-white/5 text-slate-300";
}

function displayType(value: string) {
  return value.replaceAll("_", " ");
}

export function AssetsPage() {
  const { token } = useAuth();
  const [assets, setAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [assetType, setAssetType] = useState("");
  const [environment, setEnvironment] = useState("");
  const [criticality, setCriticality] = useState("");
  const [modalOpen, setModalOpen] = useState(false);
  const [editingAsset, setEditingAsset] = useState<Asset | null>(null);
  const [form, setForm] = useState<AssetPayload>(emptyForm);
  const [formError, setFormError] = useState("");
  const [saving, setSaving] = useState(false);
  const [deletingId, setDeletingId] = useState<number | null>(null);

  const loadAssets = useCallback(async () => {
    if (!token) return;

    setLoading(true);
    setError("");
    try {
      const result = await assetsService.list(token, {
        search: search.trim() || undefined,
        asset_type: assetType || undefined,
        environment: environment || undefined,
        criticality: criticality || undefined,
      });
      setAssets(result);
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to load assets. Please try again.",
      );
    } finally {
      setLoading(false);
    }
  }, [token, search, assetType, environment, criticality]);

  useEffect(() => {
    const timeout = window.setTimeout(() => {
      void loadAssets();
    }, search ? 300 : 0);

    return () => window.clearTimeout(timeout);
  }, [loadAssets, search]);

  const summary = useMemo(
    () => ({
      total: assets.length,
      critical: assets.filter((asset) => asset.criticality === "critical").length,
      production: assets.filter((asset) => asset.environment === "production").length,
    }),
    [assets],
  );

  function openCreate() {
    setEditingAsset(null);
    setForm(emptyForm);
    setFormError("");
    setModalOpen(true);
  }

  function openEdit(asset: Asset) {
    setEditingAsset(asset);
    setForm({
      name: asset.name,
      asset_type: asset.asset_type as AssetType,
      ip_address: asset.ip_address ?? "",
      hostname: asset.hostname ?? "",
      environment: asset.environment as AssetEnvironment,
      criticality: asset.criticality as AssetCriticality,
      description: asset.description ?? "",
    });
    setFormError("");
    setModalOpen(true);
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!token) return;

    setSaving(true);
    setFormError("");

    const payload: AssetPayload = {
      ...form,
      name: form.name.trim(),
      ip_address: form.ip_address?.trim() || null,
      hostname: form.hostname?.trim() || null,
      description: form.description?.trim() || null,
    };

    try {
      if (editingAsset) {
        await assetsService.update(token, editingAsset.id, payload);
      } else {
        await assetsService.create(token, payload);
      }
      setModalOpen(false);
      await loadAssets();
    } catch (caught) {
      setFormError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to save this asset. Please try again.",
      );
    } finally {
      setSaving(false);
    }
  }

  async function handleDelete(asset: Asset) {
    if (!token) return;
    const confirmed = window.confirm(
      `Delete "${asset.name}"? This action cannot be undone.`,
    );
    if (!confirmed) return;

    setDeletingId(asset.id);
    setError("");
    try {
      await assetsService.delete(token, asset.id);
      setAssets((current) => current.filter((item) => item.id !== asset.id));
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to delete this asset. Please try again.",
      );
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <div className="min-h-screen px-5 py-8 sm:px-8 lg:px-10">
      <header className="mb-8 flex flex-col justify-between gap-5 sm:flex-row sm:items-center">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.24em] text-cyber-cyan">
            Attack surface
          </p>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight text-white">
            Asset Management
          </h1>
          <p className="mt-2 text-sm text-cyber-muted">
            Inventory, classify and manage your organization's assets.
          </p>
        </div>
        <button
          type="button"
          onClick={openCreate}
          className="rounded-xl bg-cyber-cyan px-5 py-3 text-sm font-semibold text-slate-950 transition hover:bg-cyan-200"
        >
          + Add asset
        </button>
      </header>

      <section className="mb-6 grid gap-4 sm:grid-cols-3">
        {[
          { label: "Assets shown", value: summary.total, detail: "Current results" },
          { label: "Critical assets", value: summary.critical, detail: "Highest priority" },
          { label: "Production assets", value: summary.production, detail: "Live environment" },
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

      <section className="rounded-2xl border border-cyber-border bg-cyber-panel">
        <div className="border-b border-cyber-border p-5">
          <div className="mb-4">
            <h2 className="font-semibold text-white">Asset inventory</h2>
            <p className="mt-1 text-xs text-cyber-muted">
              Search and filter your registered infrastructure.
            </p>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <input
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search name, hostname, IP..."
              aria-label="Search assets"
              className={inputClass}
            />
            <select
              value={assetType}
              onChange={(event) => setAssetType(event.target.value)}
              aria-label="Filter by asset type"
              className={inputClass}
            >
              <option value="">All asset types</option>
              <option value="server">Server</option>
              <option value="workstation">Workstation</option>
              <option value="web_app">Web application</option>
              <option value="network_device">Network device</option>
            </select>
            <select
              value={environment}
              onChange={(event) => setEnvironment(event.target.value)}
              aria-label="Filter by environment"
              className={inputClass}
            >
              <option value="">All environments</option>
              <option value="production">Production</option>
              <option value="staging">Staging</option>
              <option value="dev">Development</option>
            </select>
            <select
              value={criticality}
              onChange={(event) => setCriticality(event.target.value)}
              aria-label="Filter by criticality"
              className={inputClass}
            >
              <option value="">All criticality levels</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
        </div>

        <div className="p-5">
          {error && <ErrorState message={error} onRetry={() => void loadAssets()} />}

          {loading ? (
            <LoadingState label="Loading asset inventory..." />
          ) : assets.length === 0 ? (
            <div className="py-14 text-center">
              <div className="mx-auto grid size-12 place-items-center rounded-2xl bg-cyan-400/10 text-xl text-cyber-cyan">
                ◈
              </div>
              <h3 className="mt-4 font-semibold text-white">No assets found</h3>
              <p className="mx-auto mt-2 max-w-sm text-sm text-cyber-muted">
                Add your first asset or adjust the search and filters.
              </p>
              <button
                type="button"
                onClick={openCreate}
                className="mt-5 rounded-xl border border-cyber-cyan/40 px-4 py-2.5 text-sm text-cyber-cyan hover:bg-cyber-cyan/10"
              >
                Add your first asset
              </button>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[760px] text-left text-sm">
                <thead>
                  <tr className="border-b border-cyber-border text-xs uppercase tracking-wider text-cyber-muted">
                    <th className="px-3 py-3 font-medium">Asset</th>
                    <th className="px-3 py-3 font-medium">Type</th>
                    <th className="px-3 py-3 font-medium">Environment</th>
                    <th className="px-3 py-3 font-medium">Criticality</th>
                    <th className="px-3 py-3 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {assets.map((asset) => (
                    <tr
                      key={asset.id}
                      className="border-b border-cyber-border/70 last:border-0 hover:bg-white/[0.02]"
                    >
                      <td className="px-3 py-4">
                        <p className="font-medium text-white">{asset.name}</p>
                        <p className="mt-1 text-xs text-cyber-muted">
                          {asset.hostname || asset.ip_address || "No host details"}
                        </p>
                      </td>
                      <td className="px-3 py-4 capitalize text-slate-300">
                        {displayType(asset.asset_type)}
                      </td>
                      <td className="px-3 py-4 capitalize text-slate-300">
                        {displayType(asset.environment)}
                      </td>
                      <td className="px-3 py-4">
                        <span
                          className={`rounded-full border px-2.5 py-1 text-xs font-medium capitalize ${criticalityStyle(asset.criticality)}`}
                        >
                          {asset.criticality}
                        </span>
                      </td>
                      <td className="px-3 py-4">
                        <div className="flex justify-end gap-2">
                          <button
                            type="button"
                            onClick={() => openEdit(asset)}
                            className="rounded-lg border border-cyber-border px-3 py-2 text-xs text-slate-300 hover:border-cyber-cyan/50 hover:text-cyber-cyan"
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            disabled={deletingId === asset.id}
                            onClick={() => void handleDelete(asset)}
                            className="rounded-lg border border-rose-400/20 px-3 py-2 text-xs text-rose-200 hover:bg-rose-400/10 disabled:opacity-50"
                          >
                            {deletingId === asset.id ? "Deleting..." : "Delete"}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="mt-4 text-xs text-cyber-muted">
            Showing {assets.length} asset{assets.length === 1 ? "" : "s"} · API returns up to 50 per request.
          </p>
        </div>
      </section>

      {modalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto bg-black/70 p-4 backdrop-blur-sm"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget && !saving) setModalOpen(false);
          }}
        >
          <form
            onSubmit={handleSubmit}
            className="my-8 w-full max-w-2xl rounded-2xl border border-cyber-border bg-cyber-panel p-6 shadow-2xl"
          >
            <div className="mb-6 flex items-start justify-between gap-4">
              <div>
                <p className="text-xs font-semibold uppercase tracking-widest text-cyber-cyan">
                  Asset inventory
                </p>
                <h2 className="mt-2 text-xl font-semibold text-white">
                  {editingAsset ? "Edit asset" : "Register a new asset"}
                </h2>
              </div>
              <button
                type="button"
                disabled={saving}
                onClick={() => setModalOpen(false)}
                className="rounded-lg px-3 py-1 text-xl text-cyber-muted hover:bg-white/5 hover:text-white"
                aria-label="Close dialog"
              >
                ×
              </button>
            </div>

            {formError && <ErrorState message={formError} />}

            <div className="grid gap-4 sm:grid-cols-2">
              <label className={labelClass}>
                Asset name *
                <input
                  required
                  maxLength={255}
                  value={form.name}
                  onChange={(event) => setForm({ ...form, name: event.target.value })}
                  className={inputClass}
                  placeholder="Production API Server"
                />
              </label>

              <label className={labelClass}>
                Asset type *
                <select
                  value={form.asset_type}
                  onChange={(event) =>
                    setForm({ ...form, asset_type: event.target.value as AssetType })
                  }
                  className={inputClass}
                >
                  <option value="server">Server</option>
                  <option value="workstation">Workstation</option>
                  <option value="web_app">Web application</option>
                  <option value="network_device">Network device</option>
                </select>
              </label>

              <label className={labelClass}>
                IP address
                <input
                  maxLength={45}
                  value={form.ip_address ?? ""}
                  onChange={(event) => setForm({ ...form, ip_address: event.target.value })}
                  className={inputClass}
                  placeholder="192.168.1.10"
                />
              </label>

              <label className={labelClass}>
                Hostname
                <input
                  maxLength={255}
                  value={form.hostname ?? ""}
                  onChange={(event) => setForm({ ...form, hostname: event.target.value })}
                  className={inputClass}
                  placeholder="api.company.local"
                />
              </label>

              <label className={labelClass}>
                Environment
                <select
                  value={form.environment}
                  onChange={(event) =>
                    setForm({ ...form, environment: event.target.value as AssetEnvironment })
                  }
                  className={inputClass}
                >
                  <option value="production">Production</option>
                  <option value="staging">Staging</option>
                  <option value="dev">Development</option>
                </select>
              </label>

              <label className={labelClass}>
                Criticality
                <select
                  value={form.criticality}
                  onChange={(event) =>
                    setForm({ ...form, criticality: event.target.value as AssetCriticality })
                  }
                  className={inputClass}
                >
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
              </label>

              <label className={`${labelClass} sm:col-span-2`}>
                Description
                <textarea
                  rows={3}
                  value={form.description ?? ""}
                  onChange={(event) => setForm({ ...form, description: event.target.value })}
                  className={inputClass}
                  placeholder="Describe the asset and its business purpose..."
                />
              </label>
            </div>

            <div className="mt-7 flex flex-col-reverse justify-end gap-3 sm:flex-row">
              <button
                type="button"
                disabled={saving}
                onClick={() => setModalOpen(false)}
                className="rounded-xl border border-cyber-border px-5 py-3 text-sm text-slate-300 hover:bg-white/5"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={saving || !form.name.trim()}
                className="rounded-xl bg-cyber-cyan px-5 py-3 text-sm font-semibold text-slate-950 hover:bg-cyan-200 disabled:opacity-50"
              >
                {saving ? "Saving..." : editingAsset ? "Save changes" : "Create asset"}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

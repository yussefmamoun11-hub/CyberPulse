import { apiRequest } from "../../../lib/api";
import type { Alert, AlertCreate, AlertFilters } from "../../../types/api";

export const alertsService = {
  list(token: string, filters: AlertFilters = {}) {
    const params = new URLSearchParams();

    if (filters.severity) params.set("severity", filters.severity);
    if (filters.status) params.set("status", filters.status);

    const query = params.toString();
    return apiRequest<Alert[]>(
      `/api/v1/alerts${query ? `?${query}` : ""}`,
      {},
      token,
    );
  },

  get(token: string, alertId: number) {
    return apiRequest<Alert>(`/api/v1/alerts/${alertId}`, {}, token);
  },

  create(token: string, payload: AlertCreate) {
    return apiRequest<Alert>(
      "/api/v1/alerts",
      { method: "POST", body: JSON.stringify(payload) },
      token,
    );
  },

  acknowledge(token: string, alertId: number) {
    return apiRequest<Alert>(
      `/api/v1/alerts/${alertId}/acknowledge`,
      { method: "PATCH" },
      token,
    );
  },
};

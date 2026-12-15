import { apiRequest } from "../../../lib/api";
import type { Asset, AssetPayload, AssetFilters } from "../../../types/api";

export const assetsService = {
  list(token: string, filters: AssetFilters = {}) {
    const params = new URLSearchParams();

    Object.entries(filters).forEach(([key, value]) => {
      if (value) params.set(key, value);
    });

    const query = params.toString();
    return apiRequest<Asset[]>(
      `/api/v1/assets${query ? `?${query}` : ""}`,
      {},
      token,
    );
  },

  create(token: string, payload: AssetPayload) {
    return apiRequest<Asset>(
      "/api/v1/assets",
      { method: "POST", body: JSON.stringify(payload) },
      token,
    );
  },

  update(token: string, id: number, payload: Partial<AssetPayload>) {
    return apiRequest<Asset>(
      `/api/v1/assets/${id}`,
      { method: "PATCH", body: JSON.stringify(payload) },
      token,
    );
  },

  delete(token: string, id: number) {
    return apiRequest<void>(
      `/api/v1/assets/${id}`,
      { method: "DELETE" },
      token,
    );
  },
};

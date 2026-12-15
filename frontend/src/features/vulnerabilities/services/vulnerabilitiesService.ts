import { apiRequest } from "../../../lib/api";
import type {
  Finding,
  FindingFilters,
  FindingUpdate,
  Vulnerability,
  VulnerabilityDetail,
  VulnerabilityFilters,
} from "../../../types/api";

function buildQuery(filters: object) {
  const params = new URLSearchParams();

  Object.entries(filters).forEach(([key, value]) => {
    if (value !== undefined && value !== "") {
      params.set(key, String(value));
    }
  });

  const query = params.toString();
  return query ? `?${query}` : "";
}

export const vulnerabilitiesService = {
  list(token: string, filters: VulnerabilityFilters = {}) {
    return apiRequest<Vulnerability[]>(
      `/api/v1/vulnerabilities${buildQuery(filters)}`,
      {},
      token,
    );
  },

  getByCve(token: string, cveId: string) {
    return apiRequest<VulnerabilityDetail>(
      `/api/v1/vulnerabilities/by-cve/${encodeURIComponent(cveId)}`,
      {},
      token,
    );
  },

  listFindings(token: string, filters: FindingFilters = {}) {
    return apiRequest<Finding[]>(
      `/api/v1/findings${buildQuery(filters)}`,
      {},
      token,
    );
  },

  updateFinding(token: string, findingId: number, payload: FindingUpdate) {
    return apiRequest<Finding>(
      `/api/v1/findings/${findingId}`,
      { method: "PATCH", body: JSON.stringify(payload) },
      token,
    );
  },
};

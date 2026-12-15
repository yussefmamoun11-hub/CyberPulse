import { apiRequest } from "../../../lib/api";
import type { Evidence, EvidenceCreate } from "../../../types/api";

export const evidenceService = {
  listForFinding(token: string, findingId: number) {
    return apiRequest<Evidence[]>(
      `/api/v1/findings/${findingId}/evidence`,
      {},
      token,
    );
  },

  get(token: string, evidenceId: number) {
    return apiRequest<Evidence>(
      `/api/v1/evidence/${evidenceId}`,
      {},
      token,
    );
  },

  create(token: string, findingId: number, payload: EvidenceCreate) {
    return apiRequest<Evidence>(
      `/api/v1/findings/${findingId}/evidence`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    );
  },
};

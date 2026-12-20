import { apiRequest } from "../../../lib/api";
import type {
  Remediation,
  RemediationCreate,
  RemediationUpdate,
  Verification,
  VerificationCreate,
} from "../../../types/api";

export const remediationsService = {
  listForFinding(token: string, findingId: number) {
    return apiRequest<Remediation[]>(
      `/api/v1/findings/${findingId}/remediations`,
      {},
      token,
    );
  },

  get(token: string, remediationId: number) {
    return apiRequest<Remediation>(
      `/api/v1/remediations/${remediationId}`,
      {},
      token,
    );
  },

  create(token: string, findingId: number, payload: RemediationCreate) {
    return apiRequest<Remediation>(
      `/api/v1/findings/${findingId}/remediations`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    );
  },

  update(token: string, remediationId: number, payload: RemediationUpdate) {
    return apiRequest<Remediation>(
      `/api/v1/remediations/${remediationId}`,
      { method: "PATCH", body: JSON.stringify(payload) },
      token,
    );
  },

  listVerifications(token: string, findingId: number) {
    return apiRequest<Verification[]>(
      `/api/v1/findings/${findingId}/verifications`,
      {},
      token,
    );
  },

  createVerification(
    token: string,
    findingId: number,
    payload: VerificationCreate,
  ) {
    return apiRequest<Verification>(
      `/api/v1/findings/${findingId}/verifications`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    );
  },
};

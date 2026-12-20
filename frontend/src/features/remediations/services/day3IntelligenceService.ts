import { apiRequest } from "../../../lib/api";
import type {
  Day3ApplicabilityAssessmentResponse,
  Day3RemediationAssessmentResponse,
  Day3VerificationAssessmentRequest,
  Day3VerificationAssessmentResponse,
} from "../../../types/api";

export const day3IntelligenceService = {
  assessFinding(token: string, findingId: number) {
    return apiRequest<Day3ApplicabilityAssessmentResponse>(
      `/api/v1/day3/findings/${findingId}/assess`,
      { method: "POST" },
      token,
    );
  },

  recommendRemediation(token: string, findingId: number) {
    return apiRequest<Day3RemediationAssessmentResponse>(
      `/api/v1/day3/findings/${findingId}/remediation`,
      { method: "POST" },
      token,
    );
  },

  assessVerification(
    token: string,
    findingId: number,
    payload: Day3VerificationAssessmentRequest,
  ) {
    return apiRequest<Day3VerificationAssessmentResponse>(
      `/api/v1/day3/findings/${findingId}/verification-assessment`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    );
  },
};

import { apiRequest } from "../../../lib/api";
import type {
  DashboardAssetExposure,
  DashboardDistribution,
  DashboardOverview,
  DashboardRecentAlert,
  DashboardRecentFinding,
  DashboardThreatSource,
} from "../../../types/api";

const base = "/api/v1/dashboard";

export const dashboardService = {
  overview(token: string) {
    return apiRequest<DashboardOverview>(`${base}/overview`, {}, token);
  },

  severityDistribution(token: string) {
    return apiRequest<DashboardDistribution[]>(
      `${base}/severity-distribution`,
      {},
      token,
    );
  },

  applicabilityDistribution(token: string) {
    return apiRequest<DashboardDistribution[]>(
      `${base}/applicability-distribution`,
      {},
      token,
    );
  },

  assetExposure(token: string) {
    return apiRequest<DashboardAssetExposure[]>(
      `${base}/asset-exposure`,
      {},
      token,
    );
  },

  recentFindings(token: string) {
    return apiRequest<DashboardRecentFinding[]>(
      `${base}/recent-findings?limit=8`,
      {},
      token,
    );
  },

  recentAlerts(token: string) {
    return apiRequest<DashboardRecentAlert[]>(
      `${base}/recent-alerts?limit=6`,
      {},
      token,
    );
  },

  threatIntelligenceStatus(token: string) {
    return apiRequest<DashboardThreatSource[]>(
      `${base}/threat-intelligence-status`,
      {},
      token,
    );
  },
};

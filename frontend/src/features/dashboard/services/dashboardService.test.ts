import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../lib/api";
import { dashboardService } from "./dashboardService";

const fetchMock = vi.fn();

function jsonResponse(payload: unknown, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function requestAt(index = 0): [string, RequestInit] {
  const call = fetchMock.mock.calls[index] as [string, RequestInit?];
  return [call[0], call[1] ?? {}];
}

describe("dashboardService API contract", () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  const endpoints = [
    ["overview", "/api/v1/dashboard/overview"],
    ["severity distribution", "/api/v1/dashboard/severity-distribution"],
    ["applicability distribution", "/api/v1/dashboard/applicability-distribution"],
    ["asset exposure", "/api/v1/dashboard/asset-exposure"],
    ["recent findings", "/api/v1/dashboard/recent-findings?limit=8"],
    ["recent alerts", "/api/v1/dashboard/recent-alerts?limit=6"],
    ["threat intelligence status", "/api/v1/dashboard/threat-intelligence-status"],
  ] as const;

  it.each(endpoints)("requests %s using the authenticated API", async (name, url) => {
    fetchMock.mockResolvedValueOnce(jsonResponse([]));

    const method = dashboardService[name === "overview" ? "overview" :
      name === "severity distribution" ? "severityDistribution" :
      name === "applicability distribution" ? "applicabilityDistribution" :
      name === "asset exposure" ? "assetExposure" :
      name === "recent findings" ? "recentFindings" :
      name === "recent alerts" ? "recentAlerts" :
      "threatIntelligenceStatus"];

    await method("test-token");

    const [requestedUrl, init] = requestAt();
    expect(requestedUrl).toBe(url);
    expect(new Headers(init.headers).get("Authorization")).toBe(
      "Bearer test-token",
    );
  });

  it("surfaces backend errors", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ detail: "Dashboard unavailable" }, 503),
    );

    await expect(
      dashboardService.overview("test-token"),
    ).rejects.toMatchObject({
      name: "ApiError",
      message: "Dashboard unavailable",
      status: 503,
    });
  });

  it("maps network failures to an API connection error", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("network unavailable"));

    await expect(
      dashboardService.overview("test-token"),
    ).rejects.toBeInstanceOf(ApiError);
  });
});

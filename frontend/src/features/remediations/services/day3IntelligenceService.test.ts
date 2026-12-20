import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../lib/api";
import { day3IntelligenceService } from "./day3IntelligenceService";

const fetchMock = vi.fn();

function response(payload: unknown, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function request() {
  return fetchMock.mock.calls[0] as [string, RequestInit?];
}

describe("day3IntelligenceService API contract", () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => vi.unstubAllGlobals());

  it("requests an applicability assessment", async () => {
    const result = {
      finding_id: 4,
      vulnerability_id: "CVE-2021-44228",
      applicability_status: "affected",
      confidence_score: 0.95,
      applicability_reason: "Affected version range",
      evidence_id: 10,
      assessment_note: "Assessment completed",
    };
    fetchMock.mockResolvedValueOnce(response(result));

    await expect(
      day3IntelligenceService.assessFinding("token", 4),
    ).resolves.toEqual(result);

    const [url, init] = request();
    expect(url).toBe("/api/v1/day3/findings/4/assess");
    expect(init?.method).toBe("POST");
    expect(new Headers(init?.headers).get("Authorization")).toBe("Bearer token");
  });

  it("requests remediation recommendations", async () => {
    const result = {
      finding_id: 4,
      status: "recommendations_available",
      note: "Review recommendations",
      execution_performed: false,
      recommendations: [],
    };
    fetchMock.mockResolvedValueOnce(response(result));

    await expect(
      day3IntelligenceService.recommendRemediation("token", 4),
    ).resolves.toEqual(result);

    expect(request()[0]).toBe("/api/v1/day3/findings/4/remediation");
    expect(request()[1]?.method).toBe("POST");
  });

  it("submits verification assessment claims", async () => {
    const payload = {
      remediation_reported_by_user: true,
      observed_version: "2.15.0",
      expected_fixed_version: "2.15.0",
      technical_evidence_id: 10,
    };
    fetchMock.mockResolvedValueOnce(response({
      verification_persisted: false,
      finding_closed: false,
      note: "Independent evidence required",
    }));

    await day3IntelligenceService.assessVerification("token", 4, payload);

    const [url, init] = request();
    expect(url).toBe("/api/v1/day3/findings/4/verification-assessment");
    expect(JSON.parse(String(init?.body))).toEqual(payload);
  });

  it("surfaces backend errors", async () => {
    fetchMock.mockResolvedValueOnce(
      response({ detail: "Finding not found" }, 404),
    );

    await expect(
      day3IntelligenceService.assessFinding("token", 999),
    ).rejects.toMatchObject({
      name: "ApiError",
      message: "Finding not found",
      status: 404,
    });
  });

  it("maps network failures to an API connection error", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("network unavailable"));

    await expect(
      day3IntelligenceService.assessFinding("token", 4),
    ).rejects.toBeInstanceOf(ApiError);
  });
});

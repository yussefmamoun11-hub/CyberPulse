import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../lib/api";
import { vulnerabilitiesService } from "./vulnerabilitiesService";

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

describe("vulnerabilitiesService API contract", () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("lists vulnerabilities with filters and authentication", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse([]));

    await expect(
      vulnerabilitiesService.list("test-token", {
        cve_id: "CVE-2026",
        severity: "critical",
      }),
    ).resolves.toEqual([]);

    const [url, init] = requestAt();
    const parsed = new URL(url, "http://localhost");
    expect(parsed.searchParams.get("cve_id")).toBe("CVE-2026");
    expect(parsed.searchParams.get("severity")).toBe("critical");
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer test-token");
  });

  it("gets vulnerability details by CVE", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ id: 1, cve_id: "CVE-2026-1234", advisories: [] }),
    );

    await vulnerabilitiesService.getByCve("token", "CVE-2026-1234");

    const [url] = requestAt();
    expect(url).toContain("/api/v1/vulnerabilities/by-cve/CVE-2026-1234");
  });

  it("lists findings with filters", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse([]));

    await vulnerabilitiesService.listFindings("token", {
      asset_id: 7,
      status: "open",
      severity: "high",
    });

    const [url] = requestAt();
    const parsed = new URL(url, "http://localhost");
    expect(parsed.searchParams.get("asset_id")).toBe("7");
    expect(parsed.searchParams.get("status")).toBe("open");
    expect(parsed.searchParams.get("severity")).toBe("high");
  });

  it("updates a finding using PATCH", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ id: 9, status: "confirmed" }),
    );

    await vulnerabilitiesService.updateFinding("token", 9, {
      status: "confirmed",
      applicability_status: "affected",
    });

    const [url, init] = requestAt();
    expect(url).toContain("/api/v1/findings/9");
    expect(init.method).toBe("PATCH");
    expect(JSON.parse(String(init.body))).toEqual({
      status: "confirmed",
      applicability_status: "affected",
    });
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer token");
  });

  it("surfaces backend errors", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ detail: "Finding not found" }, 404),
    );

    await expect(
      vulnerabilitiesService.listFindings("token"),
    ).rejects.toMatchObject({
      name: "ApiError",
      message: "Finding not found",
      status: 404,
    });
  });

  it("maps network failures to an API connection error", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("network unavailable"));

    await expect(
      vulnerabilitiesService.list("token"),
    ).rejects.toBeInstanceOf(ApiError);
  });
});

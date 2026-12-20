import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../lib/api";
import { evidenceService } from "./evidenceService";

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

const evidence = {
  id: 12,
  finding_id: 7,
  evidence_type: "config_snippet",
  source_tool: "Nmap",
  raw_data: "Port 443 detected",
  structured_data: { port: 443 },
  collected_at: "2026-12-16T00:00:00Z",
};

const payload = {
  finding_id: 7,
  evidence_type: "config_snippet",
  source_tool: "Nmap",
  raw_data: "Port 443 detected",
  structured_data: { port: 443 },
};

describe("evidenceService API contract", () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("lists evidence for a finding", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse([evidence]));

    await expect(
      evidenceService.listForFinding("test-token", 7),
    ).resolves.toEqual([evidence]);

    const [url, init] = requestAt();
    expect(url).toBe("/api/v1/findings/7/evidence");
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer test-token");
  });

  it("gets evidence details by ID", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(evidence));

    await expect(
      evidenceService.get("test-token", 12),
    ).resolves.toEqual(evidence);

    const [url] = requestAt();
    expect(url).toBe("/api/v1/evidence/12");
  });

  it("creates evidence with the expected payload", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(evidence, 201));

    await expect(
      evidenceService.create("test-token", 7, payload),
    ).resolves.toEqual(evidence);

    const [url, init] = requestAt();
    expect(url).toBe("/api/v1/findings/7/evidence");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual(payload);
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer test-token");
  });

  it("surfaces backend errors", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ detail: "Finding not found" }, 404),
    );

    await expect(
      evidenceService.listForFinding("test-token", 999),
    ).rejects.toMatchObject({
      name: "ApiError",
      message: "Finding not found",
      status: 404,
    });
  });

  it("maps network failures to an API connection error", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("network unavailable"));

    await expect(
      evidenceService.listForFinding("test-token", 7),
    ).rejects.toBeInstanceOf(ApiError);
  });
});

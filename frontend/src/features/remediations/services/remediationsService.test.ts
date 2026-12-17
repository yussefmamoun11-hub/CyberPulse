import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../lib/api";
import { remediationsService } from "./remediationsService";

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

const remediation = {
  id: 8,
  finding_id: 4,
  action_type: "patch",
  action_source: "recommended",
  summary: "Apply security patch",
  steps_taken: null,
  status: "planned",
  performed_by: null,
  created_at: "2026-12-16T00:00:00Z",
  completed_at: null,
};

const verification = {
  id: 12,
  finding_id: 4,
  remediation_id: 8,
  verification_method: "rescan",
  is_resolved: true,
  notes: "No longer detected",
  verified_by: "Security team",
  verified_at: "2026-12-16T00:00:00Z",
};

describe("remediationsService API contract", () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => vi.unstubAllGlobals());

  it("lists remediations for a finding", async () => {
    fetchMock.mockResolvedValueOnce(response([remediation]));
    await expect(
      remediationsService.listForFinding("token", 4),
    ).resolves.toEqual([remediation]);
    expect(request()[0]).toBe("/api/v1/findings/4/remediations");
  });

  it("creates a remediation", async () => {
    const payload = {
      action_type: "patch",
      summary: "Apply security patch",
    };
    fetchMock.mockResolvedValueOnce(response(remediation, 201));
    await expect(
      remediationsService.create("token", 4, payload),
    ).resolves.toEqual(remediation);
    const [url, init] = request();
    expect(url).toBe("/api/v1/findings/4/remediations");
    expect(init?.method).toBe("POST");
    expect(JSON.parse(String(init?.body))).toEqual(payload);
  });

  it("updates a remediation", async () => {
    fetchMock.mockResolvedValueOnce(
      response({ ...remediation, status: "in_progress" }),
    );
    await remediationsService.update("token", 8, {
      status: "in_progress",
    });
    const [url, init] = request();
    expect(url).toBe("/api/v1/remediations/8");
    expect(init?.method).toBe("PATCH");
  });

  it("gets a remediation by ID", async () => {
    fetchMock.mockResolvedValueOnce(response(remediation));
    await expect(remediationsService.get("token", 8)).resolves.toEqual(
      remediation,
    );
    expect(request()[0]).toBe("/api/v1/remediations/8");
  });

  it("lists verifications for a finding", async () => {
    fetchMock.mockResolvedValueOnce(response([verification]));
    await expect(
      remediationsService.listVerifications("token", 4),
    ).resolves.toEqual([verification]);
    expect(request()[0]).toBe("/api/v1/findings/4/verifications");
  });

  it("creates a verification", async () => {
    const payload = {
      remediation_id: 8,
      verification_method: "rescan" as const,
      is_resolved: true,
    };
    fetchMock.mockResolvedValueOnce(response(verification, 201));
    await expect(
      remediationsService.createVerification("token", 4, payload),
    ).resolves.toEqual(verification);
    const [url, init] = request();
    expect(url).toBe("/api/v1/findings/4/verifications");
    expect(init?.method).toBe("POST");
    expect(JSON.parse(String(init?.body))).toEqual(payload);
  });

  it("surfaces backend errors", async () => {
    fetchMock.mockResolvedValueOnce(
      response({ detail: "Remediation record not found" }, 404),
    );
    await expect(
      remediationsService.get("token", 999),
    ).rejects.toMatchObject({
      name: "ApiError",
      message: "Remediation record not found",
      status: 404,
    });
  });

  it("maps network failures to an API connection error", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("network unavailable"));
    await expect(
      remediationsService.listForFinding("token", 4),
    ).rejects.toBeInstanceOf(ApiError);
  });
});

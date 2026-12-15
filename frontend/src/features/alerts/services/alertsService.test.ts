import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../lib/api";
import { alertsService } from "./alertsService";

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

const alert = {
  id: 5,
  asset_id: 3,
  finding_id: null,
  severity: "critical",
  title: "Suspicious activity",
  message: "Unexpected activity detected.",
  is_acknowledged: false,
  acknowledged_at: null,
  created_at: "2026-12-16T00:00:00Z",
};

describe("alertsService API contract", () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("lists alerts with severity and status filters", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse([alert]));

    await expect(
      alertsService.list("test-token", {
        severity: "critical",
        status: "unacknowledged",
      }),
    ).resolves.toEqual([alert]);

    const [url, init] = requestAt();
    expect(url).toBe(
      "/api/v1/alerts?severity=critical&status=unacknowledged",
    );
    expect(new Headers(init.headers).get("Authorization")).toBe(
      "Bearer test-token",
    );
  });

  it("lists alerts without filters", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse([alert]));

    await expect(alertsService.list("test-token")).resolves.toEqual([alert]);

    const [url] = requestAt();
    expect(url).toBe("/api/v1/alerts");
  });

  it("gets an alert by ID", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(alert));

    await expect(alertsService.get("test-token", 5)).resolves.toEqual(alert);

    const [url] = requestAt();
    expect(url).toBe("/api/v1/alerts/5");
  });

  it("creates an alert with the expected payload", async () => {
    const payload = {
      asset_id: 3,
      severity: "critical" as const,
      title: "Suspicious activity",
      message: "Unexpected activity detected.",
    };
    fetchMock.mockResolvedValueOnce(jsonResponse(alert, 201));

    await expect(
      alertsService.create("test-token", payload),
    ).resolves.toEqual(alert);

    const [url, init] = requestAt();
    expect(url).toBe("/api/v1/alerts");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual(payload);
  });

  it("acknowledges an alert", async () => {
    const acknowledged = {
      ...alert,
      is_acknowledged: true,
      acknowledged_at: "2026-12-16T00:01:00Z",
    };
    fetchMock.mockResolvedValueOnce(jsonResponse(acknowledged));

    await expect(
      alertsService.acknowledge("test-token", 5),
    ).resolves.toEqual(acknowledged);

    const [url, init] = requestAt();
    expect(url).toBe("/api/v1/alerts/5/acknowledge");
    expect(init.method).toBe("PATCH");
  });

  it("surfaces backend errors", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ detail: "Alert not found" }, 404),
    );

    await expect(
      alertsService.get("test-token", 999),
    ).rejects.toMatchObject({
      name: "ApiError",
      message: "Alert not found",
      status: 404,
    });
  });

  it("maps network failures to an API connection error", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("network unavailable"));

    await expect(
      alertsService.list("test-token"),
    ).rejects.toBeInstanceOf(ApiError);
  });
});

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../lib/api";
import { assetsService } from "./assetsService";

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

const asset = {
  id: 7,
  name: "Production API",
  asset_type: "server",
  ip_address: "10.0.0.5",
  hostname: "api.example.com",
  environment: "production",
  criticality: "critical",
  description: null,
  owner_id: 1,
  created_at: "2026-12-16T00:00:00Z",
  updated_at: "2026-12-16T00:00:00Z",
};

const payload = {
  name: "Production API",
  asset_type: "server" as const,
  ip_address: "10.0.0.5",
  hostname: "api.example.com",
  environment: "production" as const,
  criticality: "critical" as const,
  description: null,
};

describe("assetsService API contract", () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("lists assets with filters and authentication", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse([asset]));

    await expect(
      assetsService.list("test-token", {
        search: "Production API",
        asset_type: "server",
        environment: "production",
        criticality: "critical",
      }),
    ).resolves.toEqual([asset]);

    const [url, init] = requestAt();
    expect(url).toContain("/api/v1/assets?");
    const parsed = new URL(url, "http://localhost");
    expect(parsed.searchParams.get("search")).toBe("Production API");
    expect(parsed.searchParams.get("asset_type")).toBe("server");
    expect(parsed.searchParams.get("environment")).toBe("production");
    expect(parsed.searchParams.get("criticality")).toBe("critical");
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer test-token");
  });

  it("creates an asset with the expected request body", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(asset, 201));

    await expect(
      assetsService.create("test-token", payload),
    ).resolves.toEqual(asset);

    const [url, init] = requestAt();
    expect(url).toBe("/api/v1/assets");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual(payload);
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer test-token");
  });

  it("updates an asset using PATCH", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(asset));

    await expect(
      assetsService.update("test-token", 7, { name: "Updated API" }),
    ).resolves.toEqual(asset);

    const [url, init] = requestAt();
    expect(url).toBe("/api/v1/assets/7");
    expect(init.method).toBe("PATCH");
    expect(JSON.parse(String(init.body))).toEqual({ name: "Updated API" });
  });

  it("deletes an asset and handles the 204 response", async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));

    await expect(
      assetsService.delete("test-token", 7),
    ).resolves.toBeUndefined();

    const [url, init] = requestAt();
    expect(url).toBe("/api/v1/assets/7");
    expect(init.method).toBe("DELETE");
  });

  it("surfaces backend errors", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ detail: "Asset not found" }, 404),
    );

    await expect(
      assetsService.list("test-token"),
    ).rejects.toMatchObject({
      name: "ApiError",
      message: "Asset not found",
      status: 404,
    });
  });

  it("maps network failures to an API connection error", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("network unavailable"));

    await expect(
      assetsService.list("test-token"),
    ).rejects.toBeInstanceOf(ApiError);
  });
});

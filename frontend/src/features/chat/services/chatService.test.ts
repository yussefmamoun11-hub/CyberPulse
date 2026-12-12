import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError } from "../../../lib/api";
import { chatService } from "./chatService";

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

describe("chatService API contract", () => {
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("lists conversations through the authenticated Backend endpoint", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse([]));

    await expect(chatService.listConversations("test-token")).resolves.toEqual([]);

    const [url, init] = requestAt();
    expect(url).toBe("/api/v1/chat/conversations");
    expect(init.method ?? "GET").toBe("GET");
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer test-token");
  });

  it("creates a conversation with the expected request body", async () => {
    const conversation = {
      id: 42,
      title: "New Security Session",
      is_active: true,
      created_at: "2026-12-12T10:00:00Z",
      updated_at: "2026-12-12T10:00:00Z",
    };
    fetchMock.mockResolvedValueOnce(jsonResponse(conversation, 201));

    await expect(chatService.createConversation("test-token")).resolves.toEqual(conversation);

    const [url, init] = requestAt();
    expect(url).toBe("/api/v1/chat/conversations");
    expect(init.method).toBe("POST");
    expect(init.body).toBe("{}");
    expect(new Headers(init.headers).get("Content-Type")).toBe("application/json");
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer test-token");
  });

  it("retrieves history using the Backend conversation ID", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse([]));

    await expect(chatService.getMessages(42, "test-token")).resolves.toEqual([]);

    const [url, init] = requestAt();
    expect(url).toBe("/api/v1/chat/conversations/42/messages");
    expect(init.method ?? "GET").toBe("GET");
  });

  it("sends the message content to the selected conversation", async () => {
    const turn = {
      conversation: {
        id: 42,
        title: "Security Session",
        is_active: true,
        created_at: "2026-12-12T10:00:00Z",
        updated_at: "2026-12-12T10:01:00Z",
      },
      user_message: { id: 1, conversation_id: 42, sender: "user", content: "Analyze CVE-2026-1234", created_at: "2026-12-12T10:01:00Z" },
      assistant_message: { id: 2, conversation_id: 42, sender: "assistant", content: "Analysis result", created_at: "2026-12-12T10:01:01Z" },
    };
    fetchMock.mockResolvedValueOnce(jsonResponse(turn, 201));

    await expect(
      chatService.sendMessage(42, "Analyze CVE-2026-1234", "test-token"),
    ).resolves.toEqual(turn);

    const [url, init] = requestAt();
    expect(url).toBe("/api/v1/chat/conversations/42/messages");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({
      content: "Analyze CVE-2026-1234",
    });
  });

  it("surfaces Backend error details without inventing a successful response", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({ detail: "NLP service is unavailable." }, 503),
    );

    await expect(
      chatService.sendMessage(42, "Analyze this asset", "test-token"),
    ).rejects.toMatchObject({
      name: "ApiError",
      message: "NLP service is unavailable.",
      status: 503,
    });
  });

  it("maps network failures to an explicit API connection error", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("network unavailable"));

    await expect(
      chatService.listConversations("test-token"),
    ).rejects.toBeInstanceOf(ApiError);

    try {
      await chatService.listConversations("test-token");
    } catch (error) {
      expect(error).toBeInstanceOf(ApiError);
      expect((error as ApiError).status).toBe(0);
      expect((error as Error).message).toContain("Unable to connect");
    }
  });
});

import { apiRequest } from "../../../lib/api";
import type { ChatContext, ChatMessage, ChatTurn, Conversation } from "../../../types/api";

export const chatService = {
  listConversations(token: string) {
    return apiRequest<Conversation[]>("/api/v1/chat/conversations", {}, token);
  },

  createConversation(token: string) {
    return apiRequest<Conversation>(
      "/api/v1/chat/conversations",
      { method: "POST", body: JSON.stringify({}) },
      token,
    );
  },

  getMessages(conversationId: number, token: string) {
    return apiRequest<ChatMessage[]>(
      `/api/v1/chat/conversations/${conversationId}/messages`,
      {},
      token,
    );
  },

  updateConversationContext(conversationId: number, context: ChatContext, token: string) {
    return apiRequest<Conversation>(
      `/api/v1/chat/conversations/${conversationId}/context`,
      { method: "PATCH", body: JSON.stringify(context) },
      token,
    );
  },

  sendMessage(conversationId: number, content: string, token: string, context?: ChatContext) {
    const payload = context ? { content, context } : { content };
    return apiRequest<ChatTurn>(
      `/api/v1/chat/conversations/${conversationId}/messages`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    );
  },
};

export interface User {
  id: number;
  email: string;
  full_name: string;
  role: string;
  is_active: boolean;
  created_at: string;
}

export interface AuthToken {
  access_token: string;
  token_type: string;
}

export interface Conversation {
  id: number;
  title: string;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface ChatMessage {
  id: number;
  conversation_id: number;
  sender: "user" | "assistant" | "system" | string;
  content: string;
  detected_intent?: string | null;
  extracted_entities?: Record<string, unknown> | null;
  created_at: string;
  nlp_metadata?: Record<string, unknown> | null;
}

export interface ChatTurn {
  conversation: Conversation;
  user_message: ChatMessage;
  assistant_message: ChatMessage;
}

# CyberPulse Chat API Contract

**Branch:** `yussef/platform-completion`  
**Status:** Backend routes, persistence flow, adapter validation and tests implemented.  
**NLP runtime:** Requires the separate NLP service to expose the HTTP contract below.

## Authentication

Every Chat route requires the existing JWT bearer token:

```http
Authorization: Bearer <access_token>
```

Conversation ownership is enforced by the authenticated Backend user. A client-supplied `user_id` is never used to decide ownership.

## Backend endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/chat/conversations` | Create a conversation |
| GET | `/api/v1/chat/conversations` | List current user's conversations |
| GET | `/api/v1/chat/conversations/{conversation_id}` | Retrieve an owned conversation |
| GET | `/api/v1/chat/conversations/{conversation_id}/messages` | Retrieve persisted message history |
| POST | `/api/v1/chat/conversations/{conversation_id}/messages` | Persist a user message, call NLP and persist the assistant response |

### Create a conversation

Request:

```json
{
  "title": "Apache server investigation"
}
```

The title is optional. When omitted or blank, the Backend uses `New Security Session`.

The Backend creates a separate opaque NLP conversation identifier (UUID string) in the conversation context. It is not derived from the integer database ID.

### Send a message

Request:

```json
{
  "content": "Analyze Apache 2.4.49"
}
```

The optional `conversation_id` field is accepted for compatibility and must match the URL ID when supplied. The optional legacy `user_id` field is ignored. The client-provided `context` is not trusted as the authoritative state; the Backend loads persisted context and message history.

Successful response shape:

```json
{
  "conversation": {
    "id": 42,
    "title": "Analyze Apache 2.4.49",
    "is_active": true,
    "created_at": "2026-12-12T12:00:00Z",
    "updated_at": "2026-12-12T12:00:01Z"
  },
  "user_message": {
    "id": 101,
    "conversation_id": 42,
    "sender": "user",
    "content": "Analyze Apache 2.4.49",
    "created_at": "2026-12-12T12:00:00Z"
  },
  "assistant_message": {
    "id": 102,
    "conversation_id": 42,
    "sender": "assistant",
    "content": "Response supplied by the configured NLP service.",
    "detected_intent": "ASSET_INFORMATION",
    "extracted_entities": {
      "items": []
    },
    "created_at": "2026-12-12T12:00:01Z"
  }
}
```

The values above illustrate the response shape; they are not production records.

## NLP service HTTP contract

Configuration:

| Variable | Meaning | Default |
|---|---|---|
| `NLP_SERVICE_URL` | Base URL for the NLP service | unset |
| `NLP_SERVICE_TIMEOUT_SECONDS` | Request timeout | `30` |
| `NLP_SERVICE_INFERENCE_PATH` | Inference endpoint path | `/api/v1/infer` |

The Backend sends a JSON POST request to `{NLP_SERVICE_URL}{NLP_SERVICE_INFERENCE_PATH}`.

Request shape:

```json
{
  "text": "Analyze Apache 2.4.49",
  "conversation_id": 42,
  "context": {
    "conversation_id": "opaque-nlp-conversation-uuid",
    "messages": [
      {"role": "user", "content": "Analyze Apache 2.4.49"}
    ],
    "active_entities": [],
    "metadata": {}
  }
}
```

Identifier rules:

- Outer `conversation_id` is the persisted Backend integer primary key.
- `context.conversation_id` is the opaque NLP-side string identifier.
- The two identifiers must never be cast into one another.

Expected NLP response shape:

```json
{
  "intent": "ASSET_INFORMATION",
  "intent_confidence": 0.92,
  "entities": [
    {
      "entity_id": "entity-1",
      "text": "Apache",
      "entity_type": "SOFTWARE",
      "start_char": 8,
      "end_char": 14,
      "confidence": 0.98
    }
  ],
  "relations": [],
  "updated_context": {
    "conversation_id": "opaque-nlp-conversation-uuid",
    "messages": [
      {"role": "user", "content": "Analyze Apache 2.4.49"}
    ],
    "active_entities": ["Apache"],
    "metadata": {}
  },
  "reply_text": "A real response produced by the NLP service.",
  "model_id": "intent-ner-re-model-version",
  "processing_status": "success"
}
```

The Backend validates entity IDs, exact original-text character offsets and relation endpoint IDs through the existing NLP adapter. The response must include a non-empty `reply_text` and an `updated_context` with the same opaque conversation ID as the request.

## Persistence and failure semantics

1. The Backend authenticates the user and verifies conversation ownership.
2. It persists the user message before calling NLP.
3. It builds context from persisted message history and stored context state.
4. It calls the configured NLP service and validates the structured result.
5. It persists the assistant message and updated context only after successful validation.

On NLP failure, the user message remains stored and no fabricated assistant message is created.

| HTTP status | Meaning |
|---|---|
| 422 | Empty message or mismatched conversation ID |
| 404 | Conversation does not exist or is not owned by the caller |
| 502 | Invalid or incomplete NLP response |
| 503 | NLP service is not configured or unavailable |
| 504 | NLP inference timed out |

## Known runtime dependency

The Backend Chat API is implemented and tested with an injected NLP client. Full end-to-end assistant responses require the separate Yussef NLP service to expose the documented `POST /api/v1/infer` endpoint and configure `NLP_SERVICE_URL`. Until then, conversation creation/history work, and sending a message persists the user message before returning the truthful service-unavailable response.

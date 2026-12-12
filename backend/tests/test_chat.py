import uuid

import pytest
from fastapi.testclient import TestClient

from app.database.session import SessionLocal
from app.main import app
from app.models.conversations_and_actions import Conversation, Message
from app.models.identity_and_assets import User
from app.services.nlp_client import (
    NLPServiceUnavailable,
    NLPServiceTimeout,
    get_nlp_inference_client,
)

client = TestClient(app)


class FakeNLPClient:
    def __init__(self):
        self.payloads = []
        self.fail_with_unavailable = False
        self.fail_with_timeout = False
        self.fail_with_runtime_error = False
        self.return_invalid_response = False

    def infer(self, payload):
        self.payloads.append(payload)

        if self.fail_with_unavailable:
            raise NLPServiceUnavailable("simulated unavailable service")
        if self.fail_with_timeout:
            raise NLPServiceTimeout("simulated timeout")
        if self.fail_with_runtime_error:
            raise RuntimeError("simulated internal NLP processing exception")
        if self.return_invalid_response:
            return {"intent": "ASSET_INFORMATION", "entities": "not-a-list"}

        text = payload["text"]
        opaque_id = payload["context"]["conversation_id"]
        entities = []
        if "Apache" in text:
            start = text.index("Apache")
            entities.append({
                "entity_id": "entity-apache",
                "text": "Apache",
                "entity_type": "SOFTWARE",
                "start_char": start,
                "end_char": start + len("Apache"),
                "confidence": 0.98,
            })

        return {
            "intent": "ASSET_INFORMATION",
            "intent_confidence": 0.92,
            "entities": entities,
            "relations": [],
            "updated_context": {
                "conversation_id": opaque_id,
                "messages": payload["context"]["messages"],
                "active_entities": ["Apache"] if entities else [],
                "metadata": {"last_intent": "ASSET_INFORMATION"},
            },
            "reply_text": "NLP response for the submitted message.",
            "model_id": "test-nlp-model",
            "processing_status": "success",
        }


@pytest.fixture
def user_factory():
    created_user_ids = []

    def create_user():
        email = f"chat-test-{uuid.uuid4().hex}@example.com"
        password = "ChatTestPassword123"

        registered = client.post(
            "/api/v1/auth/register",
            json={
                "email": email,
                "full_name": "Chat API Test User",
                "password": password,
            },
        )
        assert registered.status_code == 201

        login = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": password},
        )
        assert login.status_code == 200

        db = SessionLocal()
        try:
            user = db.query(User).filter(User.email == email).one()
            created_user_ids.append(user.id)
        finally:
            db.close()

        return {
            "id": created_user_ids[-1],
            "headers": {
                "Authorization": f"Bearer {login.json()['access_token']}"
            },
        }

    yield create_user

    db = SessionLocal()
    try:
        if created_user_ids:
            conversation_ids = [
                row[0]
                for row in db.query(Conversation.id).filter(
                    Conversation.user_id.in_(created_user_ids)
                ).all()
            ]
            if conversation_ids:
                db.query(Message).filter(
                    Message.conversation_id.in_(conversation_ids)
                ).delete(synchronize_session=False)
                db.query(Conversation).filter(
                    Conversation.id.in_(conversation_ids)
                ).delete(synchronize_session=False)

            db.query(User).filter(
                User.id.in_(created_user_ids)
            ).delete(synchronize_session=False)
            db.commit()
    finally:
        db.close()


@pytest.fixture
def authenticated_user(user_factory):
    return user_factory()


@pytest.fixture
def second_user(user_factory):
    return user_factory()


@pytest.fixture
def fake_nlp_client():
    fake = FakeNLPClient()
    app.dependency_overrides[get_nlp_inference_client] = lambda: fake
    yield fake
    app.dependency_overrides.pop(get_nlp_inference_client, None)


def create_conversation(headers, title=None):
    payload = {"title": title} if title is not None else {}
    response = client.post(
        "/api/v1/chat/conversations",
        headers=headers,
        json=payload,
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_create_and_list_conversations(authenticated_user):
    first = create_conversation(
        authenticated_user["headers"],
        "Asset investigation",
    )
    second = create_conversation(authenticated_user["headers"])

    response = client.get(
        "/api/v1/chat/conversations",
        headers=authenticated_user["headers"],
    )

    assert response.status_code == 200
    ids = {item["id"] for item in response.json()}
    assert {first["id"], second["id"]}.issubset(ids)
    assert first["title"] == "Asset investigation"
    assert second["title"] == "New Security Session"


def test_conversation_is_scoped_to_owner(
    authenticated_user,
    second_user,
):
    conversation = create_conversation(authenticated_user["headers"])

    response = client.get(
        f"/api/v1/chat/conversations/{conversation['id']}",
        headers=second_user["headers"],
    )

    assert response.status_code == 404


def test_send_message_persists_user_and_assistant_and_maps_context(
    authenticated_user,
    fake_nlp_client,
):
    conversation = create_conversation(authenticated_user["headers"])
    message_text = "Analyze Apache 2.4.49"

    response = client.post(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
        json={"content": message_text},
    )

    assert response.status_code == 201, response.text
    payload = response.json()

    assert payload["conversation"]["id"] == conversation["id"]
    assert payload["user_message"]["sender"] == "user"
    assert payload["user_message"]["content"] == message_text
    assert payload["assistant_message"]["sender"] == "assistant"
    assert payload["assistant_message"]["content"] == (
        "NLP response for the submitted message."
    )
    assert payload["assistant_message"]["detected_intent"] == (
        "ASSET_INFORMATION"
    )
    assert payload["assistant_message"]["extracted_entities"]["items"][0][
        "entity_id"
    ] == "entity-apache"

    sent_payload = fake_nlp_client.payloads[0]
    assert sent_payload["conversation_id"] == conversation["id"]
    assert isinstance(sent_payload["conversation_id"], int)
    assert isinstance(sent_payload["context"]["conversation_id"], str)
    assert sent_payload["context"]["conversation_id"] != str(
        conversation["id"]
    )
    assert sent_payload["context"]["messages"][-1] == {
        "role": "user",
        "content": message_text,
    }

    history = client.get(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
    )
    assert history.status_code == 200
    assert [item["sender"] for item in history.json()] == [
        "user",
        "assistant",
    ]


def test_nlp_unavailable_keeps_user_message_without_fake_assistant(
    authenticated_user,
    fake_nlp_client,
):
    fake_nlp_client.fail_with_unavailable = True
    conversation = create_conversation(authenticated_user["headers"])

    response = client.post(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
        json={"content": "Explain this CVE"},
    )

    assert response.status_code == 503

    history = client.get(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
    )
    assert history.status_code == 200
    assert len(history.json()) == 1
    assert history.json()[0]["sender"] == "user"

    # The opaque NLP conversation ID must survive an upstream failure.
    db = SessionLocal()
    try:
        stored = db.query(Conversation).filter(
            Conversation.id == conversation["id"]
        ).one()
        nlp_conversation_id = stored.context_state["nlp_conversation_id"]
    finally:
        db.close()

    assert isinstance(nlp_conversation_id, str)
    assert nlp_conversation_id

    fake_nlp_client.fail_with_unavailable = False
    retry = client.post(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
        json={"content": "Continue the investigation"},
    )
    assert retry.status_code == 201, retry.text
    assert fake_nlp_client.payloads[0]["context"]["conversation_id"] == (
        nlp_conversation_id
    )
    assert fake_nlp_client.payloads[1]["context"]["conversation_id"] == (
        nlp_conversation_id
    )


def test_nlp_timeout_keeps_user_message_without_assistant(
    authenticated_user,
    fake_nlp_client,
):
    fake_nlp_client.fail_with_timeout = True
    conversation = create_conversation(authenticated_user["headers"])

    response = client.post(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
        json={"content": "Check the affected version"},
    )
    assert response.status_code == 504

    history = client.get(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
    )
    assert history.status_code == 200
    assert [message["sender"] for message in history.json()] == ["user"]


def test_invalid_nlp_output_keeps_user_message_without_assistant(
    authenticated_user,
    fake_nlp_client,
):
    fake_nlp_client.return_invalid_response = True
    conversation = create_conversation(authenticated_user["headers"])

    response = client.post(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
        json={"content": "Explain this CVE"},
    )
    assert response.status_code == 502

    history = client.get(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
    )
    assert history.status_code == 200
    assert [message["sender"] for message in history.json()] == ["user"]


def test_unexpected_nlp_error_is_sanitized_and_user_message_is_saved(
    authenticated_user,
    fake_nlp_client,
):
    fake_nlp_client.fail_with_runtime_error = True
    conversation = create_conversation(authenticated_user["headers"])

    response = client.post(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
        json={"content": "Assess my web server"},
    )
    assert response.status_code == 502
    assert "simulated internal" not in response.text

    history = client.get(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
    )
    assert history.status_code == 200
    assert [message["sender"] for message in history.json()] == ["user"]


def test_user_cannot_send_message_to_another_users_conversation(
    authenticated_user,
    second_user,
    fake_nlp_client,
):
    conversation = create_conversation(authenticated_user["headers"])

    response = client.post(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=second_user["headers"],
        json={"content": "Try to access someone else's chat"},
    )

    assert response.status_code == 404
    assert fake_nlp_client.payloads == []


def test_message_request_cannot_change_conversation_id(
    authenticated_user,
    fake_nlp_client,
):
    conversation = create_conversation(authenticated_user["headers"])

    response = client.post(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
        json={
            "conversation_id": conversation["id"] + 1,
            "content": "Explain this CVE",
        },
    )

    assert response.status_code == 422
    assert fake_nlp_client.payloads == []


def test_user_id_in_message_body_is_not_used_for_ownership(
    authenticated_user,
    second_user,
    fake_nlp_client,
):
    conversation = create_conversation(authenticated_user["headers"])

    response = client.post(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
        json={
            "user_id": second_user["id"],
            "content": "Analyze Apache",
        },
    )

    assert response.status_code == 201, response.text

    db = SessionLocal()
    try:
        stored = db.query(Conversation).filter(
            Conversation.id == conversation["id"]
        ).one()
        assert stored.user_id == authenticated_user["id"]
    finally:
        db.close()


def test_chat_endpoints_require_authentication():
    response = client.get("/api/v1/chat/conversations")
    assert response.status_code in (401, 403)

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


# DAY3_ACTIVE_ASSET_CONTEXT_TEST

def test_chat_passes_owned_active_asset_to_day3_workflow(
    authenticated_user, fake_nlp_client, monkeypatch
):
    from app.api.routes import chat as chat_routes

    asset_response = client.post(
        "/api/v1/assets",
        headers=authenticated_user["headers"],
        json={"name": "Day3 Integration Asset", "asset_type": "server"},
    )
    assert asset_response.status_code == 201, asset_response.text
    asset_id = asset_response.json()["id"]
    conversation = create_conversation(authenticated_user["headers"])
    observed = {}

    def fake_workflow(db, **kwargs):
        observed.update(kwargs)
        return {
            "status": "assessed",
            "asset_id": asset_id,
            "cve_ids": ["CVE-2021-44228"],
            "findings": [{"finding_id": 987, "cve_id": "CVE-2021-44228"}],
            "summary": "Asset-linked test assessment result.",
        }

    monkeypatch.setattr(chat_routes, "run_day3_nlp_workflow", fake_workflow)
    response = client.post(
        f"/api/v1/chat/conversations/{conversation['id']}/messages",
        headers=authenticated_user["headers"],
        json={"content": "Analyze CVE-2021-44228", "context": {"active_asset_id": asset_id}},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert observed["asset_id"] == asset_id
    assert observed["user_id"] == authenticated_user["id"]
    assert "Asset-linked test assessment result." in body["assistant_message"]["content"]
    assert body["assistant_message"]["nlp_metadata"]["day3_workflow"]["status"] == "assessed"

    db = SessionLocal()
    try:
        stored = db.query(Conversation).filter(Conversation.id == conversation["id"]).one()
        assert stored.context_state["active_asset_id"] == asset_id
        assert stored.context_state["active_finding_id"] == 987

        # DAY3_CONTEXT_STATE_RESPONSE_TEST: clients can restore context from the conversation list.
        listed = client.get("/api/v1/chat/conversations", headers=authenticated_user["headers"])
        assert listed.status_code == 200, listed.text
        listed_conversation = next(item for item in listed.json() if item["id"] == conversation["id"])
        assert listed_conversation["context_state"]["active_asset_id"] == asset_id
        assert listed_conversation["context_state"]["active_finding_id"] == 987
    finally:
        db.close()

    deleted = client.delete(f"/api/v1/assets/{asset_id}", headers=authenticated_user["headers"])
    assert deleted.status_code == 204, deleted.text

# DAY3_CONVERSATION_ASSET_SWITCH_TEST

def test_chat_asset_context_isolated_between_conversations(
    authenticated_user, fake_nlp_client, monkeypatch
):
    """Conversation A keeps Asset A; a new B starts empty and keeps Asset B."""
    from app.api.routes import chat as chat_routes

    headers = authenticated_user["headers"]

    asset_a_response = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"name": "Day3 Context Asset A", "asset_type": "server"},
    )
    assert asset_a_response.status_code == 201, asset_a_response.text
    asset_a_id = asset_a_response.json()["id"]

    asset_b_response = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"name": "Day3 Context Asset B", "asset_type": "server"},
    )
    assert asset_b_response.status_code == 201, asset_b_response.text
    asset_b_id = asset_b_response.json()["id"]
    assert asset_a_id != asset_b_id

    # Keep this test focused on conversation-context persistence, not the
    # external Day 3 intelligence providers.
    monkeypatch.setattr(
        chat_routes,
        "run_day3_nlp_workflow",
        lambda db, **kwargs: {"status": "context_only", "asset_id": kwargs.get("asset_id")},
    )

    conversation_a = create_conversation(headers)
    conversation_b = create_conversation(headers)
    conversation_a_id = conversation_a["id"]
    conversation_b_id = conversation_b["id"]

    # Select Asset A in Conversation A.
    response_a = client.post(
        f"/api/v1/chat/conversations/{conversation_a_id}/messages",
        headers=headers,
        json={
            "content": "Keep this conversation linked to its selected asset.",
            "context": {"active_asset_id": asset_a_id},
        },
    )
    assert response_a.status_code == 201, response_a.text

    # A newly created conversation must not inherit Asset A. Explicit null
    # mirrors the frontend's "No asset selected" value on New Chat.
    response_b_empty = client.post(
        f"/api/v1/chat/conversations/{conversation_b_id}/messages",
        headers=headers,
        json={
            "content": "This is a new investigation with no asset selected.",
            "context": {"active_asset_id": None},
        },
    )
    assert response_b_empty.status_code == 201, response_b_empty.text
    empty_state = response_b_empty.json()["conversation"].get("context_state") or {}
    assert empty_state.get("active_asset_id") is None, empty_state

    # Select Asset B in Conversation B.
    response_b_selected = client.post(
        f"/api/v1/chat/conversations/{conversation_b_id}/messages",
        headers=headers,
        json={
            "content": "Link this conversation to its own asset.",
            "context": {"active_asset_id": asset_b_id},
        },
    )
    assert response_b_selected.status_code == 201, response_b_selected.text

    # Fetch the conversation list again, as the frontend does when restoring
    # the selected conversation, and verify that each keeps its own context.
    listing = client.get("/api/v1/chat/conversations", headers=headers)
    assert listing.status_code == 200, listing.text
    payload = listing.json()
    if isinstance(payload, dict):
        rows = payload.get("items", payload.get("conversations", payload.get("data", [])))
    else:
        rows = payload
    assert isinstance(rows, list), f"Unexpected conversations response: {payload!r}"
    by_id = {row["id"]: row for row in rows}
    assert conversation_a_id in by_id, f"Conversation A missing from list: {payload!r}"
    assert conversation_b_id in by_id, f"Conversation B missing from list: {payload!r}"

    state_a = by_id[conversation_a_id].get("context_state") or {}
    state_b = by_id[conversation_b_id].get("context_state") or {}
    assert state_a.get("active_asset_id") == asset_a_id, state_a
    assert state_b.get("active_asset_id") == asset_b_id, state_b
    assert state_a.get("active_asset_id") != state_b.get("active_asset_id")

    # Leave no temporary Assets behind. The authenticated_user test fixture
    # owns the disposable user and its test data lifecycle.
    for asset_id in (asset_a_id, asset_b_id):
        deleted = client.delete(f"/api/v1/assets/{asset_id}", headers=headers)
        assert deleted.status_code in (204, 404), deleted.text

# DAY3_IMMEDIATE_ASSET_CONTEXT_TEST

def test_patch_conversation_context_persists_asset_without_sending_message(authenticated_user):
    headers = authenticated_user["headers"]
    asset_response = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"name": "Day3 Immediate Context Asset", "asset_type": "server"},
    )
    assert asset_response.status_code == 201, asset_response.text
    asset_id = asset_response.json()["id"]
    conversation = create_conversation(headers)
    conversation_id = conversation["id"]

    selected = client.patch(
        f"/api/v1/chat/conversations/{conversation_id}/context",
        headers=headers,
        json={"active_asset_id": asset_id},
    )
    assert selected.status_code == 200, selected.text
    assert selected.json()["context_state"]["active_asset_id"] == asset_id

    listing = client.get("/api/v1/chat/conversations", headers=headers)
    assert listing.status_code == 200, listing.text
    rows = listing.json()
    if isinstance(rows, dict):
        rows = rows.get("items", rows.get("conversations", rows.get("data", [])))
    stored = next(item for item in rows if item["id"] == conversation_id)
    assert stored["context_state"]["active_asset_id"] == asset_id

    cleared = client.patch(
        f"/api/v1/chat/conversations/{conversation_id}/context",
        headers=headers,
        json={"active_asset_id": None},
    )
    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["context_state"]["active_asset_id"] is None

    deleted = client.delete(f"/api/v1/assets/{asset_id}", headers=headers)
    assert deleted.status_code == 204, deleted.text

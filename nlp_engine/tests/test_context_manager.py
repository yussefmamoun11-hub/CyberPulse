from nlp_engine.context.manager import ConversationContextManager
from nlp_engine.context.schema import ConversationContext, ConversationMessage


def test_context_preserves_opaque_id_metadata_and_limits_history():
    manager = ConversationContextManager(max_messages=4, max_active_entities=2)
    context = ConversationContext(
        conversation_id="opaque-uuid-not-db-id",
        messages=[ConversationMessage(role="user", content="old question")],
        active_entities=["OpenSSH"],
        metadata={"tenant": {"key": "value"}},
    )
    updated = manager.update(
        context,
        user_text="Check CVE-2024-12345",
        assistant_text="Extracted CVE.",
        active_entities=["OpenSSH", "CVE-2024-12345", "192.0.2.1"],
        intent="vulnerability_lookup",
        model_id="baseline-v1",
    )
    assert updated.conversation_id == "opaque-uuid-not-db-id"
    assert updated.metadata["tenant"] == {"key": "value"}
    assert updated.metadata["last_intent"] == "vulnerability_lookup"
    assert len(updated.messages) == 3
    assert updated.active_entities == ["CVE-2024-12345", "192.0.2.1"]


def test_does_not_duplicate_current_user_message():
    context = ConversationContext(
        conversation_id="nlp-123",
        messages=[ConversationMessage(role="user", content="hello")],
    )
    updated = ConversationContextManager().update(
        context,
        user_text="hello",
        assistant_text="hi",
        active_entities=[],
        intent="general_cybersecurity",
        model_id="baseline-v1",
    )
    assert [m.role for m in updated.messages] == ["user", "assistant"]

import { useEffect, useRef, useState, type FormEvent } from "react";
import { useAuth } from "../../app/providers/AuthProvider";
import { ErrorState } from "../../components/common/ErrorState";
import { LoadingState } from "../../components/common/LoadingState";
import { ApiError } from "../../lib/api";
import type { ChatMessage, Conversation } from "../../types/api";
import { chatService } from "./services/chatService";

function formatTime(value: string) {
  return new Intl.DateTimeFormat(undefined, {
    hour: "2-digit",
    minute: "2-digit",
  }).format(new Date(value));
}

export function ChatPage() {
  const { token } = useAuth();
  const [conversations, setConversations] = useState<Conversation[]>([]);
  const [activeConversation, setActiveConversation] = useState<Conversation | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [draft, setDraft] = useState("");
  const [loadingConversations, setLoadingConversations] = useState(true);
  const [loadingMessages, setLoadingMessages] = useState(false);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");
  const messageEndRef = useRef<HTMLDivElement>(null);

  async function openConversation(conversation: Conversation) {
    if (!token) return;
    setActiveConversation(conversation);
    setMessages([]);
    setLoadingMessages(true);
    setError("");
    try {
      const history = await chatService.getMessages(conversation.id, token);
      setMessages(history);
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to load conversation history.",
      );
    } finally {
      setLoadingMessages(false);
    }
  }

  useEffect(() => {
    let cancelled = false;

    async function loadConversations() {
      if (!token) return;
      setLoadingConversations(true);
      try {
        const data = await chatService.listConversations(token);
        if (cancelled) return;
        setConversations(data);
        if (data.length > 0) {
          setActiveConversation(data[0]);
          setLoadingMessages(true);
          const history = await chatService.getMessages(data[0].id, token);
          if (!cancelled) setMessages(history);
        }
      } catch (caught) {
        if (!cancelled) {
          setError(
            caught instanceof ApiError
              ? caught.message
              : "Unable to load your conversations.",
          );
        }
      } finally {
        if (!cancelled) {
          setLoadingConversations(false);
          setLoadingMessages(false);
        }
      }
    }

    void loadConversations();
    return () => {
      cancelled = true;
    };
  }, [token]);

  useEffect(() => {
    messageEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, sending]);

  async function handleNewConversation() {
    if (!token) return;
    setError("");
    try {
      const created = await chatService.createConversation(token);
      setConversations((current) => [created, ...current]);
      setActiveConversation(created);
      setMessages([]);
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to create a conversation.",
      );
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const content = draft.trim();
    if (!token || !activeConversation || !content || sending) return;

    setDraft("");
    setSending(true);
    setError("");

    try {
      const turn = await chatService.sendMessage(
        activeConversation.id,
        content,
        token,
      );
      setMessages((current) => [
        ...current,
        turn.user_message,
        turn.assistant_message,
      ]);
      setConversations((current) =>
        current
          .map((item) =>
            item.id === turn.conversation.id ? turn.conversation : item,
          )
          .sort((a, b) => b.updated_at.localeCompare(a.updated_at)),
      );
      setActiveConversation(turn.conversation);
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "The message could not be processed.",
      );
      // The Backend persists the user message before NLP inference. Reload
      // history after an upstream failure so the submitted message remains visible.
      try {
        const history = await chatService.getMessages(
          activeConversation.id,
          token,
        );
        setMessages(history);
      } catch {
        // Keep the original send error visible.
      }
    } finally {
      setSending(false);
    }
  }

  return (
    <div className="flex h-[calc(100vh-66px)] min-h-[560px] flex-col">
      <div className="grid min-h-0 flex-1 md:grid-cols-[280px_minmax(0,1fr)]">
        <aside className="flex max-h-56 flex-col border-b border-cyber-border bg-[#111523]/80 md:max-h-none md:border-b-0 md:border-r">
          <div className="flex items-center justify-between px-4 py-4">
            <p className="text-xs font-semibold uppercase tracking-[0.18em] text-cyber-muted">
              Conversations
            </p>
            <button
              type="button"
              onClick={handleNewConversation}
              className="rounded-lg bg-violet-400/10 px-3 py-2 text-xs font-semibold text-violet-200 transition hover:bg-cyan-400/20"
            >
              + New chat
            </button>
          </div>

          <div className="min-h-0 flex-1 space-y-1 overflow-y-auto px-3 pb-4">
            {loadingConversations ? (
              <LoadingState label="Loading chats..." />
            ) : conversations.length === 0 ? (
              <p className="px-3 py-6 text-xs leading-5 text-cyber-muted">
                No conversations yet. Start a new chat to begin an investigation.
              </p>
            ) : (
              conversations.map((conversation) => (
                <button
                  type="button"
                  key={conversation.id}
                  onClick={() => void openConversation(conversation)}
                  className={`w-full rounded-xl px-3 py-3 text-left transition ${activeConversation?.id === conversation.id ? "bg-violet-400/10 text-violet-100" : "text-slate-400 hover:bg-white/5 hover:text-slate-100"}`}
                >
                  <span className="block truncate text-sm font-medium">
                    {conversation.title}
                  </span>
                  <span className="mt-1 block text-[11px] text-cyber-muted">
                    {formatTime(conversation.updated_at)}
                  </span>
                </button>
              ))
            )}
          </div>
        </aside>

        <section className="flex min-h-0 flex-col">
          {error && (
            <div className="px-5 pt-4">
              <ErrorState message={error} />
            </div>
          )}

          <div className="min-h-0 flex-1 overflow-y-auto px-4 py-6 sm:px-8">
            {!activeConversation ? (
              <div className="flex h-full flex-col items-center justify-center text-center">
                <div className="grid size-14 place-items-center rounded-2xl border border-cyber-border bg-[#111523] text-2xl text-violet-300">
                  ✦
                </div>
                <h2 className="mt-5 text-lg font-semibold">Start a security investigation</h2>
                <p className="mt-2 max-w-md text-sm leading-6 text-cyber-muted">
                  Create a conversation to analyze an asset, understand a CVE,
                  or investigate software exposure using the connected NLP service.
                </p>
                <button
                  type="button"
                  onClick={handleNewConversation}
                  className="mt-5 rounded-xl bg-violet-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-violet-300"
                >
                  Create conversation
                </button>
              </div>
            ) : loadingMessages ? (
              <LoadingState label="Loading conversation history..." />
            ) : messages.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center text-center">
                <p className="text-sm font-medium text-slate-200">
                  {activeConversation.title}
                </p>
                <p className="mt-2 text-sm text-cyber-muted">
                  Ask a question to begin this investigation.
                </p>
              </div>
            ) : (
              <div className="mx-auto flex max-w-3xl flex-col gap-5">
                {messages.map((message) => (
                  <article
                    key={message.id}
                    className={`flex gap-3 ${message.sender === "user" ? "flex-row-reverse" : "flex-row"}`}
                  >
                    <div
                      className={`grid size-8 shrink-0 place-items-center rounded-xl text-xs font-bold ${message.sender === "user" ? "bg-slate-700 text-slate-100" : "bg-violet-400/10 text-violet-300"}`}
                    >
                      {message.sender === "user" ? "U" : "AI"}
                    </div>
                    <div
                      className={`max-w-[85%] rounded-2xl px-4 py-3 ${message.sender === "user" ? "bg-violet-400/10 text-violet-50" : "border border-cyber-border bg-[#111523] text-slate-200"}`}
                    >
                      <p className="whitespace-pre-wrap text-sm leading-6">
                        {message.content}
                      </p>
                      {message.detected_intent && (
                        <p className="mt-3 border-t border-white/10 pt-2 text-[10px] uppercase tracking-[0.14em] text-cyber-muted">
                          Intent · {message.detected_intent}
                        </p>
                      )}
                    </div>
                  </article>
                ))}
                {sending && (
                  <div
                    className="flex items-center gap-3 text-xs text-cyber-muted"
                    role="status"
                  >
                    <span className="size-2 animate-pulse rounded-full bg-violet-500" />
                    CyberPulse is analyzing your message...
                  </div>
                )}
                <div ref={messageEndRef} />
              </div>
            )}
          </div>

          <form
            onSubmit={handleSubmit}
            className="border-t border-cyber-border bg-[#111523]/80 px-4 py-4 sm:px-8"
          >
            <div className="mx-auto flex max-w-3xl items-end gap-3 rounded-2xl border border-cyber-border bg-[#080a11] p-2 focus-within:border-violet-400/60">
              <textarea
                rows={1}
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" && !event.shiftKey) {
                    event.preventDefault();
                    event.currentTarget.form?.requestSubmit();
                  }
                }}
                disabled={!activeConversation || sending}
                placeholder={
                  activeConversation
                    ? "Ask about an asset, CVE, product or version..."
                    : "Create a conversation to start"
                }
                className="max-h-36 min-h-11 flex-1 resize-y bg-transparent px-3 py-3 text-sm text-slate-100 outline-none placeholder:text-slate-600 disabled:cursor-not-allowed"
              />
              <button
                type="submit"
                disabled={!activeConversation || !draft.trim() || sending}
                className="mb-1 rounded-xl bg-violet-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-violet-300 disabled:cursor-not-allowed disabled:opacity-40"
              >
                {sending ? "..." : "Send"}
              </button>
            </div>
            <p className="mx-auto mt-2 max-w-3xl text-[10px] text-cyber-muted">
              Enter to send · Shift + Enter for a new line
            </p>
          </form>
        </section>
      </div>
    </div>
  );
}

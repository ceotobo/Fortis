"""Tests for S2-F11: chat prompts are trimmed by token budget, not message count."""
import pytest
from fastapi.testclient import TestClient

from engine.context_budget import PER_MESSAGE_OVERHEAD, ContextTooLong, fit_messages


def words(n):
    """A message of n tokens under the test counter (one token per word)."""
    return " ".join(["w"] * n)


def count(text):
    return len(text.split())


def chat(history_sizes, question=100, system=200):
    msgs = [{"role": "system", "content": words(system)}]
    for i, n in enumerate(history_sizes):
        msgs.append({"role": "user" if i % 2 == 0 else "assistant", "content": words(n)})
    msgs.append({"role": "user", "content": words(question)})
    return msgs


def test_short_chat_is_unchanged():
    msgs = chat([50] * 16)
    r = fit_messages(msgs, n_ctx=8192, max_tokens=2048, count=count)
    assert r.messages == msgs and r.dropped == 0 and r.max_tokens == 2048


def test_s2_f11_scenario_now_fits():
    # 16 history messages of ~600 tokens plus a 2,000-token RAG context: the
    # old 16-message window sent about 12,000 tokens to an 8,192 window.
    msgs = chat([600] * 16, question=2000)
    before = sum(count(m["content"]) + PER_MESSAGE_OVERHEAD for m in msgs)
    assert before + 2048 > 8192
    r = fit_messages(msgs, n_ctx=8192, max_tokens=2048, count=count)
    assert r.prompt_tokens + r.max_tokens <= 8192
    assert r.max_tokens == 2048
    assert r.dropped > 0


def test_oldest_messages_are_dropped_first_and_ends_are_kept():
    msgs = chat([1000, 1000, 1000, 1000, 10, 10], question=3000)
    r = fit_messages(msgs, n_ctx=8192, max_tokens=2048, count=count)
    assert r.messages[0] == msgs[0]            # system persona kept
    assert r.messages[-1] == msgs[-1]          # current question kept
    assert r.messages[1:-1] == msgs[1 + r.dropped:-1]  # newest history kept, in order


def test_history_never_starts_with_an_orphan_answer():
    msgs = chat([3000, 3000, 100, 100], question=100)
    r = fit_messages(msgs, n_ctx=8192, max_tokens=2048, count=count)
    assert r.messages[1]["role"] == "user"


def test_answer_reserve_shrinks_when_question_is_long():
    msgs = chat([500, 500], question=6500)
    r = fit_messages(msgs, n_ctx=8192, max_tokens=2048, count=count)
    assert r.dropped == 2
    assert 512 <= r.max_tokens < 2048
    assert r.prompt_tokens + r.max_tokens <= 8192


def test_impossible_prompt_gives_a_clear_error():
    with pytest.raises(ContextTooLong, match="too long for the model"):
        fit_messages(chat([], question=8000), n_ctx=8192, max_tokens=2048, count=count)


def test_stream_route_explains_instead_of_crashing(monkeypatch):
    import core.routers.chat as chat_router
    from server.app import app

    async def too_long(messages, temperature=0.2):
        raise ContextTooLong("This question and the document context it needs are too long for the model")
        yield  # pragma: no cover (makes this an async generator)

    monkeypatch.setattr(chat_router, "chat_stream", too_long)
    with TestClient(app) as c:
        eng = c.post("/engagements", json={"client_name": "T", "engagement_name": "budget"}).json()
        r = c.post("/chat/stream", json={"engagement_id": eng["id"], "message": "what are the risks?"})
    assert r.status_code == 200
    assert "too long for the model" in r.text


def test_chat_route_returns_413_not_500(monkeypatch):
    import core.routers.chat as chat_router
    from server.app import app

    async def too_long(messages, **kw):
        raise ContextTooLong("too long for the model")

    monkeypatch.setattr(chat_router, "chat", too_long)
    with TestClient(app) as c:
        eng = c.post("/engagements", json={"client_name": "T", "engagement_name": "budget2"}).json()
        r = c.post("/chat", json={"engagement_id": eng["id"], "message": "what are the risks?"})
    assert r.status_code == 413
    assert "too long for the model" in r.json()["detail"]


def test_engine_trims_before_calling_the_model():
    """The real engine path: _complete() must fit the prompt using the model's
    own tokenizer and n_ctx before create_chat_completion is called."""
    from engine import llama_engine

    class FakeLlama:
        def __init__(self):
            self.sent = None

        def n_ctx(self):
            return 8192

        def tokenize(self, data, add_bos=False, special=True):
            return data.split()

        def create_chat_completion(self, messages, max_tokens, **kw):
            self.sent = (messages, max_tokens)
            return {"choices": [{"message": {"content": "ok"}}]}

    llm = FakeLlama()
    msgs = chat([600] * 16, question=2000)
    llama_engine._complete(llm, msgs, 0.2, 2048)
    sent, reserve = llm.sent
    total = sum(len(m["content"].split()) + PER_MESSAGE_OVERHEAD for m in sent)
    assert total + reserve <= 8192
    assert sent[0] == msgs[0] and sent[-1] == msgs[-1]
    assert len(sent) < len(msgs)


def test_a_small_answer_limit_chosen_by_the_caller_is_kept():
    r = fit_messages(chat([10]), n_ctx=8192, max_tokens=0, count=count)
    assert r.max_tokens == 0

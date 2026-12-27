"""
Fit a chat prompt into the model's context window (S2-F11).

Before this, history was limited to the last 16 messages regardless of their
length (core/rag.py). A few long answers (a document review, a report, a big
table) pushed the prompt past n_ctx=8192, and llama.cpp raised
"Requested tokens (8794) exceed context window of 8192", which the user saw
as "Internal Server Error".

fit_messages() is called just before the model, where the real tokenizer is
available, so the budget is exact rather than a 4-characters-per-token guess:

1. Count every message with the model's tokenizer, plus a small per-message
   overhead for the chat template.
2. Drop the oldest history messages until prompt + reserved answer tokens
   fit. The system message and the final (current) user message are always
   kept. A history that would start with an assistant message after
   trimming loses that message too, so turns stay paired.
3. If the current question alone is still too long, reduce the answer
   reservation, but not below min_reserve (or the caller's own smaller limit).
4. If it still cannot fit, raise ContextTooLong with a message the user can
   act on.

The function takes the token counter as an argument, so it is tested without
loading a model (desktop/tests/test_context_budget.py).
"""
from dataclasses import dataclass
from typing import Callable, Dict, List

# Tokens the chat template adds around each message (role markers, newlines).
PER_MESSAGE_OVERHEAD = 8


class ContextTooLong(ValueError):
    pass


@dataclass
class FitResult:
    messages: List[Dict[str, str]]
    max_tokens: int          # answer tokens actually reserved
    dropped: int             # history messages removed
    prompt_tokens: int


def fit_messages(
    messages: List[Dict[str, str]],
    n_ctx: int,
    max_tokens: int,
    count: Callable[[str], int],
    min_reserve: int = 512,
) -> FitResult:
    if not messages:
        return FitResult([], max_tokens, 0, 0)

    def size(m: Dict[str, str]) -> int:
        return count(m.get("content") or "") + PER_MESSAGE_OVERHEAD

    head = [messages[0]] if messages[0].get("role") == "system" else []
    body = messages[len(head):]
    last, history = body[-1:], body[:-1]

    sizes = [size(m) for m in history]
    fixed = sum(size(m) for m in head + last)
    total = fixed + sum(sizes)

    dropped = 0
    while history and total + max_tokens > n_ctx:
        total -= sizes.pop(0)
        history.pop(0)
        dropped += 1
    # Keep turns paired: history should not start with an orphan answer.
    while history and history[0].get("role") == "assistant":
        total -= sizes.pop(0)
        history.pop(0)
        dropped += 1

    reserve = max_tokens
    floor = min(min_reserve, max_tokens)  # a caller may ask for fewer on purpose
    if total + reserve > n_ctx:
        reserve = n_ctx - total
    if reserve < floor:
        raise ContextTooLong(
            f"This question and the document context it needs are too long for the model "
            f"({total} tokens; the limit is {n_ctx} including at least {min_reserve} for the answer). "
            f"Ask about a smaller part of the document, or start a new chat."
        )
    return FitResult(head + history + last, reserve, dropped, total)

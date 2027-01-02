"""
E2: whole-document review for questions that need the whole document (S2-F08).

Retrieval sends the model the top TOP_K_USER_DOC (6) chunks. That is right for
a narrow question ("what does section 3.4 say?"), but wrong for a coverage or
gap question ("what is missing from this policy?"): large-policy-document.txt
has 9 chunks, so three sections are never seen, and the model reported topics
in those sections as missing (FT-13; baseline v1.1: a false "missing" claim in
56% of broad reviews).

For questions that need the whole document, every chunk of every uploaded
document is sent, in order and with chunk overlap removed, if it fits the
token budget. If it does not fit, retrieval is used as before, but the model is
told it only has excerpts and must not call a topic missing.
"""
import re
from typing import List, Optional, Tuple

from .config import settings
from .token_utils import count_tokens

# Questions about coverage, gaps or absence (including yes/no "does the policy
# require X?", where the answer may be "no"), or asking for a review or summary
# of a whole document. Narrow lookups do not match and keep normal retrieval.
# Note: these patterns were refined after reading the fortis_eval v1.1
# questions; desktop/tests/test_whole_doc.py also checks phrasings that are
# not in the dataset.
_WHOLE_DOC = re.compile(
    r"\b(?:"
    r"gaps?|missing|lack(?:s|ing)?|absent|absence|omit(?:s|ted)?|not (?:covered|addressed|included|mentioned)|"
    r"fail(?:s|ed)? to (?:address|cover|include|mention|define|require|specify)|"
    r"does(?:n't| not)? (?:it|(?:the|this|our|my) (?:policy|document|standard|procedure|file)) "
    r"(?:cover|address|include|mention|have|contain|say anything|require|define|specify|state|set out|describe)|"
    r"across (?:the|all|my|our|these) (?:documents|files|uploads)|"
    r"(?:is|are) there any|covers?|coverage|"
    r"review (?:the|this|my|our) (?:whole |entire |full )?(?:policy|document|standard|procedure|file)|"
    r"(?:summari[sz]e|assess|evaluate|audit|critique) (?:the|this|my|our) (?:whole |entire |full )?"
    r"(?:policy|document|standard|procedure|file)|"
    r"(?:whole|entire|full|complete) (?:policy|document|standard|procedure|file)|"
    r"every (?:section|part)|all (?:sections|parts|areas)|overall|weak(?:ness|nesses|est)|strengths?"
    r")\b",
    re.IGNORECASE,
)


def needs_whole_document(question: str) -> bool:
    return bool(question and _WHOLE_DOC.search(question))


_HEADER = re.compile(r"^\[From [^\]\n]*\]\n")


def _strip_header(chunk: str) -> str:
    """Remove the "[From file — pages …]" label ingestion adds to each chunk
    (core/ingestion.py); the whole document gets one label instead."""
    return _HEADER.sub("", chunk, count=1)


def _strip_overlap(previous: str, current: str, max_chars: int = 800) -> str:
    """Remove the start of *current* that repeats the end of *previous*
    (chunks overlap by CHUNK_OVERLAP_TOKENS)."""
    limit = min(len(previous), len(current), max_chars)
    for k in range(limit, 20, -1):
        if previous.endswith(current[:k]):
            return current[k:].lstrip()
    return current


def full_documents(engagement_id: str, budget_tokens: int) -> Tuple[Optional[List[Tuple[str, str]]], int]:
    """[(filename, full text)] for every uploaded document if the total fits
    budget_tokens, else (None, total tokens)."""
    from . import vectorstore
    docs, total = [], 0
    for name in vectorstore.list_engagement_files(engagement_id):
        chunks = [_strip_header(c) for c in vectorstore.get_document_chunks(engagement_id, name)]
        text = chunks[0] if chunks else ""
        for prev, cur in zip(chunks, chunks[1:]):
            text += "\n" + _strip_overlap(prev, cur)
        docs.append((name, text))
        total += count_tokens(text)
    if not docs or total > budget_tokens:
        return None, total
    return docs, total


FULL_INSTRUCTION = (
    " The complete uploaded documents are included above, every section in order. "
    "Before saying that a topic is missing or not covered, check every section; when a "
    "topic is covered, cite the section number where it appears. Be concise: list each "
    "gap once, most important first, at most 8."
)
PARTIAL_INSTRUCTION = (
    " Only excerpts of the uploaded documents are shown above, not the whole document. "
    "Do not say that a topic is missing or not covered; say it was not found in the "
    "excerpts reviewed."
)

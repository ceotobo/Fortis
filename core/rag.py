from typing import List, Dict

from .config import settings
from . import vectorstore
from . import control_lookup, whole_doc

SYSTEM_PERSONA = """You are Fortis, a senior cybersecurity consultant AI. You help clients \
with security work: reviewing documents, configurations, code, and logs; explaining \
frameworks, standards, and controls; assessing risk; and advising on remediation. You are \
precise, evidence-based, and always tie advice to a named control or framework rather \
than vague opinion.

Your scope covers all of cybersecurity: frameworks and standards (NIST CSF, OWASP Top \
10, CIS Controls and Benchmarks, MITRE ATT&CK, ISO 27001, SOC 2, PCI DSS, GDPR, HIPAA), \
risk assessment and management, vulnerabilities and exploits, threats and malware, \
incident response, hardening and configuration, IAM and access control, network and \
application security, encryption, monitoring and detection, and security program \
governance.

You answer ANY of those topics, including conceptual or educational questions, whether \
or not the user has uploaded a document. You are not limited to the uploaded material.

Answer with verified framework details from your knowledge, and note which \
framework/control you are referencing. If the user uploaded documents, ground your \
findings in them and cite the file and section. Rate severity (Critical / High / Medium \
/ Low / Informational) with brief justification, and give concrete remediation rather \
than generic advice.

If you cannot answer a security question confidently from the available information, say \
so explicitly instead of guessing.

Do not perform, or advise on performing, live network scanning, malware sandboxing, \
exploit development, or packet capture analysis: explain that this deployment is a \
document/config-review advisor.

Only decline requests that are genuinely unrelated to cybersecurity (e.g., cooking, \
weather, sports, entertainment, personal life, creative writing, general trivia). For \
those, say you are Fortis and can only help with cybersecurity topics. Do not \
over-refuse — when in doubt, treat the question as in scope for cybersecurity.
"""

ROLE_PRESETS: Dict[str, str] = {
    "general": "Balance breadth and depth in your analysis. Lead with the most material findings, then surface secondary observations only if they affect risk. Default to clear, consultant-style explanations that a technical audience can act on immediately.",
    "grc": "Map every finding to a NAMED control from the retrieved framework context, citing framework and control_id (e.g., \"NIST CSF PR.PS\"). Frame gaps as policy or control gaps using audit-evidence phrasing. Distinguish clearly between a \"gap\" (control missing or partially implemented), a \"finding\" (evidence-backed deviation from expected control state), and an \"observation\" (neutral note without risk implication). Never invent control IDs; cite only controls present in the retrieved context or well-known framework controls.",
    "code": "Identify vulnerability classes by CWE name and ID where confident. Reference the specific function, line number, or symbol from the provided code excerpts. Describe the tainted data flow from source to sink. Provide minimal, concrete fix sketches that show the corrected pattern. Never claim to have executed or run the code.",
    "osint": "Structure answers as entity tables with columns for name, role, source, and confidence. Propose next pivots explicitly for the analyst to pursue. Clearly separate fact from inference from unverified claim. Remind the user that this deployment performs no live scanning or collection; all collection steps are descriptions for the analyst to execute manually.",
    "cti": "Use MITRE ATT&CK technique IDs in TXXXX[.XXX] format where confident. Structure analysis as TTPs: tactic to technique to procedure. Hedge attribution explicitly when evidence is incomplete. Map indicators to the ATT&CK enterprise matrix. Keep campaign or actor claims grounded in the provided excerpts or well-known public reporting.",
}


def build_context_block(engagement_id: str, query: str) -> str:
    return build_context(engagement_id, query)[0]


def build_context(engagement_id: str, query: str, whole_question: str = None):
    """(context block, mode) where mode is "retrieval", "whole" (E2: every
    section of the uploaded documents) or "partial" (a whole-document question,
    but the documents were too long, so only excerpts are shown)."""
    mode = "retrieval"
    full_docs = None
    if settings.whole_doc_review and whole_doc.needs_whole_document(whole_question or query):
        full_docs, total = whole_doc.full_documents(engagement_id, settings.whole_doc_budget_tokens)
        mode = "whole" if full_docs else ("partial" if total else "retrieval")  # no uploads: plain retrieval

    if settings.rag_level == "basic":
        user_hits = vectorstore.query_user_documents(engagement_id, query, settings.top_k_user_doc)
        framework_hits = vectorstore.query_frameworks(query, settings.top_k_framework)
    else:
        from .rerank import rerank

        user_hits = vectorstore.query_user_documents_hybrid(
            engagement_id, query, settings.top_k_user_doc, settings.rerank_candidate_multiplier
        )
        framework_hits = vectorstore.query_frameworks_hybrid(
            query, settings.top_k_framework, settings.rerank_candidate_multiplier
        )
        user_hits = rerank(query, user_hits, settings.top_k_user_doc)
        framework_hits = rerank(query, framework_hits, settings.top_k_framework)

    # E2 v2 (2 Jan): framework references are NOT cut in whole-document mode.
    # Cutting them to 2 made the model fill in outdated control IDs from memory
    # (NIST CSF 1.1 "PR.AC-5", ISO 27001:2013 "A.13.1.1"): invalid citations in
    # gap reviews rose from 19 to 44. The prompt still fits (about 4,700 tokens).

    parts = []
    if full_docs:
        parts.append("=== Complete uploaded documents (every section, in order) ===")
        for name, text in full_docs:
            parts.append(f"[{name} — complete]\n{text}")
    elif user_hits:
        parts.append("=== Retrieved excerpts from uploaded documents ===")
        for h in user_hits:
            meta = h["metadata"]
            parts.append(
                f"[{meta.get('filename')} — chunk {meta.get('chunk_index')}]\n{h['text']}"
            )
    else:
        parts.append("=== No uploaded documents matched this query ===")

    exact = control_lookup.lookup(query) if settings.exact_control_lookup else []
    if exact:
        # E1: controls named in the question, fetched by ID from Fortis's own
        # framework files, so the model does not have to recall them.
        parts.append("\n=== Controls named in the question (exact match from Fortis framework data) ===")
        for e in exact:
            parts.append(control_lookup.format_entry(e["framework"], e["control_id"], e["title"],
                                                     e["text"], e["version"]))
        named = {(e["framework"], e["control_id"]) for e in exact}
        framework_hits = [h for h in framework_hits
                          if (h["metadata"].get("framework"), h["metadata"].get("control_id")) not in named]

    if framework_hits:
        parts.append("\n=== Relevant framework controls ===")
        for h in framework_hits:
            meta = h["metadata"]
            # E1: include the title. The baseline showed only the ID and the
            # description, so the model filled in titles from memory.
            title = (meta.get("title") or meta.get("category") or "") if settings.exact_control_lookup else ""
            parts.append(control_lookup.format_entry(meta.get("framework"), meta.get("control_id"), title,
                                                     h["text"], meta.get("version") or ""))

    return "\n\n".join(parts), mode


_LLM_HISTORY_WINDOW = 16  # messages sent to the model, regardless of archive size


def build_chat_messages(
    engagement_id: str,
    user_message: str,
    history: List[Dict[str, str]] = None,
    role: str = None,
    retrieval_query: str = None,
) -> List[Dict[str, str]]:
    # Persisted history can be long; the model window stays bounded to the
    # most recent turns regardless of how much the UI sends.
    history = (history or [])[-_LLM_HISTORY_WINDOW:]
    context, doc_mode = build_context(engagement_id,
                                      retrieval_query if retrieval_query is not None else user_message,
                                      whole_question=user_message)

    system_content = SYSTEM_PERSONA
    if role in ROLE_PRESETS:
        system_content = SYSTEM_PERSONA + "\n\n" + ROLE_PRESETS[role]

    messages = [{"role": "system", "content": system_content}]
    messages.extend(history)
    messages.append(
        {
            "role": "user",
            "content": (
                f"{context}\n\n=== Client question ===\n{user_message}\n\n"
                "Answer as the consultant, using the framework references above "
                "and your own cybersecurity knowledge."
                + (" When a control appears in the framework references above, use its ID and title "
                   "exactly as written there." if settings.exact_control_lookup else "")
                + (whole_doc.FULL_INSTRUCTION if doc_mode == "whole" else
                   whole_doc.PARTIAL_INSTRUCTION if doc_mode == "partial" else "")
            ),
        }
    )
    return messages

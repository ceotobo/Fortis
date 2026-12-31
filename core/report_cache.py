"""
Analyse once, render many (S2-F07).

Every /report request used to run the whole LLM analysis again, so the DOCX,
PPTX and PDF of one engagement could disagree (FT-11: 9, 8 and 9 findings).
Now the analysis is saved and reused for every format, as long as nothing that
would change it has changed. The saved analysis is tied to a fingerprint of:

- the content of every uploaded document (a hash of its indexed chunks, so
  re-uploading an edited file under the same name triggers a new analysis);
- the focus instructions;
- the model file in use.

Any difference means a fresh analysis. Callers can also force one (refresh).
Placeholder (stub-backend) reports are never saved.

Saved under settings.report_dir/.analysis/<engagement_id>.json, next to the
reports themselves, so the data behind a delivered report can be inspected.
"""
import hashlib
import json
import logging
import os
from datetime import datetime
from typing import Optional, Tuple

from .config import settings
from .reports.schema import SecurityReport

logger = logging.getLogger(__name__)


def _dir() -> str:
    path = os.path.join(settings.report_dir, ".analysis")
    os.makedirs(path, exist_ok=True)
    return path


def _path(engagement_id: str) -> str:
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in engagement_id)
    return os.path.join(_dir(), f"{safe}.json")


def _model_name() -> str:
    try:
        from engine.llama_engine import current_model_path
        path = current_model_path()
        return os.path.basename(path) if path else ""
    except Exception:
        return ""


def fingerprint(engagement_id: str, focus_text: str = "") -> str:
    from . import vectorstore
    docs = []
    for name in vectorstore.list_engagement_files(engagement_id):
        chunks = vectorstore.get_document_chunks(engagement_id, name)
        docs.append([name, hashlib.sha256("\x00".join(chunks).encode("utf-8")).hexdigest()])
    payload = {"docs": docs, "focus": (focus_text or "").strip(), "model": _model_name()}
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def load(engagement_id: str, key: str) -> Optional[Tuple[SecurityReport, str]]:
    """The saved analysis and when it was made, if it matches key."""
    try:
        with open(_path(engagement_id), encoding="utf-8") as f:
            saved = json.load(f)
        if saved.get("key") != key:
            return None
        return SecurityReport.model_validate(saved["report"]), saved.get("created", "")
    except FileNotFoundError:
        return None
    except Exception as e:  # corrupt or old format: analyse again
        logger.warning("report cache: ignoring unreadable analysis for %s: %s", engagement_id, e)
        return None


def save(engagement_id: str, key: str, report: SecurityReport) -> str:
    created = datetime.now().isoformat(timespec="seconds")
    tmp = _path(engagement_id) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"key": key, "created": created, "report": report.model_dump()}, f, indent=1)
    os.replace(tmp, _path(engagement_id))
    return created


def clear(engagement_id: str) -> None:
    try:
        os.remove(_path(engagement_id))
    except FileNotFoundError:
        pass

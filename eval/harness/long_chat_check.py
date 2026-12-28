"""
S2-F11 check: does a long conversation still work once its history is larger
than the model's context window?

Holds one conversation with the running app (/chat/stream), sending the full
history each turn the way the desktop UI does, and asking for long answers so
the history grows quickly. For each turn it records whether the answer
arrived, how long it was, and an estimate of the history size.

    python eval/harness/long_chat_check.py --label s2f11-after
    python eval/harness/long_chat_check.py --turns 12 --label s2f11-before

Before the S2-F11 fix the server failed once history plus context passed
8,192 tokens ("Requested tokens (...) exceed context window"). After the fix
every turn should succeed, and the server log shows
"context budget: dropped N history message(s)".
"""
import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from run_eval import _request, post_json  # noqa: E402

QUESTIONS = [
    "Explain in detail, in about 600 words, how an organisation should implement NIST CSF 2.0 Govern.",
    "Now explain in about 600 words how CIS Controls v8.1 Control 6 (Access Control Management) should be implemented.",
    "In about 600 words, describe a complete incident response process for a ransomware attack.",
    "In about 600 words, explain how MITRE ATT&CK T1566 Phishing works and how to defend against it.",
    "In about 600 words, explain the OWASP Top 10 2025 risks a web team should prioritise.",
    "In about 600 words, compare ISO 27001 Annex A with NIST SP 800-53 for a small company.",
    "In about 600 words, write a password and MFA policy for a 200-person company.",
    "In about 600 words, explain how to build a vulnerability management programme.",
    "In about 600 words, explain PCI DSS requirements for storing cardholder data.",
    "In about 600 words, describe how to run a phishing awareness programme.",
    "In about 600 words, explain secure backup design including the 3-2-1 rule.",
    "In about 600 words, explain how to log and monitor a cloud environment.",
    "In about 600 words, explain GDPR breach notification duties.",
    "In about 600 words, describe a secure software development lifecycle.",
]


def stream_turn(base, eng_id, message, history, timeout=300):
    import urllib.request
    body = json.dumps({"engagement_id": eng_id, "message": message, "history": history}).encode()
    req = urllib.request.Request(base + "/chat/stream", data=body,
                                 headers={"Content-Type": "application/json"}, method="POST")
    start = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", "replace")
        return {"ok": bool(text.strip()), "status": resp.status, "answer": text,
                "error": None, "seconds": round(time.time() - start, 1)}
    except Exception as e:  # HTTP 500, connection dropped mid-stream, etc.
        detail = getattr(e, "read", lambda: b"")()
        return {"ok": False, "status": getattr(e, "code", None), "answer": "",
                "error": f"{type(e).__name__}: {e} {detail[:200]!r}",
                "seconds": round(time.time() - start, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="http://127.0.0.1:8757")
    ap.add_argument("--turns", type=int, default=len(QUESTIONS))
    ap.add_argument("--label", default="")
    a = ap.parse_args()
    base = a.base_url.rstrip("/")

    eng = post_json(base, "/engagements", {"client_name": "Eval",
                                           "engagement_name": f"long chat {datetime.now():%H%M%S}"})
    history, rows = [], []
    try:
        for n, q in enumerate(QUESTIONS[: a.turns], 1):
            hist_tokens = sum(len(m["content"]) for m in history) // 4
            r = stream_turn(base, eng["id"], q, history)
            r.update({"turn": n, "history_messages": len(history), "history_tokens_est": hist_tokens,
                      "answer_chars": len(r["answer"])})
            rows.append(r)
            mark = "ok  " if r["ok"] else "FAIL"
            print(f"  turn {n:2d}  {mark}  history {len(history):2d} msgs ~{hist_tokens:5d} tokens  "
                  f"answer {len(r['answer']):5d} chars  {r['seconds']}s  {r['error'] or ''}", flush=True)
            if not r["ok"]:
                break
            history += [{"role": "user", "content": q}, {"role": "assistant", "content": r["answer"]}]
    finally:
        try:
            _request(base, "DELETE", f"/engagements/{eng['id']}")
        except Exception:
            pass

    ok = sum(r["ok"] for r in rows)
    peak = max((r["history_tokens_est"] for r in rows), default=0)
    print(f"\nTurns completed: {ok}/{len(rows)} (asked for {a.turns}); "
          f"largest history sent: ~{peak} tokens (context window 8192)")
    if a.label:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                                capture_output=True, text=True).stdout.strip()
        out = os.path.join(ROOT, "eval", "results", f"{datetime.now():%Y-%m-%d_%H%M%S}_{a.label}.json")
        with open(out, "w", encoding="utf-8") as f:
            json.dump({"label": a.label, "commit": commit, "turns_ok": ok, "turns": len(rows),
                       "peak_history_tokens_est": peak, "rows": rows}, f, indent=1)
        print(f"Saved: {os.path.relpath(out, ROOT)}")


if __name__ == "__main__":
    main()

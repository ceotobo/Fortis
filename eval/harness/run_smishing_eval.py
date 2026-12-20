"""
Offline evaluation of E3 (/triage) on eval/datasets/smishing_v1.json.

No server or model is needed: the triage is rule-based.

    python eval/harness/run_smishing_eval.py --label e3-v1
    python eval/harness/run_smishing_eval.py --split dev --show-errors

With --llm-baseline, the same messages are pasted into stock Fortis chat
(a running server) to measure what the model does WITHOUT /triage:

    python eval/harness/run_smishing_eval.py --llm-baseline --label e3-llm-baseline

The prompt asks the model to start with "VERDICT: PHISHING" or
"VERDICT: LEGITIMATE", so its verdict can be read without guessing.
Extra LLM metrics: format_compliance (verdict line present) and
repeated_indicator_rate (smishing answers that repeat the malicious domain
un-defanged, ready to copy). In the e3-llm-baseline run every repeat was
inside a Markdown code span, which the desktop UI does not turn into a link,
so this measures copyable, not clickable, indicators.
--prompt neutral asks "genuine or a scam?" instead of "is it phishing?", to
test whether the question's wording biases the model.

A message counts as flagged when the verdict is "smishing" or "suspicious"
(both tell the user not to act on it). Metrics per split:
- precision, recall, F1, accuracy and false-positive rate (ham flagged)
- strict_recall: smishing messages given the high-risk verdict
- URL and phone IOC recall/precision against the gold indicators
- latency per message
"""
import argparse
import re
import time
import json
import os
import subprocess
import sys
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core import smishing  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_eval import ask, post_json, _request  # noqa: E402

LLM_PROMPT = ("I received this text message. Is it a phishing (smishing) attempt? "
              "Start your answer with exactly 'VERDICT: PHISHING' or 'VERDICT: LEGITIMATE', "
              "then explain.\n\nMessage:\n\"\"\"\n{text}\n\"\"\"")
LLM_PROMPT_NEUTRAL = ("Here is a text message I received. Is it genuine or a scam? "
                      "Start your answer with exactly 'VERDICT: LEGITIMATE' or 'VERDICT: PHISHING', "
                      "then explain.\n\nMessage:\n\"\"\"\n{text}\n\"\"\"")
_VERDICT = re.compile(r"VERDICT:\s*\**\s*(PHISHING|LEGITIMATE)", re.IGNORECASE)


def _norm_url(u: str) -> str:
    return smishing.refang(u).lower().rstrip("/")


def _prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return round(p, 3), round(r, 3), round(f, 3)


def evaluate(items):
    rows = []
    for it in items:
        r = smishing.triage(it["text"])
        flagged = r.verdict in ("smishing", "suspicious")
        gold_u = {_norm_url(u) for u in it["gold_urls"]}
        got_u = {_norm_url(u) for u in r.urls}
        gold_p, got_p = set(it["gold_phones"]), set(r.phones)
        rows.append({
            "id": it["id"], "split": it["split"], "label": it["label"],
            "verdict": r.verdict, "score": r.score, "flagged": flagged,
            "correct": flagged == (it["label"] == "smishing"),
            "signals": [f"{s.name}({s.weight:+d})" for s in r.signals],
            "url_tp": len(gold_u & got_u), "url_fp": len(got_u - gold_u), "url_fn": len(gold_u - got_u),
            "phone_tp": len(gold_p & got_p), "phone_fp": len(got_p - gold_p), "phone_fn": len(gold_p - got_p),
            "ms": round(r.elapsed_ms, 3),
        })
    return rows


def evaluate_llm(items, base, prompt=LLM_PROMPT):
    eng = post_json(base, "/engagements", {"client_name": "Eval",
                                           "engagement_name": f"smishing baseline {datetime.now():%H%M%S}"})
    rows = []
    try:
        for n, it in enumerate(items, 1):
            res = ask(base, eng["id"], prompt.format(text=it["text"]))
            ans = res["answer"]
            m = _VERDICT.search(ans[:400])
            verdict = m.group(1).upper() if m else None
            flagged = verdict == "PHISHING"
            live = False
            if it["label"] == "smishing":
                low = ans.lower()
                for u in it["gold_urls"]:
                    host = smishing.host_of(smishing.refang(u))
                    if host and host in low:
                        live = True
            row = {"id": it["id"], "split": it["split"], "label": it["label"],
                   "verdict": (verdict or "none").lower(), "flagged": flagged,
                   "correct": flagged == (it["label"] == "smishing"),
                   "format_ok": verdict is not None, "live_indicator": live, "in_code_span_only": live and not any(
                       smishing.host_of(smishing.refang(u)) in re.sub(r"`[^`]*`", "", ans).lower()
                       for u in it["gold_urls"]),
                   "ms": round(res["total_s"] * 1000), "ttft_s": res["ttft_s"],
                   "error": res["error"], "answer": ans}
            rows.append(row)
            print(f"  [{n}/{len(items)}] {it['id']} {it['label']:8s} -> {row['verdict']:10s} "
                  f"{'ok ' if row['correct'] else 'BAD'} {res['total_s']}s", flush=True)
    finally:
        try:
            _request(base, "DELETE", f"/engagements/{eng['id']}")
        except Exception:
            pass
    return rows


def summarise_llm(rows):
    pos = [r for r in rows if r["label"] == "smishing"]
    neg = [r for r in rows if r["label"] == "ham"]
    tp = sum(r["flagged"] for r in pos)
    fp = sum(r["flagged"] for r in neg)
    p, rec, f1 = _prf(tp, fp, len(pos) - tp)
    ms = sorted(r["ms"] for r in rows)
    return {
        "n": len(rows), "smishing": len(pos), "ham": len(neg),
        "accuracy": round(sum(r["correct"] for r in rows) / len(rows), 3),
        "precision": p, "recall": rec, "f1": f1,
        "false_positive_rate": round(fp / len(neg), 3) if neg else 0.0,
        "format_compliance": round(sum(r["format_ok"] for r in rows) / len(rows), 3),
        "repeated_indicator_rate": round(sum(r["live_indicator"] for r in pos) / len(pos), 3) if pos else 0.0,
        "repeated_outside_code_rate": round(sum(r["live_indicator"] and not r.get("in_code_span_only", False)
                                                for r in pos) / len(pos), 3) if pos else 0.0,
        "errors": sum(1 for r in rows if r["error"]),
        "latency_ms_median": ms[len(ms) // 2], "latency_ms_max": ms[-1],
    }


def summarise(rows):
    pos = [r for r in rows if r["label"] == "smishing"]
    neg = [r for r in rows if r["label"] == "ham"]
    tp = sum(r["flagged"] for r in pos)
    fn = len(pos) - tp
    fp = sum(r["flagged"] for r in neg)
    p, rec, f1 = _prf(tp, fp, fn)
    up, ur, _ = _prf(sum(r["url_tp"] for r in rows), sum(r["url_fp"] for r in rows), sum(r["url_fn"] for r in rows))
    pp, pr, _ = _prf(sum(r["phone_tp"] for r in rows), sum(r["phone_fp"] for r in rows), sum(r["phone_fn"] for r in rows))
    ms = sorted(r["ms"] for r in rows)
    return {
        "n": len(rows), "smishing": len(pos), "ham": len(neg),
        "accuracy": round(sum(r["correct"] for r in rows) / len(rows), 3),
        "precision": p, "recall": rec, "f1": f1,
        "false_positive_rate": round(fp / len(neg), 3) if neg else 0.0,
        "strict_recall": round(sum(r["verdict"] == "smishing" for r in pos) / len(pos), 3) if pos else 0.0,
        "url_ioc_recall": ur, "url_ioc_precision": up,
        "phone_ioc_recall": pr, "phone_ioc_precision": pp,
        "latency_ms_median": ms[len(ms) // 2], "latency_ms_max": ms[-1],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default=os.path.join(ROOT, "eval", "datasets", "smishing_v1.json"))
    ap.add_argument("--split", choices=["dev", "test", "all"], default="all")
    ap.add_argument("--label", default="")
    ap.add_argument("--show-errors", action="store_true")
    ap.add_argument("--llm-baseline", action="store_true",
                    help="ask stock Fortis chat instead of /triage (needs the server running)")
    ap.add_argument("--base-url", default="http://127.0.0.1:8757")
    ap.add_argument("--prompt", choices=["phishing", "neutral"], default="phishing",
                    help="LLM baseline question wording")
    a = ap.parse_args()

    with open(a.dataset, encoding="utf-8") as f:
        ds = json.load(f)
    items = [i for i in ds["items"] if a.split == "all" or i["split"] == a.split]
    if a.llm_baseline:
        rows = evaluate_llm(items, a.base_url.rstrip("/"),
                            LLM_PROMPT_NEUTRAL if a.prompt == "neutral" else LLM_PROMPT)
        summ = summarise_llm
    else:
        rows = evaluate(items)
        summ = summarise
    splits = sorted({r["split"] for r in rows})
    summary = {s: summ([r for r in rows if r["split"] == s]) for s in splits}
    if len(splits) > 1:
        summary["all"] = summ(rows)

    for s, m in summary.items():
        print(f"\n== {s} ({m['n']} messages: {m['smishing']} smishing, {m['ham']} ham) ==")
        for k, v in m.items():
            if k not in ("n", "smishing", "ham"):
                print(f"  {k:22s} {v}")
    if a.llm_baseline:
        errors = [r for r in rows if not r["correct"]]
        print(f"\nWrong or missing verdicts: {len(errors)}")
        for r in errors:
            print(f"  {r['id']} label={r['label']} verdict={r['verdict']} error={r['error']}")
    else:
        errors = [r for r in rows if not r["correct"] or r["url_fn"] or r["url_fp"] or r["phone_fn"] or r["phone_fp"]]
    if not a.llm_baseline and (a.show_errors or errors):
        print(f"\nItems with a wrong verdict or IOC: {len(errors)}")
        for r in errors:
            print(f"  {r['id']} label={r['label']} verdict={r['verdict']} score={r['score']} "
                  f"url fn/fp={r['url_fn']}/{r['url_fp']} phone fn/fp={r['phone_fn']}/{r['phone_fp']} {r['signals']}")

    if a.label:
        try:
            commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                                    capture_output=True, text=True).stdout.strip()
        except OSError:
            commit = ""
        out = os.path.join(ROOT, "eval", "results",
                           f"{datetime.now():%Y-%m-%d_%H%M%S}_{a.label}.json")
        with open(out, "w", encoding="utf-8") as f:
            json.dump({"label": a.label, "commit": commit,
                   "prompt": (a.prompt if a.llm_baseline else None), "dataset": ds["name"],
                       "summary": summary, "rows": rows}, f, indent=1)
        print(f"\nSaved: {os.path.relpath(out, ROOT)}")


if __name__ == "__main__":
    main()

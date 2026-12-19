"""
Fortis evaluation harness: runs the dataset against a running Fortis and scores it.

Usage (Fortis must be running, e.g. `python desktop\\app.py --headless`):

    python eval\\harness\\run_eval.py --label baseline
    python eval\\harness\\run_eval.py --label baseline --suites doc --repeat 3
    python eval\\harness\\run_eval.py --rescore eval\\results\\2026-12-19_baseline.json

Each run creates a fresh engagement per suite, uploads that suite's lab files,
asks every question with NO chat history (so answers are independent, see
S2-F10), saves raw answers + timings + scores to eval/results/, and prints a
summary. Raw answers are kept so the metrics can be re-scored later without
re-running the model.

Standard library only, so it runs in Fortis's own venv with nothing extra.
"""
import argparse
import datetime as dt
import json
import os
import statistics
import sys
import time
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import metrics as M  # noqa: E402

ROOT = M.ROOT
DEFAULT_DATASET = os.path.join(ROOT, "eval", "datasets", "fortis_eval_v1_1.json")
RESULTS_DIR = os.path.join(ROOT, "eval", "results")


# ------------------------------------------------------------- HTTP ----
def _request(base, method, path, body=None, headers=None, timeout=60):
    req = urllib.request.Request(base + path, data=body, method=method, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8") or "null")


def post_json(base, path, payload):
    return _request(base, "POST", path, json.dumps(payload).encode(), {"Content-Type": "application/json"})


def upload(base, engagement_id, file_path):
    boundary = uuid.uuid4().hex
    name = os.path.basename(file_path)
    with open(file_path, "rb") as f:
        data = f.read()
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"engagement_id\"\r\n\r\n{engagement_id}\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
    return _request(base, "POST", "/upload", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"}, 300)


def ask(base, engagement_id, question, role=None, timeout=600):
    """Stream one answer. Returns text, time to first token, total time, error."""
    payload = {"engagement_id": engagement_id, "message": question, "history": [], "role": role}
    req = urllib.request.Request(base + "/chat/stream", data=json.dumps(payload).encode(),
                                 method="POST", headers={"Content-Type": "application/json"})
    t0 = time.perf_counter()
    first = None
    parts = []
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            while True:
                chunk = r.read1(4096)
                if not chunk:
                    break
                if first is None and chunk.strip():
                    first = time.perf_counter() - t0
                parts.append(chunk)
        error = None
    except urllib.error.HTTPError as e:
        error = f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:300]}"
    except Exception as e:  # connection dropped mid-stream etc.
        error = f"{type(e).__name__}: {e}"
    total = time.perf_counter() - t0
    text = b"".join(parts).decode("utf-8", "replace")
    return {"answer": text, "ttft_s": round(first, 2) if first else None, "total_s": round(total, 2), "error": error}


# ---------------------------------------------------------- scoring ----
def score(item, answer, corpus):
    t = item["type"]
    if t == "findings":
        s = M.finding_recall(answer, item["findings"])
    elif t == "facts":
        s = M.facts_correct(answer, item["must_all"])
    elif t == "policy_present":
        s = M.policy_present(answer, item["gold_sections"], item["key_fact"])
    elif t == "policy_absent":
        s = M.policy_absent(answer)
    elif t == "framework_lookup":
        s = M.framework_lookup(answer, item["framework"], item["control_id"], corpus)
    elif t == "gap_review":
        s = M.gap_review(answer, item["covered"], item["true_gaps"])
    else:
        raise ValueError(f"unknown item type {t}")
    cites = M.extract_citations(answer, corpus)
    s["citations"] = M.citation_summary(cites)
    s["citation_problems"] = [c for c in cites if c["status"] in ("mismatch", "invalid")]
    s["degenerate"] = M.is_degenerate(answer)
    s["truncated"] = M.is_truncated(answer)
    return s


def summarise(records):
    ok = [r for r in records if not r["error"]]

    def rate(rs, key):
        return round(sum(1 for r in rs if r["score"].get(key)) / len(rs), 3) if rs else None

    by = lambda t: [r for r in ok if r["type"] == t]  # noqa: E731
    findings = by("findings")
    cites = {k: sum(r["score"]["citations"][k] for r in ok) for k in ("valid", "mismatch", "invalid", "unverified")}
    judged = cites["valid"] + cites["mismatch"] + cites["invalid"]
    ttft = [r["ttft_s"] for r in ok if r["ttft_s"]]
    total = [r["total_s"] for r in ok]
    return {
        "answers": len(records),
        "errors": len(records) - len(ok),
        "finding_recall": round(statistics.mean(r["score"]["recall"] for r in findings), 3) if findings else None,
        "fact_accuracy": rate(by("facts"), "correct"),
        "policy_present_accuracy": rate(by("policy_present"), "correct"),
        "false_absence_rate": rate(by("policy_present"), "false_absence"),
        "policy_absent_accuracy": rate(by("policy_absent"), "correct"),
        "framework_accuracy": rate(by("framework_lookup"), "correct"),
        "broad_false_claims_mean": round(statistics.mean(r["score"]["false_claims"] for r in by("gap_review")), 2)
                                   if by("gap_review") else None,
        "broad_answers_with_false_claim": rate(by("gap_review"), "any_false_claim"),
        "broad_true_gap_recall": round(statistics.mean(r["score"]["true_gap_recall"] for r in by("gap_review")), 3)
                                 if by("gap_review") else None,
        "citation_validity": round(cites["valid"] / judged, 3) if judged else None,
        "citations": cites,
        "degenerate_rate": rate(ok, "degenerate"),
        "truncation_rate": rate(ok, "truncated"),
        "ttft_median_s": round(statistics.median(ttft), 2) if ttft else None,
        "total_median_s": round(statistics.median(total), 2) if total else None,
    }


def print_summary(summary, label):
    print(f"\n=== Fortis evaluation: {label} ===")
    for k, v in summary.items():
        if k != "citations":
            print(f"  {k:<26} {v}")
    print(f"  {'citations':<26} {summary['citations']}")


# -------------------------------------------------------------- run ----
def run(args):
    with open(args.dataset, encoding="utf-8") as f:
        ds = json.load(f)
    corpus = M.load_corpus()
    base = args.base_url.rstrip("/")
    try:
        status = _request(base, "GET", "/api/model/status")
    except Exception as e:
        sys.exit(f"Cannot reach Fortis at {base} ({e}). Start it first: python desktop\\app.py --headless")
    suites = args.suites.split(",") if args.suites else list(ds["suites"])
    stamp = dt.datetime.now().strftime("%Y-%m-%d_%H%M%S")
    records, engagements = [], []
    for suite in suites:
        items = [i for i in ds["items"] if i["suite"] == suite
                 and (not args.items or i["id"] in args.items.split(","))]
        if not items:
            continue
        eng = post_json(base, "/engagements", {"client_name": "Eval", "engagement_name": f"{args.label} {suite} {stamp}"})
        eid = eng["id"]
        engagements.append(eid)
        for name in ds["suites"][suite]["files"]:
            up = upload(base, eid, os.path.join(ROOT, ds["docs_dir"], name))
            print(f"[{suite}] uploaded {name}: {up['chunks_indexed']} chunks")
        for item in items:
            for rep in range(args.repeat):
                res = ask(base, eid, item["question"], role=args.role)
                rec = {"id": item["id"], "suite": suite, "type": item["type"], "repeat": rep,
                       "question": item["question"], **res}
                rec["score"] = score(item, res["answer"], corpus) if not res["error"] else {}
                records.append(rec)
                flag = "ERROR " + res["error"] if res["error"] else _one_line(item, rec["score"])
                print(f"[{suite}] {item['id']}#{rep} {res['total_s']:>6}s  {flag}")
    if not args.keep:
        for eid in engagements:
            try:
                _request(base, "DELETE", f"/engagements/{eid}")
            except Exception:
                pass
    summary = summarise(records)
    out = {"label": args.label, "started": stamp, "dataset": os.path.relpath(args.dataset, ROOT),
           "dataset_version": ds["version"], "repeat": args.repeat, "role": args.role,
           "commit": _git_commit(),
           "model": {"active_model": status.get("active_model"), "hardware": status.get("hardware")},
           "summary": summary, "records": records}
    os.makedirs(RESULTS_DIR, exist_ok=True)
    path = os.path.join(RESULTS_DIR, f"{stamp}_{args.label}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
    print_summary(summary, args.label)
    print(f"\nSaved: {os.path.relpath(path, ROOT)}")


def _git_commit():
    try:
        import subprocess
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True,
                              text=True, timeout=10).stdout.strip() or None
    except Exception:
        return None


def _one_line(item, s):
    bits = []
    for k in ("recall", "correct", "false_absence", "false_claims", "true_gap_recall"):
        if k in s:
            bits.append(f"{k}={s[k]}")
    c = s["citations"]
    if c["mismatch"] or c["invalid"]:
        bits.append(f"bad_citations={c['mismatch'] + c['invalid']}")
    if s["degenerate"]:
        bits.append("DEGENERATE")
    if s["truncated"]:
        bits.append("truncated")
    return " ".join(bits)


def rescore(path, dataset):
    with open(path, encoding="utf-8") as f:
        out = json.load(f)
    with open(dataset, encoding="utf-8") as f:
        items = {i["id"]: i for i in json.load(f)["items"]}
    corpus = M.load_corpus()
    for r in out["records"]:
        if not r["error"]:
            r["score"] = score(items[r["id"]], r["answer"], corpus)
    out["summary"] = summarise(out["records"])
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
    print_summary(out["summary"], out["label"] + " (rescored)")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--label", default="run", help="name for this run, e.g. baseline, after-E1")
    p.add_argument("--base-url", default="http://127.0.0.1:8757")
    p.add_argument("--dataset", default=DEFAULT_DATASET)
    p.add_argument("--suites", help="comma-separated subset: doc,policy,framework")
    p.add_argument("--repeat", type=int, default=1, help="ask each question N times (non-determinism)")
    p.add_argument("--items", help="comma-separated item ids, e.g. doc-01 (use with --suites)")
    p.add_argument("--role", default=None, help="analyst mode, e.g. grc (default: General)")
    p.add_argument("--keep", action="store_true", help="keep the eval engagements instead of deleting them")
    p.add_argument("--rescore", metavar="RESULTS_JSON", help="re-score saved answers without calling Fortis")
    args = p.parse_args()
    if args.rescore:
        rescore(args.rescore, args.dataset)
    else:
        run(args)


if __name__ == "__main__":
    main()

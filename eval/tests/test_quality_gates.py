"""Quality gates: measured results that a later change must not make worse.
Run locally with the other tests and in CI (.github/workflows/tests.yml)."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "eval", "harness"))


def _smishing_summary(split):
    import run_smishing_eval as ev
    with open(os.path.join(ROOT, "eval", "datasets", "smishing_v1.json"), encoding="utf-8") as f:
        items = [i for i in json.load(f)["items"] if i["split"] == split]
    return ev.summarise(ev.evaluate(items))


def test_triage_frozen_test_split_quality():
    """E3 blind result was F1 0.947 with no false positives (docs/03-enhancements/E3)."""
    m = _smishing_summary("test")
    assert m["f1"] >= 0.9, m
    assert m["false_positive_rate"] == 0.0, m
    assert m["url_ioc_recall"] == 1.0 and m["phone_ioc_recall"] == 1.0, m


def test_triage_dev_split_quality():
    m = _smishing_summary("dev")
    assert m["f1"] >= 0.95 and m["false_positive_rate"] == 0.0, m

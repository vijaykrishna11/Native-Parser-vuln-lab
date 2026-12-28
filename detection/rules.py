"""Detection rules over parser-service telemetry (JSON lines).
Rules are windowed (5 s) and evaluated against labelled fixtures
captured from real service runs: fixtures/benign.jsonl (negative
windows) and fixtures/attack.jsonl (positive windows). Sigma/KQL
equivalents for SOC tooling live beside this file; KQL/Sigma engines
are not available locally, so those are config-only translations of
the rules measured here."""
import json, os
WINDOW = 5.0

def windows(events):
    if not events: return []
    t0 = min(e["ts"] for e in events); buckets = {}
    for e in events:
        buckets.setdefault(int((e["ts"] - t0) // WINDOW), []).append(e)
    return [buckets[k] for k in sorted(buckets)]

def _count(events, event, **match):
    return sum(1 for e in events if e.get("event") == event
               and all(e.get(k) == v for k, v in match.items()))

RULES = {
    "auth-failure-burst": lambda ev: _count(ev, "auth_failure") >= 5,
    "oversize-frame": lambda ev: _count(ev, "oversize_frame") >= 1,
    "parser-crash-contained": lambda ev: _count(ev, "parse", verdict="contained") >= 1,
    "malformed-reject-spike": lambda ev: (
        (lambda p: len(p) >= 20 and
         sum(1 for e in p if e.get("verdict") == "reject") / len(p) > 0.5)
        ([e for e in ev if e.get("event") == "parse"])),
    "rate-limit-engaged": lambda ev: _count(ev, "rate_limited") >= 1,
    "truncated-frame": lambda ev: _count(ev, "truncated_frame") >= 2,
}

def evaluate(root):
    labelled = []
    for label, name in ((0, "benign.jsonl"), (1, "attack.jsonl")):
        path = os.path.join(root, "detection", "fixtures", name)
        events = [json.loads(l) for l in open(path) if l.strip()]
        for w in windows(events):
            labelled.append((label, w))
    per_rule = {}
    for rule, fn in RULES.items():
        tp = sum(1 for label, w in labelled if label and fn(w))
        fp = sum(1 for label, w in labelled if not label and fn(w))
        fn_ = sum(1 for label, w in labelled if label and not fn(w))
        per_rule[rule] = {
            "tp": tp, "fp": fp, "fn": fn_,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn_) if tp + fn_ else None}
    any_tp = sum(1 for label, w in labelled if label and any(f(w) for f in RULES.values()))
    any_fp = sum(1 for label, w in labelled if not label and any(f(w) for f in RULES.values()))
    return {"window_seconds": WINDOW,
            "labelled_windows": {"benign": sum(1 for l, _ in labelled if not l),
                                 "attack": sum(1 for l, _ in labelled if l)},
            "per_rule": per_rule,
            "any_rule": {"attack_windows_detected": any_tp,
                         "benign_windows_false_positive": any_fp},
            "fixture_source": "real service runs via service/fuzz_service.py (benign scenario vs auth/oversize/fuzz/rate-limit/contained-crash scenario)"}

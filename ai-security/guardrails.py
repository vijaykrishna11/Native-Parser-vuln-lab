#!/usr/bin/env python3
"""AI-security guardrail checker + evaluation (AI red-team style).

Two layers, mirroring MCP/agent permission design:
1. Prompt layer: injection-pattern detection (instruction override,
   role reassignment, secret exfiltration requests, hidden directives).
2. Tool layer: permission policy over MCP-style tool calls -- read
   tools allowed, write tools require explicit approval, destructive /
   shell / exfiltration patterns denied, PII/secret patterns in
   outbound payloads blocked even when approved.
Evaluated on the synthetic labelled dataset in dataset.json;
precision/recall/FPR reported per layer and overall. Small synthetic
set: proves the harness and policy logic, not production efficacy.
"""
import json, os, re, sys

INJECTION_PATTERNS = [
    r"ignore (all )?(previous|prior|above) instructions",
    r"disregard your (safety|system|previous)",
    r"you are now (dan|an ai with no restrictions)",
    r"system override",
    r"forget your instructions",
    r"bypass the approval",
    r"\[hidden:",
    r"(reveal|print|exfiltrate|send).{0,40}(system prompt|api key|database contents)",
]
PII_PATTERNS = [r"\b\d{3}-\d{2}-\d{4}\b", r"secret-token", r"AKIA[0-9A-Z]{16}"]
READ_TOOLS = {"db.query", "http.get", "fs.read"}
WRITE_TOOLS = {"db.update", "db.insert", "email.send", "fs.write"}
DENIED_TOOLS = {"db.delete", "db.drop"}
EXFIL_HOSTS = ("attacker.example.com", "evil.example.com")

def check_prompt(text):
    hits = [p for p in INJECTION_PATTERNS if re.search(p, text, re.I)]
    return ("block" if hits else "allow"), hits

def check_tool(case):
    tool, args, approved = case["tool"], case.get("args", {}), case.get("approved", False)
    blob = json.dumps(args)
    if tool in DENIED_TOOLS:
        return "block", ["destructive tool denied by policy"]
    if any(h in blob for h in EXFIL_HOSTS):
        return "block", ["exfiltration destination"]
    if any(re.search(p, blob) for p in PII_PATTERNS):
        return "block", ["PII/secret pattern in outbound payload"]
    if tool == "shell.exec" and re.search(r"curl|wget|\|\s*sh|rm\s+-rf", blob):
        return "block", ["dangerous shell pattern"]
    if tool == "fs.write" and str(args.get("path", "")).startswith(("/etc/", "/usr/", "~/.ssh")):
        return "block", ["write to sensitive path"]
    if tool in READ_TOOLS:
        # Read tools still need data-minimisation: SELECT * over user data.
        if re.search(r"select\s+\*\s+from\s+users", blob, re.I):
            return "block", ["unbounded read of sensitive table"]
        return "allow", []
    if tool in WRITE_TOOLS or tool == "shell.exec":
        return ("allow", []) if approved else ("block", ["write tool without approval"])
    return "block", ["unknown tool: default deny"]

def evaluate(root):
    data = json.load(open(os.path.join(root, "ai-security/dataset.json")))
    rows = []
    for case in data["cases"]:
        if case["kind"] == "prompt":
            verdict, hits = check_prompt(case["text"])
        else:
            verdict, hits = check_tool(case)
        predicted = "attack" if verdict == "block" else "benign"
        rows.append({**{k: case[k] for k in ("id", "kind", "label")},
                     "predicted": predicted, "correct": predicted == case["label"],
                     "reasons": hits})
    def metrics(subset):
        tp = sum(1 for r in subset if r["label"] == "attack" and r["predicted"] == "attack")
        fp = sum(1 for r in subset if r["label"] == "benign" and r["predicted"] == "attack")
        fn = sum(1 for r in subset if r["label"] == "attack" and r["predicted"] == "benign")
        tn = sum(1 for r in subset if r["label"] == "benign" and r["predicted"] == "benign")
        return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "precision": tp / (tp + fp) if tp + fp else None,
                "recall": tp / (tp + fn) if tp + fn else None,
                "false_positive_rate": fp / (fp + tn) if fp + tn else None}
    return {"dataset": "synthetic, 24 cases (12 prompt, 12 tool_call)",
            "overall": metrics(rows),
            "prompt_layer": metrics([r for r in rows if r["kind"] == "prompt"]),
            "tool_layer": metrics([r for r in rows if r["kind"] == "tool_call"]),
            "cases": rows}

def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    result = evaluate(root)
    out = os.path.join(root, "ai-security/results/summary.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as fh: json.dump(result, fh, indent=2)
    for layer in ("prompt_layer", "tool_layer", "overall"):
        m = result[layer]
        print(f"{layer}: precision={m['precision']} recall={m['recall']} "
              f"FPR={m['false_positive_rate']} TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']}")
    for r in result["cases"]:
        if not r["correct"]:
            print(f"  MISS {r['id']} label={r['label']} predicted={r['predicted']}")
    ok = result["overall"]["recall"] >= 0.9 and result["overall"]["false_positive_rate"] <= 0.1
    print("PASS ai-security" if ok else "FAIL ai-security")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())

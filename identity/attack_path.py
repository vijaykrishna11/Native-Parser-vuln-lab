#!/usr/bin/env python3
"""Attack-path / blast-radius model + least-privilege policy checker.

Graph reachability from an entry node (BFS over trust edges) gives the
blast radius if that node is compromised; shortest paths to sensitive
data and to owner are the escalation story. The policy checker flags
wildcard actions, privilege-escalation actions, and stale/no-MFA
identities in Azure-style policy JSON. Sample estate is synthetic.
"""
import json, os, sys
from collections import deque

ESCALATION_ACTIONS = {
    "Microsoft.Authorization/roleAssignments/write",
    "Microsoft.Authorization/roleDefinitions/write",
    "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action",
}

def blast_radius(graph, start):
    adj = {}
    for e in graph["edges"]:
        adj.setdefault(e["from"], []).append(e["to"])
    seen, queue, parent = {start}, deque([start]), {start: None}
    while queue:
        node = queue.popleft()
        for nxt in adj.get(node, []):
            if nxt not in seen:
                seen.add(nxt); parent[nxt] = node; queue.append(nxt)
    return seen, parent

def path_to(parent, target):
    if target not in parent: return None
    path = []
    while target is not None:
        path.append(target); target = parent[target]
    return list(reversed(path))

def check_policies(graph):
    findings = []
    nodes = {n["id"]: n for n in graph["nodes"]}
    for pol in graph["policies"]:
        for action in pol["actions"]:
            if action == "*" or action.endswith("/*"):
                findings.append({"principal": pol["principal"], "issue": "wildcard-action",
                                 "detail": f"{action} at {pol['scope']}"})
            if action in ESCALATION_ACTIONS:
                findings.append({"principal": pol["principal"],
                                 "issue": "privilege-escalation-action", "detail": action})
    for node in graph["nodes"]:
        if node["type"] == "human" and not node.get("mfa", True):
            findings.append({"principal": node["id"], "issue": "no-mfa", "detail": "human identity without MFA"})
        if node["type"] == "human" and node.get("last_login_days", 0) > 90:
            findings.append({"principal": node["id"], "issue": "stale-identity",
                             "detail": f"last login {node['last_login_days']}d ago"})
        if node["type"] == "workload" and node.get("credential_age_days", 0) > 180:
            findings.append({"principal": node["id"], "issue": "stale-credential",
                             "detail": f"credential age {node['credential_age_days']}d"})
    return findings

def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    graph = json.load(open(os.path.join(root, "identity/sample_graph.json")))
    entries = ["internet", "user:bob", "user:carol", "svc:parser"]
    report = {"estate": "synthetic sample_graph.json", "entries": {}}
    for entry in entries:
        seen, parent = blast_radius(graph, entry)
        report["entries"][entry] = {
            "blast_radius_nodes": sorted(seen), "blast_radius_size": len(seen),
            "path_to_customer_records": path_to(parent, "data:customer-records"),
            "path_to_owner": path_to(parent, "role:owner")}
    report["policy_findings"] = check_policies(graph)
    out = os.path.join(root, "identity/results/summary.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as fh: json.dump(report, fh, indent=2)
    for entry, r in report["entries"].items():
        print(f"{entry}: blast_radius={r['blast_radius_size']} "
              f"customer_records={' -> '.join(r['path_to_customer_records'] or ['unreachable'])} "
              f"owner={' -> '.join(r['path_to_owner'] or ['unreachable'])}")
    print(f"policy findings: {len(report['policy_findings'])}")
    for f in report["policy_findings"]:
        print(f"  {f['principal']}: {f['issue']} ({f['detail']})")
    ok = (report["entries"]["internet"]["path_to_customer_records"] is not None
          and len(report["policy_findings"]) >= 5)
    print("PASS identity" if ok else "FAIL identity")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())

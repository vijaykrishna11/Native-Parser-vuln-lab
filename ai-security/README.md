# AI security / AI red-teaming

Guardrail evaluation harness for agent systems: prompt-injection
pattern detection plus MCP-style tool-permission policy (read allowed,
write requires approval, destructive/exfiltration/PII blocked,
default-deny unknown tools). Synthetic 24-case labelled dataset
(`dataset.json`), precision/recall/FPR per layer in
`results/summary.json`. This connects the parser lab to Microsoft
AI-security roles: the same least-privilege + approval-gating design
used in the author's agent-obs-mcp guardrails work. Honest limit:
pattern-based, small synthetic set — a harness and policy proof, not
a claim of production injection defence.

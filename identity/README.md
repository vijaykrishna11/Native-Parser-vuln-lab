# Identity & access / attack-path analysis (IAM Protect style)

Synthetic Azure-style estate (`sample_graph.json`): BFS blast radius
from internet / stale user / contributor / compromised parser service,
shortest paths to customer data and to owner, plus a least-privilege
policy checker (wildcards, escalation actions, no-MFA, stale
identities/credentials). Key story the model surfaces: internet ->
parser service -> runs-as workload identity -> customer records, and
contributor -> owner escalation. KQL translations are config-only.
Results: `results/summary.json`. Not a real tenant; no Entra/Azure
access was used or claimed.

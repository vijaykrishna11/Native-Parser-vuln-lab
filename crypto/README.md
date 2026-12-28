# Crypto / TLS validation audit

Local CA + openssl-generated certs; strict client must accept only the
valid CA-signed localhost cert and reject self-signed, wrong-host, and
expired certs. Keys/certs are generated under `build/` and gitignored.
Results: `results/summary.json`.

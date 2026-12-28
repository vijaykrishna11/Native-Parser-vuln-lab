#!/usr/bin/env python3
"""TLS certificate-validation audit against local servers.

Generates a local CA + server certs with openssl (valid CA-signed for
localhost, self-signed, wrong-host, expired via `openssl ca` dates),
serves each on loopback, and verifies a strict Python ssl client
(default verification + CA bundle) accepts only the valid cert.
Certs/keys are generated under build/ (gitignored), never committed.
"""
import json, os, socket, ssl, subprocess, sys, threading
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.path.join(ROOT, "build", "crypto")

def sh(*cmd):
    subprocess.run(cmd, check=True, capture_output=True, text=True, cwd=WORK)

def gen_certs():
    os.makedirs(WORK, exist_ok=True)
    # CA
    # Explicit CA extensions: relying on openssl req defaults for
    # basicConstraints/keyUsage varies across OpenSSL versions and
    # strict verifiers may reject a CA/leaf without them.
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
       "-keyout", "ca.key", "-out", "ca.crt", "-days", "2",
       "-subj", "/CN=Lab Test CA",
       "-addext", "basicConstraints=critical,CA:true",
       "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    def csr(name, cn, san):
        sh("openssl", "req", "-newkey", "rsa:2048", "-nodes",
           "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={cn}")
        with open(os.path.join(WORK, f"{name}.ext"), "w") as fh:
            fh.write("basicConstraints=critical,CA:false\n"
                     "keyUsage=critical,digitalSignature,keyEncipherment\n"
                     "extendedKeyUsage=serverAuth\n"
                     f"subjectAltName=DNS:{san}\n")
    csr("valid", "localhost", "localhost")
    sh("openssl", "x509", "-req", "-in", "valid.csr", "-CA", "ca.crt",
       "-CAkey", "ca.key", "-CAcreateserial", "-out", "valid.crt",
       "-days", "2", "-extfile", "valid.ext")
    csr("wronghost", "other.example", "other.example")
    sh("openssl", "x509", "-req", "-in", "wronghost.csr", "-CA", "ca.crt",
       "-CAkey", "ca.key", "-CAcreateserial", "-out", "wronghost.crt",
       "-days", "2", "-extfile", "wronghost.ext")
    # Self-signed server cert for localhost (untrusted issuer).
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
       "-keyout", "selfsigned.key", "-out", "selfsigned.crt", "-days", "2",
       "-subj", "/CN=localhost",
       "-addext", "basicConstraints=critical,CA:false",
       "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
       "-addext", "extendedKeyUsage=serverAuth",
       "-addext", "subjectAltName=DNS:localhost")
    # Expired CA-signed cert via openssl ca with explicit dates.
    csr("expired", "localhost", "localhost")
    with open(os.path.join(WORK, "ca.cnf"), "w") as fh:
        fh.write("[ca]\ndefault_ca=lab\n[lab]\ndatabase=db.txt\nserial=serial.txt\n"
                 "new_certs_dir=.\ncertificate=ca.crt\nprivate_key=ca.key\n"
                 "default_md=sha256\npolicy=pol\n"
                 "[pol]\ncommonName=supplied\n")
    open(os.path.join(WORK, "db.txt"), "w").close()
    with open(os.path.join(WORK, "serial.txt"), "w") as fh: fh.write("1000\n")
    sh("openssl", "ca", "-batch", "-config", "ca.cnf", "-in", "expired.csr",
       "-out", "expired.crt", "-startdate", "20200101000000Z",
       "-enddate", "20210101000000Z", "-extfile", "expired.ext")

def serve_once(cert, key, ready, state):
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(WORK, cert), os.path.join(WORK, key))
        with socket.socket() as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0)); srv.listen(1)
            state["port"] = srv.getsockname()[1]; ready.set()
            conn, _ = srv.accept()
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.sendall(b"hello\n")
    except (ssl.SSLError, OSError) as e:
        state["server_error"] = f"{type(e).__name__}: {e}"
        ready.set()

def audit_case(name, cert, key, expect_accept):
    ready, state = threading.Event(), {}
    t = threading.Thread(target=serve_once, args=(cert, key, ready, state),
                         daemon=True)
    t.start()
    if not ready.wait(5) or "port" not in state:
        return {"case": name, "accepted": False,
                "expected_accept": expect_accept, "pass": False,
                "detail": f"server failed to start: {state.get('server_error')}"}
    ctx = ssl.create_default_context(cafile=os.path.join(WORK, "ca.crt"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    cert_rejected = False
    try:
        with socket.create_connection(("127.0.0.1", state["port"]),
                                      timeout=3) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                data = tls.recv(64)
                accepted = True
                detail = f"TLS {tls.version()} cipher={tls.cipher()[0]} data={data!r}"
    except ssl.SSLCertVerificationError as e:
        accepted, cert_rejected = False, True
        detail = f"cert verification failed: {e.verify_message}"
    except (ssl.SSLError, OSError) as e:
        accepted, detail = False, f"{type(e).__name__}: {e}"
    t.join(timeout=3)
    # Accept case must accept; reject cases must fail specifically on
    # certificate verification, not on a transport/server error.
    ok = accepted if expect_accept else cert_rejected
    return {"case": name, "accepted": accepted,
            "expected_accept": expect_accept, "pass": ok, "detail": detail}

def main():
    gen_certs()
    cases = [
        audit_case("valid CA-signed localhost", "valid.crt", "valid.key", True),
        audit_case("self-signed localhost", "selfsigned.crt", "selfsigned.key", False),
        audit_case("CA-signed wrong host", "wronghost.crt", "wronghost.key", False),
        audit_case("CA-signed expired", "expired.crt", "expired.key", False),
    ]
    result = {"openssl": subprocess.run(["openssl", "version"], capture_output=True,
                                        text=True).stdout.strip(),
              "client": "python ssl default verification + lab CA, min TLS1.2",
              "cases": cases, "passed": sum(c["pass"] for c in cases), "total": len(cases)}
    out = os.path.join(ROOT, "crypto/results/summary.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as fh: json.dump(result, fh, indent=2)
    for c in cases:
        print(f"[{'PASS' if c['pass'] else 'FAIL'}] {c['case']}: accepted={c['accepted']} ({c['detail']})")
    print(f"{result['passed']}/{result['total']} TLS audit cases passed")
    return 0 if result["passed"] == result["total"] else 1

if __name__ == "__main__":
    sys.exit(main())

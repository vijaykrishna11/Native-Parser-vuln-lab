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
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
       "-keyout", "ca.key", "-out", "ca.crt", "-days", "2",
       "-subj", "/CN=Lab Test CA")
    def csr(name, cn, san):
        sh("openssl", "req", "-newkey", "rsa:2048", "-nodes",
           "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={cn}")
        with open(os.path.join(WORK, f"{name}.ext"), "w") as fh:
            fh.write(f"subjectAltName=DNS:{san}\n")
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
       "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost")
    # Expired CA-signed cert via openssl ca with explicit dates.
    csr("expired", "localhost", "localhost")
    with open(os.path.join(WORK, "ca.cnf"), "w") as fh:
        fh.write("[ca]\ndefault_ca=lab\n[lab]\ndatabase=db.txt\nserial=serial.txt\n"
                 "new_certs_dir=.\ncertificate=ca.crt\nprivate_key=ca.key\n"
                 "default_md=sha256\npolicy=pol\ncopy_extensions=copy\n"
                 "[pol]\ncommonName=supplied\n")
    open(os.path.join(WORK, "db.txt"), "w").close()
    with open(os.path.join(WORK, "serial.txt"), "w") as fh: fh.write("1000\n")
    sh("openssl", "ca", "-batch", "-config", "ca.cnf", "-in", "expired.csr",
       "-out", "expired.crt", "-startdate", "20200101000000Z",
       "-enddate", "20210101000000Z", "-extfile", "expired.ext")

def serve_once(cert, key, port, ready):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(WORK, cert), os.path.join(WORK, key))
    with socket.socket() as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", port)); srv.listen(1); ready.set()
        try:
            conn, _ = srv.accept()
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.sendall(b"hello\n")
        except (ssl.SSLError, OSError):
            pass

def audit_case(name, cert, key, port, expect_accept):
    ready = threading.Event()
    t = threading.Thread(target=serve_once, args=(cert, key, port, ready), daemon=True)
    t.start(); ready.wait(2)
    ctx = ssl.create_default_context(cafile=os.path.join(WORK, "ca.crt"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                data = tls.recv(64)
                accepted, detail = True, f"TLS {tls.version()} cipher={tls.cipher()[0]} data={data!r}"
    except ssl.SSLCertVerificationError as e:
        accepted, detail = False, f"cert verification failed: {e.verify_message}"
    except (ssl.SSLError, OSError) as e:
        accepted, detail = False, f"{type(e).__name__}: {e}"
    t.join(timeout=3)
    return {"case": name, "accepted": accepted, "expected_accept": expect_accept,
            "pass": accepted == expect_accept, "detail": detail}

def main():
    gen_certs()
    cases = [
        audit_case("valid CA-signed localhost", "valid.crt", "valid.key", 18443, True),
        audit_case("self-signed localhost", "selfsigned.crt", "selfsigned.key", 18444, False),
        audit_case("CA-signed wrong host", "wronghost.crt", "wronghost.key", 18445, False),
        audit_case("CA-signed expired", "expired.crt", "expired.key", 18446, False),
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

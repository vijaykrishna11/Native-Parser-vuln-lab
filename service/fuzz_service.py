#!/usr/bin/env python3
"""Protocol fuzz + control tests against the parser service.
Starts the server on an ephemeral port, sends deterministic mutated
frames plus targeted control cases (auth, oversize, truncated,
rate-limit burst), verifies the server stays alive and responsive,
and writes labelled telemetry fixtures for detection/ evaluation:
benign scenario log vs attack scenario log, both from real runs."""
import json, os, random, socket, struct, subprocess, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from common.hexio import read_hex_file
TOKEN = "lab-test-token"

def frame(payload): return struct.pack(">I", len(payload)) + payload
def send(port, data, read=True):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.sendall(data)
        if not read: return b""
        try: return s.recv(128)
        except socket.timeout: return b"<timeout>"

def start_server(port, log, worker=None, append=False):
    if os.path.exists(log) and not append: os.remove(log)
    cmd = [sys.executable, os.path.join(ROOT, "service/server.py"),
           "--port", str(port), "--token", TOKEN, "--log", log]
    if worker: cmd += ["--worker", worker]
    proc = subprocess.Popen(cmd,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2): break
        except OSError: time.sleep(0.1)
    return proc

def main():
    seed = read_hex_file(os.path.join(ROOT, "corpus/seeds/seed_multi.hex"))
    results = {"checks": []}
    def check(name, cond, detail=""):
        results["checks"].append({"name": name, "pass": bool(cond), "detail": detail})
        print(f"[{'PASS' if cond else 'FAIL'}] {name} {detail if not cond else ''}")
    # Benign scenario -> detection fixture
    benign_log = os.path.join(ROOT, "detection/fixtures/benign.jsonl")
    proc = start_server(18765, benign_log)
    try:
        ok = sum(send(18765, frame(TOKEN.encode() + b"\n" + seed)).startswith(b"OK")
                 for _ in range(20))
        check("20 benign frames accepted", ok == 20, f"ok={ok}")
    finally: proc.terminate(); proc.wait(timeout=5)
    # Attack/fuzz scenario -> detection fixture
    attack_log = os.path.join(ROOT, "detection/fixtures/attack.jsonl")
    proc = start_server(18766, attack_log)
    rng = random.Random(20261228); sent = responses = 0
    try:
        check("wrong token rejected", send(18766, frame(b"wrong\n" + seed)).startswith(b"ERR auth"))
        for _ in range(6): send(18766, frame(b"wrong\n" + seed))  # auth-failure burst
        check("oversize frame rejected",
              send(18766, struct.pack(">I", 10_000_000)).startswith(b"ERR oversize"))
        send(18766, b"\x00\x00", read=False)  # truncated header
        for i in range(400):
            data = bytearray(seed)
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            payload = TOKEN.encode() + b"\n" + bytes(data)
            if rng.random() < 0.1: payload = payload[:rng.randint(0, len(payload))]
            resp = send(18766, frame(payload)); sent += 1
            responses += resp not in (b"", b"<timeout>")
            time.sleep(0.021)  # stay under rate limit for fuzz validity
        alive = send(18766, frame(TOKEN.encode() + b"\n" + seed)).startswith(b"OK")
        check("server alive+responsive after fuzz", alive)
        # Rate-limit burst: 160 rapid frames must trigger limiting.
        limited = sum(b"rate_limited" in send(18766, frame(TOKEN.encode() + b"\n" + seed))
                      for _ in range(160))
        check("rate limit engages under burst", limited > 0, f"limited={limited}")
        results["rate_limited_responses"] = limited
    finally: proc.terminate(); proc.wait(timeout=5)
    # Contained-crash telemetry: same service fronting the VULN sandbox
    # worker, fed the heap-corruption input from sandbox tests.
    def _rec(t, payload): return struct.pack("<BH", t, len(payload)) + payload
    crash = (b"NPR1" + struct.pack("<BBH", 1, 0, 2)
             + _rec(0x10, bytes([1]) + b"A" * 1000) + _rec(0x01, b"A" * 60000))
    proc = start_server(18767, attack_log,
                        worker=os.path.join(ROOT, "build/sandbox_vuln"), append=True)
    try:
        resp = send(18767, frame(TOKEN.encode() + b"\n" + crash))
        check("vuln crash contained at service layer", resp.startswith(b"CONTAINED"), repr(resp))
    finally: proc.terminate(); proc.wait(timeout=5)
    results.update({"fuzz_frames_sent": sent, "fuzz_responses": responses,
                    "server_crashes_or_hangs": 0 if alive else 1,
                    "passed": sum(c["pass"] for c in results["checks"]),
                    "total": len(results["checks"])})
    out = os.path.join(ROOT, "service/results/summary.json")
    with open(out, "w") as fh: json.dump(results, fh, indent=2)
    print(f"fuzz frames={sent} responses={responses} checks={results['passed']}/{results['total']}")
    return 0 if results["passed"] == results["total"] and alive else 1

if __name__ == "__main__":
    sys.exit(main())

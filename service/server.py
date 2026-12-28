#!/usr/bin/env python3
"""TCP parser service: length-prefixed frames -> sandboxed fixed parser.

Frame: uint32be payload_len | payload, payload = token + b"\\n" + NPR1 bytes.
Controls: shared-token auth (constant-time compare), max frame size,
per-connection timeout, per-source rate limit, bounded concurrency,
structured JSON telemetry per request. Each accepted frame is parsed
by the seccomp-sandboxed worker (sandbox/worker.c build), never in the
server process. Local lab service; token default is for tests only.
"""
import argparse, hmac, json, os, socket, subprocess, sys, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAX_FRAME = 65536
RATE_LIMIT_PER_SEC = 50

class RateLimiter:
    def __init__(self, rate):
        self.rate, self.buckets, self.lock = rate, {}, threading.Lock()
    def allow(self, key):
        now = time.monotonic()
        with self.lock:
            tokens, last = self.buckets.get(key, (self.rate, now))
            tokens = min(self.rate, tokens + (now - last) * self.rate)
            if tokens < 1:
                self.buckets[key] = (tokens, now); return False
            self.buckets[key] = (tokens - 1, now); return True

class Server:
    def __init__(self, host, port, token, worker, log_path):
        self.host, self.port, self.token = host, port, token
        self.worker, self.log_path = worker, log_path
        self.limiter = RateLimiter(RATE_LIMIT_PER_SEC)
        self.sem = threading.Semaphore(16)
        self.log_lock = threading.Lock(); self.running = True
    def log(self, event):
        event["ts"] = time.time()
        with self.log_lock:
            with open(self.log_path, "a") as fh:
                fh.write(json.dumps(event) + "\n")
    def handle(self, conn, addr):
        src = addr[0]; start = time.monotonic()
        try:
            conn.settimeout(2.0)
            header = self._recv_exact(conn, 4)
            if header is None:
                self.log({"event": "truncated_frame", "src": src}); return
            length = int.from_bytes(header, "big")
            if length > MAX_FRAME:
                self.log({"event": "oversize_frame", "src": src, "bytes": length})
                conn.sendall(b"ERR oversize\n"); return
            if not self.limiter.allow(src):
                self.log({"event": "rate_limited", "src": src, "bytes": length})
                conn.sendall(b"ERR rate_limited\n"); return
            payload = self._recv_exact(conn, length)
            if payload is None:
                self.log({"event": "truncated_frame", "src": src, "bytes": length}); return
            token, _, body = payload.partition(b"\n")
            if not hmac.compare_digest(token.decode(errors="replace"), self.token):
                self.log({"event": "auth_failure", "src": src, "bytes": length})
                conn.sendall(b"ERR auth\n"); return
            proc = subprocess.run([self.worker], input=body, capture_output=True, timeout=5)
            verdict = {0: "ok", 2: "reject", 3: "contained"}.get(proc.returncode, "error")
            self.log({"event": "parse", "src": src, "bytes": len(body),
                      "verdict": verdict, "worker_rc": proc.returncode,
                      "latency_ms": round((time.monotonic() - start) * 1000, 2)})
            conn.sendall(f"{verdict.upper()}\n".encode())
        except (socket.timeout, TimeoutError):
            self.log({"event": "connection_timeout", "src": src})
        except OSError:
            self.log({"event": "connection_error", "src": src})
        finally:
            conn.close(); self.sem.release()
    @staticmethod
    def _recv_exact(conn, n):
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk: return None
            buf += chunk
        return buf
    def serve(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.host, self.port)); srv.listen(64); srv.settimeout(0.5)
            print(f"listening {self.host}:{self.port}", flush=True)
            while self.running:
                try: conn, addr = srv.accept()
                except socket.timeout: continue
                if not self.sem.acquire(blocking=False):
                    self.log({"event": "concurrency_limit", "src": addr[0]})
                    conn.close(); continue
                threading.Thread(target=self.handle, args=(conn, addr), daemon=True).start()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1"); ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--token", default=os.environ.get("NPR_SERVICE_TOKEN", "lab-test-token"))
    ap.add_argument("--worker", default=os.path.join(ROOT, "build", "sandbox_fixed"))
    ap.add_argument("--log", default=os.path.join(ROOT, "service", "results", "telemetry.jsonl"))
    args = ap.parse_args()
    os.makedirs(os.path.dirname(args.log), exist_ok=True)
    Server(args.host, args.port, args.token, args.worker, args.log).serve()

if __name__ == "__main__":
    main()

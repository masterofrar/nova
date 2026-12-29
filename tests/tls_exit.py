#!/usr/bin/env python3
"""A TLS server program ends well while clients are still in the middle of their handshakes. (OpenSSL frees
its memory when a program ends, unless it's told not to, and threads that still use it then crash.) Each
run is a new process, as only its end can go wrong. Prints one summary line."""
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
NOVA = os.path.join(os.path.dirname(HERE), "nova")
CERT, KEY = os.path.join(HERE, "h3", "cert.pem"), os.path.join(HERE, "h3", "key.pem")
RUNS = 40
BUSY = 8                    # clients that do nothing but connect again and again


def client(port, context, say=None):
    """-> the first bytes of the answer to `say`, or None without one."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as sock, context.wrap_socket(sock) as tls:
            if say:
                tls.sendall(say)
                return tls.recv(100)
    except OSError:                     # the program has ended
        pass
    return None


def run(exe, kind, context):
    """One run of the program. -> its exit code"""
    p = subprocess.Popen([exe, kind, CERT, KEY], stdout=subprocess.PIPE, text=True)
    port = int(p.stdout.readline())

    def busy():
        while p.poll() is None:
            client(port, context)

    threads = [threading.Thread(target=busy, daemon=True) for _ in range(BUSY)]
    for t in threads:
        t.start()
    say = b"hi\n" if kind == "listener" else b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    answers = [client(port, context, say) for _ in range(3)]
    try:
        code = p.wait(30)
    except subprocess.TimeoutExpired:
        p.kill()
        raise SystemExit(f"FAIL {kind}: the program didn't end (answers: {answers})")
    for t in threads:
        t.join(20)
    p.stdout.close()
    return code


def main():
    context = ssl._create_unverified_context()
    with tempfile.TemporaryDirectory() as tmp:
        exe = os.path.join(tmp, "ends" + (".exe" if os.name == "nt" else ""))
        p = subprocess.run([sys.executable, NOVA, "build", os.path.join(HERE, "tls", "ends.nv"), "-o", exe], capture_output=True, text=True)
        if p.returncode != 0:
            raise SystemExit("FAIL to build\n" + p.stdout + p.stderr)
        bad = []
        for kind in ("listener", "https"):
            codes = [run(exe, kind, context) for _ in range(RUNS)]
            wrong = [c for c in codes if c != 0]
            if wrong:
                bad.append(f"{kind}: {len(wrong)} of {RUNS} runs ended badly, with the exit codes {sorted(set(wrong))}")
        if bad:
            raise SystemExit("FAIL " + "; ".join(bad))
    print(f"{RUNS} runs each of TlsListener and an HTTPS server, with {BUSY} clients connecting as they end")


if __name__ == "__main__":
    main()

"""HTTP/3 interop: a real browser (Chrome or Chromium, headless) loads a page and a fetch from
Nova's HTTP/3 server, forced onto QUIC. Its network log must show HTTP/3 responses with status
200. Prints "skip" when no Chrome is installed. Run by tests/run_tests.py.
"""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
NOVA = os.path.join(os.path.dirname(HERE), "nova")


def chrome():
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        p = shutil.which(name)
        if p:
            return p
    mac = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    if os.path.exists(mac):
        return mac
    for base in (os.environ.get("PROGRAMFILES", ""), os.environ.get("PROGRAMFILES(X86)", "")):
        p = os.path.join(base, "Google", "Chrome", "Application", "chrome.exe")
        if base and os.path.exists(p):
            return p
    return None


def spki_hash(pem_path):
    """base64(SHA-256(SubjectPublicKeyInfo)) of a certificate, for --ignore-certificate-errors-spki-list."""
    text = open(pem_path).read()
    first = text[text.index("-----BEGIN CERTIFICATE-----"):text.index("-----END CERTIFICATE-----")]   # the leaf
    der = base64.b64decode("".join(l for l in first.splitlines() if "-----" not in l))
    # walk the DER: Certificate -> tbsCertificate -> fields; the SPKI is the 7th (after an optional [0])
    def tlv(b, i):
        tag, n = b[i], b[i + 1]
        i += 2
        if n & 0x80:
            k = n & 0x7f
            n = int.from_bytes(b[i:i + k], "big")
            i += k
        return tag, i, i + n
    _, s, _ = tlv(der, 0)
    _, ts, te = tlv(der, s)
    i, fields = ts, []
    while i < te:
        tag, a, e = tlv(der, i)
        fields.append((tag, i, e))
        i = e
    if fields[0][0] == 0xa0:
        fields = fields[1:]
    _, a, e = fields[5]
    return base64.b64encode(hashlib.sha256(der[a:e]).digest()).decode()


def main():
    exe = chrome()
    if not exe:
        print("skip: no Chrome or Chromium installed")
        return 0
    notes = []
    for retry in (False, True):
        r = run(exe, retry)
        if isinstance(r, int):
            return r
        notes.append(r)
    print("Chrome loaded a page and a fetch over HTTP/3, also through a Retry (" + "; ".join(notes) + ")")
    return 0


def run(exe, retry):
    d = os.path.join(HERE, "h3")
    with tempfile.TemporaryDirectory() as t:
        srv_exe = os.path.join(t, "h3server" + (".exe" if os.name == "nt" else ""))
        p = subprocess.run([sys.executable, NOVA, "build", os.path.join(d, "server.nv"), "-o", srv_exe], capture_output=True, text=True)
        if p.returncode != 0:
            print(p.stdout + p.stderr)
            return 1
        env = dict(os.environ, NOVA_HTTP3_RETRY="1" if retry else "0")
        srv = subprocess.Popen([srv_exe, d], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
        try:
            port = srv.stdout.readline().strip()
            log = os.path.join(t, "net.json")
            args = [exe, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", "--user-data-dir=" + os.path.join(t, "profile"),
                    "--enable-quic", f"--origin-to-force-quic-on=127.0.0.1:{port}",
                    "--ignore-certificate-errors-spki-list=" + spki_hash(os.path.join(d, "cert.pem")),
                    "--log-net-log=" + log, "--virtual-time-budget=5000", "--dump-dom", f"https://127.0.0.1:{port}/"]
            r = subprocess.run(args, capture_output=True, text=True, timeout=120)
        finally:
            srv.stdin.close()
            srv.wait(timeout=30)
        dom = r.stdout
        try:
            net = json.load(open(log, encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            net = {"constants": {"logEventTypes": {}}, "events": []}
        types = {v: k for k, v in net["constants"]["logEventTypes"].items()}
        if "nova h3 ok 100000" not in dom:
            version = subprocess.run([exe, "--version"], capture_output=True, text=True).stdout.strip()
            why = [f"{types.get(e['type'])} {e.get('params')}" for e in net["events"]
                   if any(k in (types.get(e["type"]) or "") for k in ("CLOSE", "FAILED", "ERROR", "TRANSPORT_PARAMETERS", "VERSION"))]
            print(f"{version}: the page didn't load over HTTP/3:\n" + dom[-1000:]
                  + "\n".join(l for l in r.stderr.splitlines() if "dbus" not in l.lower())[-2000:] + "\n" + "\n".join(why[:40]))
            return 1
        statuses = []
        for e in net["events"]:
            if types.get(e["type"]) == "HTTP3_HEADERS_DECODED":
                statuses += [h for h in e.get("params", {}).get("headers", []) if h.startswith(":status")]
        ok = statuses.count(":status: 200")
        if ok < 2:
            print("Chrome's log shows no HTTP/3 responses: " + ", ".join(statuses))
            return 1
        # after a Retry the server's transport parameters name the id the Retry gave
        retried = any("retry_source_connection_id" in json.dumps(e.get("params", {})) for e in net["events"]
                      if types.get(e["type"]) == "QUIC_SESSION_TRANSPORT_PARAMETERS_RECEIVED")
        if retry and not retried:
            print("the server was asked to send a Retry, but Chrome's log shows none")
            return 1
        return f"{ok} responses with status 200" + (", after a Retry" if retry else "")


if __name__ == "__main__":
    sys.exit(main())

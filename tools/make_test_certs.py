#!/usr/bin/env python3
"""Make the certificates tests/run/tls.nv and http3.nv use and write them into those files.

A test CA (valid 20 years) signs a server certificate for localhost / 127.0.0.1. The server
certificate is valid 825 days, the most Apple's TLS accepts, so run this again before it expires:

    python tools/make_test_certs.py

Needs the openssl command-line tool.
"""
import base64, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TEST = os.path.join(HERE, "..", "tests", "run", "tls.nv")
TESTS = [TEST, os.path.join(HERE, "..", "tests", "run", "http3.nv")]


def run(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def main():
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "leaf.ext"), "w") as f:
            f.write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                    "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
                    "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
        run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", "ca.key", "-out", "ca.pem", "-days", "7300", "-subj", "/CN=Nova Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
        run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=localhost", cwd=d)
        run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-out", "leaf.pem", "-days", "825", "-sha256", "-extfile", "leaf.ext", cwd=d)
        run("pkcs12", "-export", "-in", "leaf.pem", "-inkey", "leaf.key", "-certfile", "ca.pem",
            "-out", "leaf.p12", "-passout", "pass:nova", "-certpbe", "AES-256-CBC", "-keypbe", "AES-256-CBC",
            "-macalg", "SHA256", cwd=d)
        read = lambda n: open(os.path.join(d, n)).read().strip()
        ca, chain, key = read("ca.pem"), read("leaf.pem") + "\n" + read("ca.pem"), read("leaf.key")
        p12 = base64.b64encode(open(os.path.join(d, "leaf.p12"), "rb").read()).decode()
    for path in TESTS:
        src = open(path, encoding="utf-8").read()
        def put(name, value, quoted3):
            nonlocal src
            if quoted3:
                src = re.sub(r'val %s = """\n.*?\n"""' % name, lambda m: 'val %s = """\n%s\n"""' % (name, value), src, flags=re.S)
            else:
                src = re.sub(r'val %s = "[^"]*"' % name, lambda m: 'val %s = "%s"' % (name, value), src)
        put("CERT", ca, True)        # what clients trust: the test CA
        put("CHAIN", chain, True)    # what the server presents
        put("KEY", key, True)
        put("P12", p12, False)
        open(path, "w", encoding="utf-8").write(src)
        print("updated", os.path.relpath(path))
    h3 = os.path.join(HERE, "..", "tests", "h3")          # the browser test's server
    open(os.path.join(h3, "cert.pem"), "w").write(chain + "\n")
    open(os.path.join(h3, "key.pem"), "w").write(key + "\n")
    print("updated", os.path.relpath(h3))


if __name__ == "__main__":
    sys.exit(main())

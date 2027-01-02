#!/usr/bin/env python3
"""Make the certificates tests/run/tls.nv, http3.nv and tls_redirects.nv use and write them into those files.

A test CA (valid 20 years) signs a server certificate for localhost / 127.0.0.1. The server
certificate is valid 825 days, the most Apple's TLS accepts, so run this again before it expires:

    python tools/make_test_certs.py

tests/android/tls_servers.py makes its own with the functions here each time it runs, an expired
one among them. Needs the openssl command-line tool.
"""
import base64, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TEST = os.path.join(HERE, "..", "tests", "run", "tls.nv")
TESTS = [TEST] + [os.path.join(HERE, "..", "tests", "run", name) for name in ("http3.nv", "tls_redirects.nv")]


def run(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def make_ca(d, name, title):
    """A test CA, valid 20 years: <name>.pem and <name>.key in the folder `d`."""
    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", name + ".key", "-out", name + ".pem", "-days", "7300", "-subj", "/CN=" + title,
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)


def make_server(d, name, ca, alt_names, title="localhost", expired=False):
    """A server certificate signed by `ca`: <name>.pem and <name>.key in the folder `d`. An expired
    one was valid in January 2020; the others are for 825 days, the most Apple's TLS accepts."""
    with open(os.path.join(d, name + ".ext"), "w") as f:
        f.write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=serverAuth\nsubjectAltName=%s\n"
                "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n" % alt_names)
    run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", name + ".key", "-out", name + ".csr", "-subj", "/CN=" + title, cwd=d)
    signer = ["-in", name + ".csr", "-out", name + ".pem", "-extfile", name + ".ext"]
    if expired:                                         # only `openssl ca` takes dates
        with open(os.path.join(d, "ca.conf"), "w") as f:
            f.write("[ca]\ndefault_ca=test\n[test]\ndatabase=index.txt\nnew_certs_dir=.\nrand_serial=yes\n"
                    "default_md=sha256\npolicy=names\n[names]\ncommonName=supplied\n")
        open(os.path.join(d, "index.txt"), "w").close()
        run("ca", "-batch", "-notext", "-config", "ca.conf", "-cert", ca + ".pem", "-keyfile", ca + ".key",
            "-startdate", "20200101000000Z", "-enddate", "20200201000000Z", *signer, cwd=d)
    else:
        run("x509", "-req", "-CA", ca + ".pem", "-CAkey", ca + ".key", "-CAcreateserial", "-days", "825",
            "-sha256", *signer, cwd=d)


def main():
    with tempfile.TemporaryDirectory() as d:
        make_ca(d, "ca", "Nova Test CA")
        make_server(d, "leaf", "ca", "DNS:localhost,IP:127.0.0.1")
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

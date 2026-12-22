"""Differential tests of Nova's public-key crypto against OpenSSL.

    python3 tests/crypto_diff.py [rounds]       (default 6 rounds; the CI's weekly job runs more)

Random keys and messages, both directions: what Nova signs, OpenSSL must accept, and the other
way round; tampered messages and signatures must be rejected; encryption and key exchange must
agree; damaged keys must be refused without crashing. Run by tests/run_tests.py when OpenSSL
is installed.
"""
import base64
import os
import random
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
NOVA = os.path.join(os.path.dirname(HERE), "nova")
failures = []
counts = {}


def check(what, cond, detail=""):
    counts[what] = counts.get(what, 0) + 1
    if not cond:
        failures.append(f"{what}: {detail}")


def sh(*cmd, ok=True):
    p = subprocess.run(list(cmd), capture_output=True)
    if ok and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr.decode(errors='replace')[:500]}")
    return p


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 6
    openssl = shutil.which("openssl")
    if not openssl:
        print("skip: openssl isn't installed")
        return 0
    ver = subprocess.run([openssl, "version"], capture_output=True, text=True).stdout
    if not ver.startswith("OpenSSL 3"):
        print(f"skip: needs OpenSSL 3 (found {ver.strip() or 'an unknown version'})")
        return 0
    rng = random.Random(int.from_bytes(os.urandom(8), "big"))
    with tempfile.TemporaryDirectory() as t:
        tool = os.path.join(t, "tool" + (".exe" if os.name == "nt" else ""))
        p = subprocess.run([sys.executable, NOVA, "build", "--release", os.path.join(HERE, "crypto", "tool.nv"), "-o", tool],
                           capture_output=True, text=True)
        if p.returncode != 0:
            print(p.stdout + p.stderr)
            return 1

        def f(name):
            return os.path.join(t, name)

        def nova(*args):
            p = subprocess.run([tool, *args], capture_output=True, text=True)
            if p.returncode != 0:
                failures.append(f"nova {' '.join(args)} crashed: {p.stderr[-800:]}")
            return p.stdout.strip()

        def write(name, data):
            with open(f(name), "wb") as fh:
                fh.write(data)

        def read(name):
            with open(f(name), "rb") as fh:
                return fh.read()

        def flip(data):
            b = bytearray(data)
            i = rng.randrange(len(b))
            b[i] ^= 1 << rng.randrange(8)
            return bytes(b)

        for rnd in range(rounds):
            bits = [2048, 3072, 2048, 4096, 2048, 3072][rnd % 6]
            sh(openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}", "-out", f("rsa.pem"))
            sh(openssl, "pkey", "-in", f("rsa.pem"), "-pubout", "-out", f("rsa.pub"))
            if rnd % 2:          # the traditional PKCS#1 form too
                sh(openssl, "rsa", "-in", f("rsa.pem"), "-traditional", "-out", f("rsa.pem"))
            sh(openssl, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", f("ec.pem"))
            sh(openssl, "pkey", "-in", f("ec.pem"), "-pubout", "-out", f("ec.pub"))
            msg = os.urandom(rng.choice([0, 1, 31, 32, 33, 64, 1000, rng.randrange(1, 5000)]))
            write("msg", msg)
            write("msg2", flip(msg) if msg else b"x")

            # RSA PKCS#1 v1.5
            nova("sign-pkcs1", f("rsa.pem"), f("msg"), f("sig"))
            r = sh(openssl, "dgst", "-sha256", "-verify", f("rsa.pub"), "-signature", f("sig"), f("msg"), ok=False)
            check("PKCS#1 v1.5: OpenSSL accepts Nova's signature", r.returncode == 0, r.stdout + r.stderr)
            sh(openssl, "dgst", "-sha256", "-sign", f("rsa.pem"), "-out", f("sig"), f("msg"))
            check("PKCS#1 v1.5: Nova accepts OpenSSL's signature", nova("verify-pkcs1", f("rsa.pub"), f("msg"), f("sig")) == "true")
            check("PKCS#1 v1.5: Nova rejects another message", nova("verify-pkcs1", f("rsa.pub"), f("msg2"), f("sig")) == "false")
            write("bad", flip(read("sig")))
            check("PKCS#1 v1.5: Nova rejects a damaged signature", nova("verify-pkcs1", f("rsa.pub"), f("msg"), f("bad")) == "false")

            # RSA-PSS (SHA-256): Nova signs with a 32-byte salt; it accepts any salt length
            nova("sign-pss", f("rsa.pem"), f("msg"), f("sig"))
            r = sh(openssl, "dgst", "-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32",
                   "-verify", f("rsa.pub"), "-signature", f("sig"), f("msg"), ok=False)
            check("PSS: OpenSSL accepts Nova's signature", r.returncode == 0, r.stdout + r.stderr)
            for salt in ("32", "max", "0"):
                sh(openssl, "dgst", "-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt", f"rsa_pss_saltlen:{salt}",
                   "-sign", f("rsa.pem"), "-out", f("sig"), f("msg"))
                check(f"PSS: Nova accepts OpenSSL's signature (salt {salt})", nova("verify-pss", f("rsa.pub"), f("msg"), f("sig")) == "true")
            check("PSS: Nova rejects another message", nova("verify-pss", f("rsa.pub"), f("msg2"), f("sig")) == "false")
            write("bad", flip(read("sig")))
            check("PSS: Nova rejects a damaged signature", nova("verify-pss", f("rsa.pub"), f("msg"), f("bad")) == "false")

            # RSA-OAEP (SHA-256, MGF1-SHA-256)
            secret = os.urandom(rng.randrange(0, 190))
            write("plain", secret)
            nova("encrypt", f("rsa.pub"), f("plain"), f("enc"))
            oaep = ["-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256"]
            r = sh(openssl, "pkeyutl", "-decrypt", "-inkey", f("rsa.pem"), "-in", f("enc"), "-out", f("dec"), *oaep, ok=False)
            check("OAEP: OpenSSL decrypts what Nova encrypted", r.returncode == 0 and read("dec") == secret, r.stderr)
            sh(openssl, "pkeyutl", "-encrypt", "-pubin", "-inkey", f("rsa.pub"), "-in", f("plain"), "-out", f("enc"), *oaep)
            check("OAEP: Nova decrypts what OpenSSL encrypted",
                  nova("decrypt", f("rsa.pem"), f("enc"), f("dec")) == "ok" and read("dec") == secret)
            write("bad", flip(read("enc")))
            check("OAEP: Nova refuses a damaged message", nova("decrypt", f("rsa.pem"), f("bad"), f("dec")) == "refused")

            # ECDSA P-256 (DER signatures)
            nova("sign-ec", f("ec.pem"), f("msg"), f("sig"))
            r = sh(openssl, "dgst", "-sha256", "-verify", f("ec.pub"), "-signature", f("sig"), f("msg"), ok=False)
            check("ECDSA: OpenSSL accepts Nova's signature", r.returncode == 0, r.stdout + r.stderr)
            sh(openssl, "dgst", "-sha256", "-sign", f("ec.pem"), "-out", f("sig"), f("msg"))
            check("ECDSA: Nova accepts OpenSSL's signature", nova("verify-ec", f("ec.pub"), f("msg"), f("sig")) == "true")
            check("ECDSA: Nova rejects another message", nova("verify-ec", f("ec.pub"), f("msg2"), f("sig")) == "false")
            write("bad", flip(read("sig")))
            check("ECDSA: Nova rejects a damaged signature", nova("verify-ec", f("ec.pub"), f("msg"), f("bad")) == "false")

            # ECDH: the same secret as OpenSSL's
            sh(openssl, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", f("ec2.pem"))
            sh(openssl, "pkey", "-in", f("ec2.pem"), "-pubout", "-out", f("ec2.pub"))
            nova("ecdh", f("ec.pem"), f("ec2.pub"), f("shared"))
            sh(openssl, "pkeyutl", "-derive", "-inkey", f("ec.pem"), "-peerkey", f("ec2.pub"), "-out", f("shared2"))
            check("ECDH: the same secret as OpenSSL", read("shared") == read("shared2"))

            # keys Nova makes pass OpenSSL's own checks
            if rnd < 2:
                nova("gen-rsa", "2048", f("nrsa.pem"))
                r = sh(openssl, "rsa", "-in", f("nrsa.pem"), "-check", "-noout", ok=False)
                check("a Nova RSA key passes openssl rsa -check", r.returncode == 0, r.stdout + r.stderr)
            nova("gen-ec", "-", f("nec.pem"))
            r = sh(openssl, "pkey", "-in", f("nec.pem"), "-check", "-noout", ok=False)
            check("a Nova EC key passes openssl pkey -check", r.returncode == 0, r.stdout + r.stderr)

            # damaged keys: refused or loaded, never a crash
            for name, kind in (("rsa.pem", "load-private"), ("rsa.pub", "load-public"),
                               ("ec.pem", "load-private"), ("ec.pub", "load-public")):
                text = read(name).decode()
                body = "".join(l for l in text.splitlines() if not l.startswith("-----"))
                der = base64.b64decode(body)
                label = text.splitlines()[0][11:-5]
                for _ in range(4):
                    d = bytearray(der)
                    for _ in range(rng.randrange(1, 4)):
                        i = rng.randrange(len(d))
                        d[i] = rng.randrange(256)
                    if rng.random() < 0.3:
                        d = d[:rng.randrange(len(d))]
                    pem = f"-----BEGIN {label}-----\n" + base64.encodebytes(bytes(d)).decode() + f"-----END {label}-----\n"
                    write("damaged.pem", pem.encode())
                    out = nova(kind, f("damaged.pem"), f("msg"))
                    check("damaged keys are refused or loaded, without crashing", out in ("loaded", "refused"), out)
            # a private key whose CRT values don't match is refused at load (not a crash while signing)
            if rnd == 0:
                sh(openssl, "rsa", "-in", f("rsa.pem"), "-traditional", "-out", f("trad.pem"))
                text = read("trad.pem").decode()
                body = "".join(l for l in text.splitlines() if not l.startswith("-----"))
                der = bytearray(base64.b64decode(body))
                der[-5] ^= 0x01                           # inside the last field (the coefficient)
                pem = "-----BEGIN RSA PRIVATE KEY-----\n" + base64.encodebytes(bytes(der)).decode() + "-----END RSA PRIVATE KEY-----\n"
                write("inconsistent.pem", pem.encode())
                check("an inconsistent RSA key is refused", nova("load-private", f("inconsistent.pem"), f("msg")) == "refused")

    total = sum(counts.values())
    for what, n in counts.items():
        print(f"  {'ok  ' if not any(x.startswith(what + ':') for x in failures) else 'FAIL'}  {what} ({n})")
    for x in failures[:20]:
        print("    " + x[:600])
    print(f"{total - len(failures)}/{total} checks passed in {rounds} rounds")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

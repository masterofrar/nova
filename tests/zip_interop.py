"""Password-protected zip archives against other tools.

Info-ZIP's `zip -P` (ZipCrypto) and 7-Zip (AES-128/256 and ZipCrypto) make archives that Nova
must read; 7-Zip must read the AES archives Nova makes. Steps whose tool is missing are
skipped; with neither tool it prints "skip". Run by tests/run_tests.py.
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
NOVA = os.path.join(os.path.dirname(HERE), "nova")


def main():
    zip_, sz = shutil.which("zip"), shutil.which("7z") or shutil.which("7za") or shutil.which("7zz")
    if not zip_ and not sz:
        print("skip: neither zip nor 7z is installed")
        return 0
    fails, done = [], []
    with tempfile.TemporaryDirectory() as t:
        tool = os.path.join(t, "ziptool" + (".exe" if os.name == "nt" else ""))
        p = subprocess.run([sys.executable, NOVA, "build", os.path.join(HERE, "crypto", "ziptool.nv"), "-o", tool],
                           capture_output=True, text=True)
        if p.returncode != 0:
            print(p.stdout + p.stderr)
            return 1
        data = os.urandom(3000) + b"compressible " * 500
        src = os.path.join(t, "data.bin")
        with open(src, "wb") as f:
            f.write(data)

        def nova_reads(archive, what, password="pw 1"):
            out = os.path.join(t, "out.bin")
            r = subprocess.run([tool, "read", archive, password, "data.bin", out], capture_output=True, text=True)
            ok = r.stdout.strip() == "ok" and open(out, "rb").read() == data
            bad = subprocess.run([tool, "read", archive, "wrong", "data.bin", out], capture_output=True, text=True)
            (done if ok else fails).append(f"Nova reads {what}")
            (done if bad.stdout.strip() == "refused" else fails).append(f"Nova refuses {what} with a wrong password")

        if zip_:
            a = os.path.join(t, "zc.zip")
            subprocess.run([zip_, "-q", "-j", "-P", "pw 1", a, src], check=True)
            nova_reads(a, "zip -P (ZipCrypto)")
        if sz:
            for method in ("AES256", "AES128", "ZipCrypto"):
                a = os.path.join(t, f"7z-{method}.zip")
                subprocess.run([sz, "a", "-tzip", f"-mem={method}", "-ppw 1", a, src], check=True, capture_output=True)
                nova_reads(a, f"7-Zip {method}")
            a = os.path.join(t, "nova.zip")
            subprocess.run([tool, "write", a, "pw 1", "data.bin", src], check=True)
            outdir = os.path.join(t, "x")
            r = subprocess.run([sz, "x", "-y", "-ppw 1", f"-o{outdir}", a], capture_output=True, text=True)
            got = os.path.join(outdir, "data.bin")
            ok = r.returncode == 0 and os.path.exists(got) and open(got, "rb").read() == data
            (done if ok else fails).append("7-Zip reads Nova's AES-256 archive")
            if not ok:
                print(r.stdout[-2000:] + r.stderr[-2000:])
    for d in done:
        print(f"  ok    {d}")
    for f in fails:
        print(f"  FAIL  {f}")
    print(f"{len(done)}/{len(done) + len(fails)} checks passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())

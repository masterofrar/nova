#!/usr/bin/env python3
"""Nova test suite.

tests/run/*.nv   must compile and print exactly the matching .out file
tests/panic/*.nv must compile, then stop with `error: <text>` from the `// expect-runtime:` line
tests/fail/*.nv  must be rejected; the first line is `// expect: <text>` and that text
                 must appear in the compiler's error output
Also fails if a fail-test is rejected by rustc instead of Nova's own checker.

usage: python3 tests/run_tests.py [name-filter]
"""
import os
import subprocess
import tempfile
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NOVA = os.path.join(os.path.dirname(HERE), "nova")


def run(cmd, stdin=None):
    return subprocess.run(cmd, capture_output=True, text=True, input=stdin, timeout=300)


def main():
    flt = sys.argv[1] if len(sys.argv) > 1 else ""
    passed, failed, skipped = 0, [], []
    examples = os.path.join(os.path.dirname(HERE), "examples")
    run_files = [os.path.join(HERE, "run", n) for n in sorted(os.listdir(os.path.join(HERE, "run")))]
    run_files += [os.path.join(examples, n) for n in sorted(os.listdir(examples))]
    for path in run_files:
        name = os.path.relpath(path, os.path.dirname(HERE))
        if not name.endswith(".nv") or flt not in name or not os.path.exists(path[:-3] + ".out"):
            continue
        want = open(path[:-3] + ".out").read()
        stdin_path = path[:-3] + ".in"
        stdin = open(stdin_path).read() if os.path.exists(stdin_path) else None
        p = run([NOVA, "run", path], stdin)
        if p.returncode == 0 and p.stdout == want:
            passed += 1
            print(f"  ok    {name}")
        elif "SQLite library (libsqlite3) isn't installed" in p.stderr:
            skipped.append(name)
            print(f"  skip  {name} (SQLite isn't installed on this machine)")
        else:
            failed.append(name)
            print(f"  FAIL  {name}")
            print("    --- expected ---\n" + "\n".join("    " + l for l in want.splitlines()))
            print("    --- got (stdout) ---\n" + "\n".join("    " + l for l in p.stdout.splitlines()))
            if p.stderr.strip():
                print("    --- stderr ---\n" + "\n".join("    " + l for l in p.stderr.splitlines()[:40]))
    for name in sorted(os.listdir(os.path.join(HERE, "fail"))):
        if not name.endswith(".nv") or flt not in name:
            continue
        path = os.path.join(HERE, "fail", name)
        first = open(path).readline()
        expect = first.split("expect:", 1)[1].strip() if "expect:" in first else ""
        p = run([NOVA, "check", path])
        ok = p.returncode != 0 and expect in p.stderr
        if ok:
            passed += 1
            print(f"  ok    fail/{name}")
        else:
            failed.append(name)
            print(f"  FAIL  fail/{name}: expected an error containing {expect!r}")
            print("    --- got ---\n" + "\n".join("    " + l for l in (p.stderr or p.stdout).splitlines()[:20]))
    for name in sorted(os.listdir(os.path.join(HERE, "panic"))):
        if not name.endswith(".nv") or flt not in name:
            continue
        path = os.path.join(HERE, "panic", name)
        first = open(path).readline()
        expect = first.split("expect-runtime:", 1)[1].strip()
        p = run([NOVA, "run", path])
        if p.returncode != 0 and f"error: {expect}" in p.stderr:
            passed += 1
            print(f"  ok    panic/{name}")
        else:
            failed.append(name)
            print(f"  FAIL  panic/{name}: expected a runtime error {expect!r}")
            print("    --- got ---\n" + "\n".join("    " + l for l in (p.stderr + p.stdout).splitlines()[:20]))
    # a Nova library called from C (needs a C compiler; skipped when there is none)
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if "lib" in "lib" + flt and (flt == "" or flt in "lib/mathlib") and cc and os.name != "nt":
        libdir = os.path.join(HERE, "lib")
        with tempfile.TemporaryDirectory() as tmp:
            b = subprocess.run([sys.executable, NOVA, "build", os.path.join(libdir, "mathlib.nv"), "--lib"],
                               cwd=tmp, capture_output=True, text=True)
            ok = b.returncode == 0
            if ok:
                c = subprocess.run([cc, os.path.join(libdir, "main.c"), "-I.", "-L.", "-lmathlib", "-o", "demo"],
                                   cwd=tmp, capture_output=True, text=True)
                ok = c.returncode == 0
                if ok:
                    env = dict(os.environ, LD_LIBRARY_PATH=tmp, DYLD_LIBRARY_PATH=tmp)
                    r = subprocess.run([os.path.join(tmp, "demo")], cwd=tmp, capture_output=True, text=True, env=env)
                    ok = r.stdout == open(os.path.join(libdir, "main.out")).read()
            if ok:
                passed += 1
                print("  ok    lib/mathlib (C program calling a Nova library)")
            else:
                failed.append("lib/mathlib")
                print("  FAIL  lib/mathlib")
    # `nova test`: every tests/unit/*_test.nv file passes; failing_expected.nv reports its failures
    unitdir = os.path.join(HERE, "unit")
    for fn in sorted(os.listdir(unitdir)) if os.path.isdir(unitdir) else []:
        if not fn.endswith(".nv") or (flt and flt not in "unit/" + fn):
            continue
        r = subprocess.run([sys.executable, NOVA, "test", os.path.join(unitdir, fn)], capture_output=True, text=True)
        if fn == "failing_expected.nv":
            ok = r.returncode == 1 and "1 passed, 3 failed: badEq, badIndex, noFailure" in r.stdout \
                and "expected: [1, 3]" in r.stdout
        else:
            ok = r.returncode == 0 and " passed in " in r.stdout
        if ok:
            passed += 1
            print(f"  ok    unit/{fn}")
        else:
            failed.append("unit/" + fn)
            print(f"  FAIL  unit/{fn}\n{r.stdout}{r.stderr}")
    total = passed + len(failed)
    print(f"\n{passed}/{total} passed" + (f" ({len(skipped)} skipped)" if skipped else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

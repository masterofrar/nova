#!/usr/bin/env python3
"""Nova test suite.

tests/run/*.nv   must compile and print exactly the matching .out file
tests/panic/*.nv must compile, then stop with `error: <text>` from the `// expect-runtime:` line
tests/fail/*.nv  must be rejected; the first line is `// expect: <text>` and that text
                 must appear in the compiler's error output
Also fails if a fail-test is rejected by rustc instead of Nova's own checker.

usage: python3 tests/run_tests.py [name-filter] [--target NAME]

--target runs every program for another target (for example linux-arm64 under QEMU);
see `nova targets`.
"""
import os
import subprocess
import tempfile
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NOVA = os.path.join(os.path.dirname(HERE), "nova")


TARGET = []


def run(cmd, stdin=None):
    # run the `nova` script through Python so this also works on Windows
    if cmd and cmd[0] == NOVA:
        cmd = [sys.executable] + cmd + TARGET
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          input=stdin, timeout=600)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def android_skips():
    """tests/android/skip.txt: the tests that can't pass on Android -> why."""
    lines = [l for l in read(os.path.join(HERE, "android", "skip.txt")).splitlines() if l and not l.startswith("#")]
    return {name: reason.strip() for name, _, reason in (l.partition(": ") for l in lines)}


JVM_CHECKS = ["jniStrings", "bytes", "nullable", "resultThrows", "panicThrows", "afterPanic", "deinitErrors",
              "tempDirBeforeInit", "tempDirAfterInit", "manyThreads", "tlsGood12", "tlsGood13", "tlsServerName",
              "tlsUnknownCa", "tlsWrongHost", "tlsExpired", "tlsExtraRoot", "tlsOnlyTheseRoots", "tlsInsecure13",
              "tlsInsecure12", "tlsMax12", "tlsBigBody", "tlsWriters", "tlsPeerCloses", "tlsSilentServer", "https", "verifyChain",
              "httpsServer", "noInternetPermission", "tlsManyThreads"]


def android_jvm():
    """Build tests/android/androidlib.nv for this machine's Java and call it from there, with
    Java's own checks of JNI calls on. -> what went wrong, or None."""
    sys.path.insert(0, os.path.join(HERE, "android"))
    import tls_servers
    env = {k: v for k, v in os.environ.items() if k not in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS")}      # they add output
    with tempfile.TemporaryDirectory() as tmp, tls_servers.running(tmp) as servers:
        trusted = os.path.join(tmp, "trusted.p12")                      # what this Java trusts from the start
        ports = [f"-Dport.{name}={port}" for name, port in servers.items() if isinstance(port, int)]
        libs = os.path.join(tmp, "androidlib-android", "jniLibs")
        for cmd in ([sys.executable, NOVA, "build", os.path.join(HERE, "android", "androidlib.nv"), "--lib", "--jvm"],
                    ["javac", "-encoding", "UTF-8", "-d", tmp, os.path.join(HERE, "android", "jvm", "NovaJvmTest.java")],
                    ["keytool", "-importcert", "-noprompt", "-file", os.path.join(tmp, "system.pem"), "-keystore", trusted,
                     "-storepass", "nova-test"],
                    ["java", "-Xcheck:jni", "-Djavax.net.ssl.trustStore=" + trusted, "-Djavax.net.ssl.trustStorePassword=nova-test",
                     "-Dcertificates=" + tmp, *ports, "-cp", tmp, "LIBS", "nova.androidlib.NovaJvmTest"]):
            if "LIBS" in cmd:
                cmd[cmd.index("LIBS")] = "-Djava.library.path=" + os.path.join(libs, os.listdir(libs)[0])
            r = subprocess.run(cmd, cwd=tmp, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
                               timeout=900)
            if r.returncode != 0:
                return f"$ {' '.join(cmd)}\n{r.stdout}{r.stderr}"
        if not os.path.isfile(os.path.join(tmp, "androidlib-android", "kotlin", "nova", "androidlib", "Androidlib.kt")):
            return "there is no Kotlin file"
    # nothing but the ok lines: Java prints its warnings about JNI calls among them
    if r.stdout.splitlines() != [f"ok {name}" for name in JVM_CHECKS] or r.stderr:
        return r.stdout + r.stderr
    return None


def main():
    args = sys.argv[1:]
    if "--target" in args:
        i = args.index("--target")
        TARGET.extend(["--target", args[i + 1]])
        del args[i:i + 2]
        print(f"target: {args and args[0] or 'all tests'} for {TARGET[1]}")
    android = bool(TARGET) and TARGET[1].startswith("android")
    cant = android_skips() if android else {}
    flt = args[0] if args else ""
    passed, failed, skipped = 0, [], []
    examples = os.path.join(os.path.dirname(HERE), "examples")
    run_files = [os.path.join(HERE, "run", n) for n in sorted(os.listdir(os.path.join(HERE, "run")))]
    run_files += [os.path.join(examples, n) for n in sorted(os.listdir(examples))]
    if os.environ.get("NOVA_NET_TESTS") == "1":      # tests that need the internet (CI sets this)
        net = os.path.join(HERE, "net")
        run_files += [os.path.join(net, n) for n in sorted(os.listdir(net))]
    # tests/db/<name>.nv: run when NOVA_TEST_<NAME> holds a database URL (CI's service containers),
    # or when a throwaway server can be started here (PostgreSQL, Redis)
    dbdir = os.path.join(HERE, "db")
    db_files = [os.path.join(dbdir, n) for n in sorted(os.listdir(dbdir)) if n.endswith(".nv")]
    db_wanted = {os.path.basename(f)[:-3].upper() for f in db_files if flt in os.path.relpath(f, os.path.dirname(HERE))}
    if db_wanted and not TARGET:
        import db_servers
        import atexit
        atexit.register(db_servers.stop)
        os.environ.update(db_servers.start(db_wanted))
    require = os.environ.get("NOVA_DB_REQUIRE") == "1"      # the CI database job: a skip is a failure
    for f in db_files:
        rel = os.path.relpath(f, os.path.dirname(HERE))
        if require and os.path.basename(f)[:-3].upper() in db_wanted and \
                (not os.environ.get("NOVA_TEST_" + os.path.basename(f)[:-3].upper()) or not os.path.exists(f[:-3] + ".out")):
            failed.append(rel)
            print(f"  FAIL  {rel} (NOVA_DB_REQUIRE=1, but there's no server URL or no .out file)")
            continue
        if os.environ.get("NOVA_TEST_" + os.path.basename(f)[:-3].upper()):
            run_files.append(f)
        elif os.path.basename(f)[:-3].upper() in db_wanted:
            skipped.append(os.path.relpath(f, os.path.dirname(HERE)))
            print(f"  skip  {os.path.relpath(f, os.path.dirname(HERE))} (no {os.path.basename(f)[:-3]} server; set NOVA_TEST_{os.path.basename(f)[:-3].upper()} to a URL)")
    for path in run_files:
        name = os.path.relpath(path, os.path.dirname(HERE))
        if not name.endswith(".nv") or flt not in name or not os.path.exists(path[:-3] + ".out"):
            continue
        why = cant.get(name.replace(os.sep, "/"))
        if why:
            skipped.append(name)
            print(f"  skip  {name} ({why})")
            continue
        want = read(path[:-3] + ".out")
        stdin_path = path[:-3] + ".in"
        stdin = read(stdin_path) if os.path.exists(stdin_path) else None
        extra = os.environ.get("NOVA_TEST_RUN_FLAGS", "").split()     # e.g. -g: debug builds
        p = run([NOVA, "run", path] + extra, stdin)
        if (p.returncode != 0 or p.stdout != want) and os.sep + "net" + os.sep in path:
            p = run([NOVA, "run", path] + extra, stdin)        # internet tests: outside sites can blip, try once more
        if p.returncode == 0 and p.stdout == want:
            passed += 1
            print(f"  ok    {name}")
        elif "SQLite library (libsqlite3) isn't installed" in p.stderr and not android:
            skipped.append(name)
            print(f"  skip  {name} (SQLite isn't installed on this machine)")
        elif "TLS needs OpenSSL, which isn't installed" in p.stderr and not android:
            skipped.append(name)
            print(f"  skip  {name} (OpenSSL isn't installed for this target)")
        else:
            failed.append(name)
            print(f"  FAIL  {name}")
            print("    --- expected ---\n" + "\n".join("    " + l for l in want.splitlines()))
            print(f"    --- got (stdout, exit code {p.returncode}) ---\n" + "\n".join("    " + l for l in p.stdout.splitlines()))
            if p.stderr.strip():
                print("    --- stderr ---\n" + "\n".join("    " + l for l in p.stderr.splitlines()[:40]))
    for name in sorted(os.listdir(os.path.join(HERE, "fail"))):
        if not name.endswith(".nv") or flt not in name:
            continue
        path = os.path.join(HERE, "fail", name)
        first = read(path).split("\n", 1)[0]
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
        first = read(path).split("\n", 1)[0]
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
    if "lib" in "lib" + flt and (flt == "" or flt in "lib/mathlib") and cc and os.name != "nt" and not TARGET:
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
                    ok = r.stdout == read(os.path.join(libdir, "main.out"))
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
        r = subprocess.run([sys.executable, NOVA, "test", os.path.join(unitdir, fn)] + TARGET,
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        if fn == "failing_expected.nv":
            ok = r.returncode == 1 and "1 passed, 4 failed: badEq, badIndex, noFailure, firstError" in r.stdout \
                and "expected: [1, 3]" in r.stdout and "the test's error" in r.stdout and "the deinit's error" not in r.stdout
        else:
            ok = r.returncode == 0 and " passed in " in r.stdout
        if ok:
            passed += 1
            print(f"  ok    unit/{fn}")
        else:
            failed.append("unit/" + fn)
            print(f"  FAIL  unit/{fn}\n{r.stdout}{r.stderr}")
    # `nova fmt`: tests/fmt/X.nv formats to X.expected, which is already formatted;
    # and the repo's own code is formatted
    fmtdir = os.path.join(HERE, "fmt")
    for fn in sorted(os.listdir(fmtdir)) if os.path.isdir(fmtdir) and not TARGET else []:
        if not fn.endswith(".nv") or (flt and flt not in "fmt/" + fn):
            continue
        src = read(os.path.join(fmtdir, fn))
        want = read(os.path.join(fmtdir, fn[:-3] + ".expected"))
        r1 = subprocess.run([sys.executable, NOVA, "fmt", "--stdin", fn], input=src, capture_output=True,
                            text=True, encoding="utf-8")
        r2 = subprocess.run([sys.executable, NOVA, "fmt", "--stdin", fn], input=want, capture_output=True,
                            text=True, encoding="utf-8")
        if r1.returncode == 0 and r1.stdout == want and r2.stdout == want:
            passed += 1
            print(f"  ok    fmt/{fn}")
        else:
            failed.append("fmt/" + fn)
            print(f"  FAIL  fmt/{fn}\n{r1.stderr}")
            print("    --- got ---\n" + "\n".join("    " + l for l in r1.stdout.splitlines()))
    if not TARGET and (flt == "" or flt in "fmt/repo"):
        top = os.path.dirname(HERE)
        r = subprocess.run([sys.executable, NOVA, "fmt", "--check"] +
                           [os.path.join(top, d) for d in ("examples", "stdlib", "benchmarks")] +
                           [os.path.join(HERE, d) for d in ("run", "unit", "panic", "fail", "android")],
                           capture_output=True, text=True, encoding="utf-8")
        if r.returncode == 0:
            passed += 1
            print("  ok    fmt/repo (the repo's own code is formatted)")
        else:
            failed.append("fmt/repo")
            print(f"  FAIL  fmt/repo: run `nova fmt` on these:\n{r.stdout}{r.stderr}")
    # `nova lsp`: the language server answers like an editor expects (tests/lsp_client.py)
    if not TARGET and (flt == "" or flt in "lsp"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "lsp_client.py")], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=600)
        if r.returncode == 0:
            passed += 1
            print("  ok    lsp (language server: errors, hover, definition, completion, rename, formatting)")
        else:
            failed.append("lsp")
            print("  FAIL  lsp\n" + "\n".join("    " + l for l in (r.stdout + r.stderr).splitlines()))
    # the VS Code extension, with a stand-in for VS Code, against the real server (needs Node.js)
    node = shutil.which("node")
    if node and not TARGET and (flt == "" or flt in "vscode"):
        r = subprocess.run([node, os.path.join(HERE, "vscode_smoke.js")], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=600)
        if r.returncode == 0:
            passed += 1
            print("  ok    vscode (the extension talks to the language server)")
        else:
            failed.append("vscode")
            print("  FAIL  vscode\n" + "\n".join("    " + l for l in (r.stdout + r.stderr).splitlines()[-30:]))
    # packages: nova add / update / remove / deps with local git repositories (needs git)
    if shutil.which("git") and not TARGET and (flt == "" or flt in "packages"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "packages_test.py")], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=900)
        if r.returncode == 0:
            passed += 1
            print("  ok    packages (add, versions, two majors, local folders, offline, update, remove)")
        else:
            failed.append("packages")
            print("  FAIL  packages\n" + "\n".join("    " + l for l in (r.stdout + r.stderr).splitlines()))
    # public-key crypto against OpenSSL: random keys and messages, both directions (needs openssl)
    if shutil.which("openssl") and not TARGET and (flt == "" or flt in "crypto/openssl"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "crypto_diff.py"), "3"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=1200)
        if r.stdout.startswith("skip"):
            skipped.append("crypto/openssl")
            print(f"  skip  crypto/openssl ({r.stdout.strip()[6:]})")
        elif r.returncode == 0:
            passed += 1
            last = (r.stdout.strip().splitlines() or [""])[-1]
            print(f"  ok    crypto/openssl ({last})")
        else:
            failed.append("crypto/openssl")
            print("  FAIL  crypto/openssl\n" + "\n".join("    " + l for l in (r.stdout + r.stderr).splitlines()[-40:]))
    # password-protected zip archives against zip and 7-Zip (skipped when neither is installed)
    if not TARGET and (flt == "" or flt in "zip/interop"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "zip_interop.py")], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=900)
        if r.stdout.startswith("skip"):
            skipped.append("zip/interop")
            print("  skip  zip/interop (neither zip nor 7z is installed)")
        elif r.returncode == 0:
            passed += 1
            print(f"  ok    zip/interop ({(r.stdout.strip().splitlines() or [''])[-1]})")
        else:
            failed.append("zip/interop")
            print("  FAIL  zip/interop\n" + "\n".join("    " + l for l in (r.stdout + r.stderr).splitlines()[-30:]))
    # SQL Server's TLS inside TDS packets, against a made-up server (Python's ssl module)
    if not TARGET and (flt == "" or flt in "sqlserver/tls"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tds_fake.py")], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=1200)
        if r.returncode == 0:
            passed += 1
            print(f"  ok    sqlserver/tls ({(r.stdout.strip().splitlines() or [''])[-1]})")
        else:
            failed.append("sqlserver/tls")
            print("  FAIL  sqlserver/tls\n" + "\n".join("    " + l for l in (r.stdout + r.stderr).splitlines()[-30:]))
    # a TLS server that ends in the middle of its clients' handshakes
    if not TARGET and (flt == "" or flt in "tls/exit"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "tls_exit.py")], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=1200)
        if r.returncode == 0:
            passed += 1
            print(f"  ok    tls/exit ({(r.stdout.strip().splitlines() or [''])[-1]})")
        else:
            failed.append("tls/exit")
            print("  FAIL  tls/exit\n" + "\n".join("    " + l for l in (r.stdout + r.stderr).splitlines()[-30:]))
    # Android: finding the NDK, cargo's settings, and running through adb (with stand-ins for both)
    if not TARGET and (flt == "" or flt in "android/targets"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "android_targets.py")], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=900)
        if r.returncode == 0:
            passed += 1
            print(f"  ok    android/targets ({(r.stdout.strip().splitlines() or [''])[-1]})")
        else:
            failed.append("android/targets")
            print("  FAIL  android/targets\n" + "\n".join("    " + l for l in (r.stdout + r.stderr).splitlines()[-30:]))
    # Android libraries: the generated Kotlin and JNI code, and the errors for types that can't cross
    if not TARGET and (flt == "" or flt in "android/gen"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "android_gen.py")], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=900)
        if r.returncode == 0:
            passed += 1
            print(f"  ok    android/gen ({(r.stdout.strip().splitlines() or [''])[-1]})")
        else:
            failed.append("android/gen")
            print("  FAIL  android/gen\n" + "\n".join("    " + l for l in (r.stdout + r.stderr).splitlines()[-30:]))
    # an Android library called from Java on this machine (skipped without a JDK)
    if sys.platform == "linux" and not TARGET and (flt == "" or flt in "android/jvm"):
        if shutil.which("javac") and shutil.which("java"):
            problem = android_jvm()
            if problem is None:
                passed += 1
                print("  ok    android/jvm (a Nova library called from Java: text, errors, folders, threads, TLS)")
            else:
                failed.append("android/jvm")
                print("  FAIL  android/jvm\n" + "\n".join("    " + l for l in problem.splitlines()[-40:]))
        else:
            skipped.append("android/jvm")
            print("  skip  android/jvm (no JDK on this machine)")
    # HTTP/3 against a real browser (skipped when Chrome isn't installed)
    if not TARGET and (flt == "" or flt in "http3/browser"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "h3_browser.py")], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=900)
        if r.stdout.startswith("skip"):
            skipped.append("http3/browser")
            print("  skip  http3/browser (no Chrome or Chromium installed)")
        elif r.returncode == 0:
            passed += 1
            print(f"  ok    http3/browser ({(r.stdout.strip().splitlines() or [''])[-1]})")
        else:
            failed.append("http3/browser")
            print("  FAIL  http3/browser\n" + "\n".join("    " + l for l in (r.stdout + r.stderr).splitlines()[-30:]))
    # debugging: gdb or lldb stop on .nv lines and show Nova values (skipped with no debugger)
    if not TARGET and (flt == "" or flt in "debugger"):
        r = subprocess.run([sys.executable, os.path.join(HERE, "debug_test.py")], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=900)
        if r.stdout.startswith("skip"):
            skipped.append("debugger")
            print("  skip  debugger (no gdb or lldb on this machine)")
        elif r.returncode == 0:
            passed += 1
            tool = "lldb" if "(lldb)" in r.stdout else "cdb" if "(cdb)" in r.stdout else "gdb"
            print(f"  ok    debugger ({tool}: breakpoints, stepping, call stack and values on .nv lines)")
        else:
            failed.append("debugger")
            print("  FAIL  debugger\n" + "\n".join("    " + l for l in (r.stdout + r.stderr).splitlines()[-40:]))
    # the docs website builds, and every link inside it leads somewhere (tools/gen_site.py)
    if not TARGET and (flt == "" or flt in "docs/site"):
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([sys.executable, os.path.join(os.path.dirname(HERE), "tools", "gen_site.py"), os.path.join(tmp, "site")],
                               capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r.returncode == 0:
            passed += 1
            print("  ok    docs/site (the website builds with no broken links)")
        else:
            failed.append("docs/site")
            print("  FAIL  docs/site\n" + "\n".join("    " + l for l in (r.stdout + r.stderr).splitlines()))
    # `nova new`: a new program runs and its tests pass; so do a new library's
    if not TARGET and (flt == "" or flt in "project/new"):
        with tempfile.TemporaryDirectory() as tmp:
            steps = [(["new", "demo"], tmp, None), (["run"], "demo", "Hello, world!\n"),
                     (["run", "Nova"], "demo", "Hello, Nova!\n"), (["test"], "demo", None),
                     (["check"], "demo", None), (["new", "kit", "--lib"], tmp, None), (["test"], "kit", None)]
            ok, log = True, ""
            for args, where, want in steps:
                cwd = where if os.path.isabs(where) else os.path.join(tmp, where)
                r = subprocess.run([sys.executable, NOVA] + args, cwd=cwd, capture_output=True, text=True,
                                   encoding="utf-8", errors="replace")
                log += f"$ nova {' '.join(args)}\n{r.stdout}{r.stderr}"
                if r.returncode != 0 or (want is not None and r.stdout != want):
                    ok = False
                    break
            if ok:
                passed += 1
                print("  ok    project/new (nova new, run, test, check)")
            else:
                failed.append("project/new")
                print("  FAIL  project/new\n" + "\n".join("    " + l for l in log.splitlines()))
    total = passed + len(failed)
    print(f"\n{passed}/{total} passed" + (f" ({len(skipped)} skipped)" if skipped else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

"""The Android targets: finding the NDK, what cargo is told, SQLite, and running programs through adb.

Uses a made-up NDK and a stand-in for adb, so it needs neither. Run by tests/run_tests.py.
"""
import concurrent.futures
import contextlib
import functools
import hashlib
import http.server
import io
import os
import pickle
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NOVA = os.path.join(ROOT, "nova")
sys.path.insert(0, ROOT)

from compiler import driver              # noqa: E402
from compiler import sqlitelib as S      # noqa: E402
from compiler import targets as T        # noqa: E402

CMD = ".cmd" if os.name == "nt" else ""
FLAG = "-Wl,-z,max-page-size=16384"


def make_ndk(path):
    os.makedirs(os.path.join(path, "toolchains", "llvm", "prebuilt", T.ndk_host(), "bin"))
    return path


def sdk_with(tmp, *versions):
    for v in versions:
        make_ndk(os.path.join(tmp, "ndk", v))
    return tmp


def error_of(f, *args):
    try:
        f(*args)
    except T.TargetError as ex:
        return ex
    raise AssertionError(f"{f.__name__} gave no error")


class environ:
    """Set (or with None, remove) environment variables for a while."""
    def __init__(self, **values):
        self.values = values

    def __enter__(self):
        self.old = {k: os.environ.get(k) for k in self.values}
        self.put(self.values)

    def __exit__(self, *_):
        self.put(self.old)

    @staticmethod
    def put(values):
        for k, v in values.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_find_ndk_order(tmp):
    own = make_ndk(os.path.join(tmp, "own"))
    sdk = sdk_with(os.path.join(tmp, "sdk"), "27.3.1", "28.2.2", "9.0.0")
    assert T.find_ndk_in({"ANDROID_NDK_HOME": own, "ANDROID_HOME": sdk}) == own
    assert T.find_ndk_in({"ANDROID_HOME": sdk}).endswith("28.2.2")          # by number, not text
    os.makedirs(os.path.join(sdk, "ndk", "29.0.1"))                         # a download that was cut short
    assert T.find_ndk_in({"ANDROID_HOME": sdk}).endswith("28.2.2")
    home = os.path.join(tmp, "home")
    for default in (("Android", "Sdk"), ("Library", "Android", "sdk")):
        where = sdk_with(os.path.join(home, *default), "26.1.1")
        assert T.find_ndk_in({"HOME": home}) == os.path.join(where, "ndk", "26.1.1")
        os.rename(where, where + "-old")
    local = os.path.join(tmp, "local")
    sdk_with(os.path.join(local, "Android", "Sdk"), "26.1.1")
    assert T.find_ndk_in({"HOME": home, "LOCALAPPDATA": local}).endswith("26.1.1")


def test_missing_ndk_message(tmp):
    err = error_of(T.find_ndk_in, {"HOME": tmp})
    assert "Android NDK" in err.msg and "SDK Manager" in err.hint, (err.msg, err.hint)
    err = error_of(T.find_ndk_in, {"HOME": tmp, "ANDROID_NDK_HOME": os.path.join(tmp, "gone")})
    assert "ANDROID_NDK_HOME" in err.msg and "gone" in err.msg, err.msg


def test_env(tmp):
    with environ(ANDROID_NDK_HOME=make_ndk(os.path.join(tmp, "ndk")), RUSTFLAGS=None, CARGO_ENCODED_RUSTFLAGS=None,
                 CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS=None):
        e = T.android_env(T.TARGETS["android-arm64"])
        assert e["CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"].endswith("aarch64-linux-android24-clang" + CMD)
        assert FLAG in e["CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS"]
        assert e["CC"] == e["CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"]
        assert os.path.basename(e["AR"]).startswith("llvm-ar")
        e = T.android_env(T.TARGETS["android-armv7"])
        assert e["CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER"].endswith("armv7a-linux-androideabi24-clang" + CMD)
        e = T.android_env(T.TARGETS["android-x64"])
        assert e["CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER"].endswith("x86_64-linux-android24-clang" + CMD)
        # cargo reads only the strongest of these variables: the flag has to be in all that are set
        with environ(RUSTFLAGS="-Cdebuginfo=0", CARGO_ENCODED_RUSTFLAGS="-Cdebuginfo=0",
                     CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-Cdebuginfo=0"):
            e = T.android_env(T.TARGETS["android-x64"])
            assert e["RUSTFLAGS"] == f"-Cdebuginfo=0 -Clink-arg={FLAG}", e
            assert e["CARGO_ENCODED_RUSTFLAGS"] == f"-Cdebuginfo=0\x1f-Clink-arg={FLAG}", e
            assert e["CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS"] == f"-Cdebuginfo=0 -Clink-arg={FLAG}", e


def test_own_linker_stays(tmp):
    with environ(ANDROID_NDK_HOME=make_ndk(os.path.join(tmp, "ndk")), CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="my-linker",
                 CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER=None):
        e = T.android_env(T.TARGETS["android-arm64"])
        assert e.get("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", "my-linker") == "my-linker", e
        assert FLAG in e["CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS"] and e["CC"].endswith("24-clang" + CMD)
        e = T.android_env(T.TARGETS["android-x64"])
        assert e["CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER"].endswith("clang" + CMD)


def test_relative_build_folder(tmp):
    """The compiler runs in other folders than `nova` does."""
    p = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); from compiler import driver, sqlitelib; "
                        "print(driver.BUILD_ROOT); print(sqlitelib.CACHE)", ROOT],
                       cwd=tmp, env=dict(os.environ, NOVA_BUILD_DIR="my build"), capture_output=True, text=True, check=True)
    root = os.path.join(tmp, "my build")
    assert [os.path.realpath(x) for x in p.stdout.splitlines()] == [root, os.path.join(root, "sqlite")], p.stdout


def test_check_a_library(tmp):
    """A file of @export functions is a library, whether or not `nova check` is told so."""
    shop = os.path.join(ROOT, "examples", "android", "shop.nv")
    for args in ([shop], [shop, "--lib", "--target", "android"], ["--lib", shop, "--target", "android"], [shop, "--target", "android"],
                 [shop, "--target", "android-arm64"], [os.path.join(ROOT, "examples", "hello.nv"), "--target", "android"]):
        p = nova("check", *args)
        assert p.returncode == 0 and p.stdout.startswith("ok: no errors"), (args, p.stdout, p.stderr)
    with open(shop, encoding="utf-8") as f:
        assert driver.diagnose(f.read(), shop) == []                        # what editors show
    empty = os.path.join(tmp, "empty.nv")
    with open(empty, "w") as f:
        f.write("fun one(): Int = 1\n")
    for args, want in (([empty], "no `fun main()`"), ([empty, "--lib"], "at least one `@export fun` for C"),
                       ([empty, "--lib", "--target", "android"], "at least one `@export fun` for Kotlin")):
        p = nova("check", *args)
        assert p.returncode != 0 and want in p.stderr, (args, p.stderr)
    p = nova("build", shop)                                                 # a program needs main
    assert p.returncode != 0 and "no `fun main()`" in p.stderr and "--lib" in p.stderr, p.stderr


def test_names(tmp):
    assert [t for t in T.TARGETS if t.startswith("android")] == ["android-arm64", "android-x64", "android-armv7"]
    assert {T.ANDROID_ABI[t.arch] for t in T.TARGETS.values() if t.os == "android"} == {"arm64-v8a", "x86_64", "armeabi-v7a"}
    assert T.TARGETS["android-x64"].nova_os == "Android" and "Android" in T.OS_NAMES
    assert T.resolve("aarch64-linux-android").name == "android-arm64"
    listing = T.describe_all()
    assert "android-armv7" in listing, listing


def nova(*args, **env):
    return subprocess.run([sys.executable, NOVA, *args], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", env=dict(os.environ, **env))


def test_program_for_all_targets_refused(tmp):
    app = os.path.join(ROOT, "examples", "hello.nv")
    for cmd in ("build", "run"):
        p = nova(cmd, app, "--target", "android")
        assert p.returncode == 2 and "needs --lib" in p.stderr, p.stderr
    # a library is built for each target in turn (here it stops at the first when Rust can't build for Android,
    # or when there is no NDK)
    p = subprocess.run([sys.executable, NOVA, "build", os.path.join(HERE, "android", "androidlib.nv"), "--lib",
                        "--target", "android"], cwd=tmp, capture_output=True, text=True)
    assert p.returncode == 0 or "android-arm64" in p.stderr or "Android NDK" in p.stderr, p.stderr


def test_platform_code(tmp):
    src = os.path.join(tmp, "app.nv")
    with open(src, "w") as f:
        f.write('@platform(Android)\nfun here(): String = "phone"\n\n'
                'fun main() {\n    val n: Int = when (os) {\n        Android -> 1\n        else -> "not an Int"\n    }\n'
                '    println(here() + n.toString())\n}\n')
    p = nova("check", src, "--target", "android-arm64")
    assert p.returncode == 0, p.stderr


# Stands in for adb: the "phone" is the folder FAKE_PHONE, and FAKE_DEVICES is what `adb devices` lists.
FAKE_ADB = r'''
import os, shutil, subprocess, sys
phone, args = os.environ["FAKE_PHONE"], sys.argv[1:]
with open(os.path.join(phone, "log"), "a") as f:
    f.write(args[0] + "\n")
if args[0] == "devices":
    print("List of devices attached\n" + os.environ["FAKE_DEVICES"])
elif args[0] == "push":
    to = phone + args[-1]
    os.makedirs(os.path.dirname(to), exist_ok=True)
    shutil.copyfile(args[-2], to)              # like a push from Windows: not executable
    print("1 file pushed")
elif args[0] == "shell":
    sys.exit(subprocess.run(["sh", "-c", args[1].replace("/data/local/tmp", phone + "/data/local/tmp")]).returncode)
'''


def fake_phone(tmp, devices):
    os.makedirs(os.path.join(tmp, "bin"))
    phone = os.path.join(tmp, "phone")
    os.makedirs(phone)
    adb = os.path.join(tmp, "bin", "adb")
    with open(adb, "w") as f:
        f.write(f"#!{sys.executable}\n{FAKE_ADB}")
    os.chmod(adb, 0o755)
    return phone, environ(PATH=os.path.dirname(adb) + os.pathsep + os.environ["PATH"], FAKE_PHONE=phone,
                          FAKE_DEVICES=devices, ANDROID_SERIAL=None)


def test_run_through_adb(tmp):
    if os.name == "nt":
        return            # the stand-in for adb is a script that Windows can't start
    phone, env = fake_phone(tmp, "emulator-5554\tdevice\n")
    prog = os.path.join(tmp, "prog")
    with open(prog, "w") as f:
        f.write('#!/bin/sh\nread line\nprintf "%s|" "$line" "$@"\npwd >&2\nexit 7\n')
    with env:
        cmd, extra = T.runner_for(T.TARGETS["android-x64"])
        p = subprocess.run(cmd + [prog, "a b", "$HOME", "it's", ""], input="typed\n", capture_output=True, text=True,
                           env=dict(os.environ, **extra))
    assert p.stdout == "typed|a b|$HOME|it's||", (p.stdout, p.stderr)       # nothing from adb itself
    assert p.stderr.strip().endswith("/data/local/tmp/nova"), p.stderr
    assert p.returncode == 7, p.returncode
    assert os.listdir(os.path.join(phone, "data", "local", "tmp", "nova")) == [], "the program wasn't deleted"


def test_no_phone(tmp):
    if os.name == "nt":
        return
    want = "connect a phone with USB debugging on, or start an emulator"
    _, env = fake_phone(tmp, "")
    with env:
        err = error_of(T.runner_for, T.TARGETS["android-x64"])
        assert want in err.hint, (err.msg, err.hint)
        with environ(FAKE_DEVICES="R58\tunauthorized\n"):
            assert "allow" in error_of(T.runner_for, T.TARGETS["android-x64"]).hint
        with environ(FAKE_DEVICES="R58\tdevice\nemulator-5554\tdevice\n"):
            assert "ANDROID_SERIAL" in error_of(T.runner_for, T.TARGETS["android-x64"]).hint
            with environ(ANDROID_SERIAL="R58"):
                T.runner_for(T.TARGETS["android-x64"])
    empty = os.path.join(tmp, "empty")
    os.makedirs(empty)
    with environ(PATH=empty, HOME=empty, ANDROID_HOME=None, LOCALAPPDATA=None):
        assert "Platform-Tools" in error_of(T.runner_for, T.TARGETS["android-x64"]).hint


def test_find_adb(tmp):
    empty = os.path.join(tmp, "empty")
    os.makedirs(empty)
    tools = os.path.join(tmp, "sdk", "platform-tools")
    os.makedirs(tools)
    adb = os.path.join(tools, "adb" + (".exe" if os.name == "nt" else ""))
    with open(adb, "w"):
        pass
    os.chmod(adb, os.stat(adb).st_mode | stat.S_IXUSR)
    with environ(PATH=empty, HOME=empty, USERPROFILE=empty, LOCALAPPDATA=None, ANDROID_HOME=os.path.join(tmp, "sdk")):
        found = T.find_adb()
        assert found and os.path.normcase(found) == os.path.normcase(adb), found      # Windows finds adb.EXE
        os.environ["ANDROID_HOME"] = empty
        assert T.find_adb() is None


# Stands in for the NDK's clang and llvm-ar: the "object" is the source, the "library" is the object,
# and the file `calls` next to it says what they were asked.
FAKE_CC = r'''
use std::{env, fs, io::Write};
fn main() {
    let me = env::current_exe().unwrap();
    let args: Vec<String> = env::args().skip(1).collect();
    let mut calls = fs::OpenOptions::new().create(true).append(true).open(me.parent().unwrap().join("calls")).unwrap();
    writeln!(calls, "{}\t{}", me.file_stem().unwrap().to_str().unwrap(), args.join("\t")).unwrap();
    if args[0] == "rcs" {
        fs::copy(&args[2], &args[1]).unwrap();
    } else {
        let out = args.iter().position(|a| a == "-o").unwrap() + 1;
        if fs::read_to_string(args.last().unwrap()).unwrap().contains("#error") {
            eprintln!("sqlite3.c:1:2: error: made for the test");
            std::process::exit(1);
        }
        fs::copy(args.last().unwrap(), &args[out]).unwrap();
    }
}
'''
EXE = ".exe" if os.name == "nt" else ""
C_FILE = f"sqlite-amalgamation-{S.VERSION}/sqlite3.c"


@functools.lru_cache
def fake_cc():
    with tempfile.TemporaryDirectory() as folder:
        with open(os.path.join(folder, "cc.rs"), "w") as f:
            f.write(FAKE_CC)
        subprocess.run([T.rustc_path(), "cc.rs", "-o", "cc" + EXE], cwd=folder, check=True)
        with open(os.path.join(folder, "cc" + EXE), "rb") as f:
            return f.read()


def ndk_with_clang(path):
    """An NDK whose clang is the stand-in. -> its bin folder"""
    tools = T.ndk_bin(make_ndk(path))
    for name in ("clang", "llvm-ar"):
        with open(os.path.join(tools, name + EXE), "wb") as f:
            f.write(fake_cc())
        os.chmod(os.path.join(tools, name + EXE), 0o755)
    return tools


def zip_of(code="int sqlite3_open;"):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        for name, text in (("../evil.txt", "out of the folder"), (C_FILE, code)):
            z.writestr(zipfile.ZipInfo(name), text)          # without the time, so the same code gives the same bytes
    return data.getvalue()


@contextlib.contextmanager
def sqlite_from(tmp, served, wanted=None, tls=None, answer=None):
    """Downloads of SQLite get `served` from a server on this machine, and must be like `wanted`; the
    cache is a folder in tmp. -> the paths that were asked for"""
    asked = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            if answer:
                return answer(self)
            self.send_response(200)
            self.send_header("Content-Length", str(len(served)))
            self.end_headers()
            self.wfile.write(served)

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    old = S.SQLITE_URL, S.SQLITE_SHA3, S.CACHE
    S.SQLITE_URL = f"http{'s' if tls else ''}://127.0.0.1:{server.server_port}/2026/sqlite.zip"
    S.SQLITE_SHA3 = hashlib.sha3_256(wanted or served).hexdigest()
    S.CACHE = os.path.join(tmp, "the cache", "sqlite")
    try:
        with environ(no_proxy="*"):
            yield asked
    finally:
        S.SQLITE_URL, S.SQLITE_SHA3, S.CACHE = old
        server.shutdown()
        server.server_close()


def files_in(folder):
    return sorted(os.path.relpath(os.path.join(d, n), folder).replace(os.sep, "/") for d, _, names in os.walk(folder) for n in names)


def ndk_env(tools):
    return {"CC": os.path.join(tools, "aarch64-linux-android24-clang" + CMD), "AR": os.path.join(tools, "llvm-ar" + EXE)}


def test_bad_download(tmp):
    arm64 = T.TARGETS["android-arm64"]
    env = ndk_env(ndk_with_clang(os.path.join(tmp, "ndk")))
    with sqlite_from(tmp, zip_of("int changed;"), wanted=zip_of()) as asked:
        err = error_of(S.ensure_sqlite, arm64, env)
        assert "the SQLite download doesn't match its fingerprint" in err.msg, err.msg
        assert "put the zip in " + S.zip_folder() in err.hint, err.hint
        assert asked and not files_in(S.CACHE), files_in(S.CACHE)


def test_downloads_that_dont_end_well(tmp):
    arm64 = T.TARGETS["android-arm64"]

    def slow(handler):
        with contextlib.suppress(OSError):
            for byte in b"HTTP/1.1 200 OK\r\nX: " + b"a" * 1000:
                handler.wfile.write(bytes([byte]))
                time.sleep(0.05)

    def short(handler):
        handler.send_response(200)
        handler.send_header("Content-Length", "1000")
        handler.end_headers()
        handler.wfile.write(b"PK")

    with mock.patch.object(S, "LARGEST", 1_000_000), mock.patch.object(S, "PATIENCE", 1):
        for served, answer, why in ((b"x" * 1_000_001, None, "larger than 1 MB"), (b"", slow, "wasn't there after 1 seconds"),
                                    (b"", short, "failed")):
            with sqlite_from(tmp, served, answer=answer) as asked:
                start = time.monotonic()
                err = error_of(S.ensure_sqlite, arm64, {})
                assert why in err.msg and S.zip_folder() in err.hint, (err.msg, err.hint)
                assert asked and time.monotonic() - start < 10 and not files_in(S.CACHE), files_in(S.CACHE)


def test_download_stays_encrypted(tmp):
    follow = S.OnlyEncrypted().redirect_request
    for start, to, ok in (("https://a/x", "https://b/y", True), ("http://a/x", "http://b/y", True), ("http://a/x", "https://a/x", True),
                          ("https://a/x", "http://a/x", False), ("https://a/x", "HTTP://b/y", False), ("https://a/x", "ftp://b/y", False)):
        try:
            new = follow(urllib.request.Request(start), None, 302, "Found", {}, to)
            assert ok and new.full_url == to, (start, to)
        except urllib.error.URLError as ex:
            assert not ok and to in str(ex.reason), (start, to, ex)


def test_untrusted_server(tmp):
    """The right file, but from a server whose certificate nobody vouches for."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    data = os.path.join(ROOT, "runtime", "testdata")
    tls.load_cert_chain(os.path.join(data, "quic_ec_cert.pem"), os.path.join(data, "quic_ec_key.pem"))
    with sqlite_from(tmp, zip_of(), tls=tls) as asked:
        err = error_of(S.ensure_sqlite, T.TARGETS["android-arm64"], {})
        assert "certificate" in err.msg.lower() and not asked, err.msg
        assert not files_in(S.CACHE), files_in(S.CACHE)


def test_offline_message(tmp):
    arm64 = T.TARGETS["android-arm64"]
    env = ndk_env(ndk_with_clang(os.path.join(tmp, "ndk")))
    with sqlite_from(tmp, zip_of()):
        with socket.socket() as nobody:                      # a port where nothing answers
            nobody.bind(("127.0.0.1", 0))
            S.SQLITE_URL = f"http://127.0.0.1:{nobody.getsockname()[1]}/2026/sqlite.zip"
            err = error_of(S.ensure_sqlite, arm64, env)
            assert S.SQLITE_URL in err.hint and S.zip_folder() in err.hint, err.hint
            by_hand = os.path.join(S.zip_folder(), "sqlite.zip")
            assert os.path.isdir(S.zip_folder())             # there to put it in
            for damaged in (zip_of("int older;"), zip_of()[:-1]):
                with open(by_hand, "wb") as f:
                    f.write(damaged)
                err = error_of(S.ensure_sqlite, arm64, env)
                assert by_hand in err.msg and "doesn't match its fingerprint" in err.msg, err.msg
            with open(by_hand, "wb") as f:
                f.write(zip_of())
            assert os.path.isfile(os.path.join(S.ensure_sqlite(arm64, env), "libsqlite3.a"))


def test_sqlite_cache(tmp):
    arm64 = T.TARGETS["android-arm64"]
    tools = ndk_with_clang(os.path.join(tmp, "my ndk"))
    env = ndk_env(tools)

    def calls():
        with open(os.path.join(tools, "calls")) as f:
            return [line.split("\t") for line in f.read().splitlines()]

    def good(folder):
        with open(os.path.join(folder, "libsqlite3.a")) as f:
            return f.read() == "int sqlite3_open;"

    with sqlite_from(tmp, zip_of()) as asked:
        folder = S.ensure_sqlite(arm64, env)
        assert good(folder) and folder.startswith(os.path.join(S.CACHE, S.VERSION, "arm64-v8a")), folder
        clang, ar = calls()
        assert clang[:2] == ["clang", "--target=aarch64-linux-android24"] and ar[0] == "llvm-ar", (clang, ar)
        assert {"-O2", "-fPIC", "-DSQLITE_THREADSAFE=1", "-DSQLITE_OMIT_LOAD_EXTENSION", "-DSQLITE_TEMP_STORE=3"} <= set(clang)
        kept = files_in(tmp)
        assert not [f for f in kept if "evil" in f or f.endswith((".c", ".o", ".tmp"))], kept
        # what's there is used again
        assert S.ensure_sqlite(arm64, env) == folder and len(asked) == 1 and len(calls()) == 2
        # another kind of phone: the same download
        other = S.ensure_sqlite(T.TARGETS["android-armv7"], env)
        assert good(other) and "armeabi-v7a" in other and len(asked) == 1
        assert calls()[2][1] == "--target=armv7a-linux-androideabi24", calls()[2]
        # a library that was damaged or cut short
        for text in ("int sqlite3_op", "int sqlite3_0pen;"):
            with open(os.path.join(folder, "libsqlite3.a"), "w") as f:
                f.write(text)
            assert S.ensure_sqlite(arm64, env) == folder and good(folder)
        assert len(asked) == 1 and len(calls()) == 8, calls()
        # other flags: another library, and the old one stays as it was for older versions of Nova
        flags = S.FLAGS
        S.FLAGS = flags + ["-DSQLITE_NEW"]
        try:
            changed = S.ensure_sqlite(arm64, env)
            assert changed != folder and good(changed) and good(folder)
        finally:
            S.FLAGS = flags
        # a zip that was damaged is downloaded again
        with open(os.path.join(S.zip_folder(), "sqlite.zip"), "r+b") as f:
            f.write(b"damaged")
        shutil.rmtree(folder)
        assert good(S.ensure_sqlite(arm64, env)) and len(asked) == 2


def test_sqlite_builds_at_once(tmp):
    env = ndk_env(ndk_with_clang(os.path.join(tmp, "ndk")))
    with sqlite_from(tmp, zip_of("int sqlite3_open;" * 100_000)):
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            for folder in pool.map(lambda _: S.ensure_sqlite(T.TARGETS["android-x64"], env), range(8)):
                assert os.path.getsize(os.path.join(folder, "libsqlite3.a")) == 1_700_000
        assert len(files_in(S.CACHE)) == 3, files_in(S.CACHE)          # the zip, the library, its fingerprint


def test_sqlite_compile_error(tmp):
    env = ndk_env(ndk_with_clang(os.path.join(tmp, "ndk")))
    with sqlite_from(tmp, zip_of("#error")):
        err = error_of(S.ensure_sqlite, T.TARGETS["android-arm64"], env)
        assert "compiling SQLite" in err.msg and "made for the test" in err.msg and "NDK" in err.hint, (err.msg, err.hint)
        env = ndk_env(os.path.join(tmp, "gone"))
        assert "compiling SQLite" in error_of(S.ensure_sqlite, T.TARGETS["android-arm64"], env).msg
        assert files_in(S.CACHE) == [S.VERSION + "/sqlite.zip"], files_in(S.CACHE)


def features(path, target="android-arm64"):
    checker, _ = driver.front_end(path, target=T.TARGETS[target], lib=path.endswith("lib.nv"))
    driver.generate_for(checker)
    return checker.used_features, set(driver.CRATE_FEATURES)


def test_only_when_used(tmp):
    def program(body, before=""):
        path = os.path.join(tmp, "app.nv")
        with open(path, "w") as f:
            f.write(f"{before}\nfun main() {{\n    {body}\n}}\n")
        return features(path)[0]

    assert "sqlite" not in features(os.path.join(ROOT, "examples", "hello.nv"))[0]
    assert "sqlite" not in features(os.path.join(HERE, "android", "2nd_lib.nv"))[0]
    assert "sqlite" in features(os.path.join(HERE, "android", "androidlib.nv"))[0]
    url = 'val url = "sqlite:shop.db"\n    '
    for opens in ("println(Db.connect(url).isOk())", "println(Db.pool(url, 2).isOk())", "println(Sqlite.open(url).isOk())",
                  "println(Sqlite.version())", "println(SqliteConnection.open(url).isOk())",
                  "val f = { Db.connect(url).isOk() }\n    println(f())"):
        assert "sqlite" in program(url + opens), opens
    # in a function, a default value, a property, a global, another file, and code that a macro wrote
    call = 'Db.connect("sqlite:shop.db").isOk()'
    for before, body in ((f"fun open(): Bool = {call}", "println(open())"),
                         (f"fun open(ok: Bool = {call}): Bool = ok", "println(open())"),
                         (f"class Shop {{\n    val ok = {call}\n}}", "println(Shop().ok)"),
                         (f"val ok = {call}", "println(ok)"),
                         ("import shop.open", "println(open())"),
                         ("@macro\nfun Opens(t: TypeDecl): String = \"fun open(): Bool = " + call.replace('"', '\\"') +
                          "\"\n\n@derive(Opens)\nclass Shop(val n: Int)", "println(open())")):
        with open(os.path.join(tmp, "shop.nv"), "w") as f:
            f.write(f"fun open(): Bool = {call}\n")
        assert "sqlite" in program(body, before), before
    # the rest of std.db doesn't need it
    for body in ('println(Redis.connect("redis://localhost").isOk())', 'println(Mongo.connect("mongodb://localhost").isOk())',
                 'println(sql"select ${1}".text)'):
        assert "sqlite" not in program(body), body
    assert "sqlite" not in program("println(1)", "fun count(db: Database): Int = db.lastInsertId()")


def test_features_through_the_library(tmp):
    """The standard library's functions reach a feature by calling methods and by passing functions on."""
    from compiler import parser
    extra = '''
class Keeper { fun version(): String = Sqlite.version() }
fun versionByMethod(): String = Keeper().version()
fun versionOf(n: Int): String = Sqlite.version()
fun versionByReference(): List<String> = [1].map(::versionOf)
fun nothingOfIt(): Int = 1
'''
    path = os.path.join(tmp, "app.nv")

    def program(call):
        with open(path, "w") as f:
            f.write(f"fun main() {{ println({call}) }}\n")
        checker, _ = driver.front_end(path, target=T.TARGETS["android-arm64"])
        return checker.used_features

    program("1")                                                            # reads the real library
    more = parser.Parser(parser.tokenize(extra, "<std/extra.nv>")).parse_program().decls
    with mock.patch.object(parser, "_prelude_blob", pickle.dumps(pickle.loads(parser._prelude_blob) + more)):
        assert "sqlite" in program("versionByMethod()")
        assert "sqlite" in program("versionByReference()")
        assert "sqlite" not in program("nothingOfIt()")


def test_sqlite_only_for_android(tmp):
    """What cargo is told: only a build for Android compiles SQLite into the program."""
    std_db = os.path.join(HERE, "run", "std_db.nv")
    asked = []

    class Told(Exception):
        pass

    def told(cmd, **_):
        raise Told(cmd)

    def build(target, source=std_db, **how):
        checker, _ = driver.front_end(source, target=target)
        rust = driver.generate_for(checker)
        with mock.patch.object(driver, "BUILD_ROOT", tmp), mock.patch.object(driver.subprocess, "run", told), \
                mock.patch.object(driver.T, "check_buildable", lambda t: {}), \
                mock.patch.object(driver, "ensure_sqlite", lambda t, env: asked.append(t.name) or os.path.join(tmp, "my cache")):
            try:
                driver.cargo_build(source, rust, tgt=target, **how)
            except Told as ex:
                cmd = ex.args[0]
        with open(os.path.join(cmd[cmd.index("--manifest-path") + 1])) as f:
            return cmd, '["sqlite"]' in f.read()

    T.host()                                   # asks rustc, once
    link = ["-L", "native=" + os.path.join(tmp, "my cache"), "-l", "static=sqlite3"]
    for how in ({}, {"release": True}, {"release": "debug"}, {"lib": True}):
        cmd, feature = build(T.TARGETS["android-arm64"], **how)
        assert cmd[1] == "rustc" and feature and cmd[cmd.index("--") + 1:][-4:] == link, cmd
    assert asked == ["android-arm64"] * 4
    for target, source in ((T.host(), std_db), (T.TARGETS["linux-arm64"], std_db), (T.TARGETS["windows-x64"], std_db),
                           (T.TARGETS["android-arm64"], os.path.join(ROOT, "examples", "hello.nv"))):
        if target == T.host() or target.os == "android" or target.os == T.host().os:
            cmd, feature = build(target, source)
            assert cmd[1] == "build" and "--" not in cmd and not feature, cmd
    assert len(asked) == 4, asked


def elf64(path, *segments):
    """Writes a 64-bit ELF file with nothing but these (type, alignment) segments. -> path"""
    with open(path, "wb") as f:
        f.write(struct.pack("<4s5B7xHHIQQQIHHHHHH", b"\x7fELF", 2, 1, 1, 0, 0, 3, 0xB7, 1, 0, 64, 0, 0, 64, 56, len(segments), 0, 0, 0))
        for kind, align in segments:
            f.write(struct.pack("<IIQQQQQQ", kind, 4, 0, 0, 0, 0, 0, align))
    return path


def test_page_alignment(tmp):
    load, stack = 1, 0x6474E551
    path = os.path.join(tmp, "lib.so")
    assert driver.elf_page_alignment(elf64(path, (load, 0x1000))) == 4096
    assert driver.elf_page_alignment(elf64(path, (load, 0x4000), (stack, 16))) == 16384         # only what is loaded counts
    assert driver.elf_page_alignment(elf64(path, (load, 0x4000), (load, 0x1000), (load, 0x10000))) == 4096
    with open(elf64(path, (load, 0x4000)), "rb") as f:
        whole = f.read()
    broken = [whole[:n] for n in range(len(whole))]
    broken += [whole[:4] + b"\1" + whole[5:], whole[:5] + b"\2" + whole[6:], b"!<arch>\n" + whole]        # 32-bit, big-endian, .a
    with open(elf64(path, (stack, 16)), "rb") as f:
        broken.append(f.read())
    for data in broken:
        with open(path, "wb") as f:
            f.write(data)
        err = error_of(driver.elf_page_alignment, path)
        assert "isn't a whole library for 64-bit phones" in err.msg and path in err.msg, err.msg


def test_small_pages_refused(tmp):
    """`nova build` looks at the library that came out, whatever the linker was told."""
    source = os.path.join(tmp, "small.nv")
    with open(source, "w") as f:
        f.write("@export\nfun one(): Int = 1\n")

    def build(target, align):
        elf64(os.path.join(tmp, "libbuilt.so"), (1, align))
        said, before = io.StringIO(), os.getcwd()
        os.chdir(tmp)
        try:
            with mock.patch.object(driver, "cargo_build", lambda *_, **__: (tmp, "built")), \
                    contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
                code = driver.build_kotlin_lib(source, [], False, T.TARGETS[target], False)
        except SystemExit as ex:
            code = ex.code
        finally:
            os.chdir(before)
        abi = T.ANDROID_ABI[T.TARGETS[target].arch]
        return code, said.getvalue(), os.path.isfile(os.path.join(tmp, "small-android", "jniLibs", abi, "libsmall.so"))

    for target in ("android-arm64", "android-x64"):
        code, said, made = build(target, 0x1000)
        assert code == 2 and not made, (code, said, made)
        assert target in said and "4 KB" in said and "16 KB" in said and "SDK Manager" in said and "RUSTFLAGS" in said, said
        code, said, made = build(target, 0x4000)
        assert code == 0 and made, said
    code, said, made = build("android-armv7", 0x1000)          # 32-bit phones have 4 KB pages
    assert code == 0 and made, said


def test_skip_list(tmp):
    """tests/android/skip.txt names tests that exist, each with its reason."""
    import run_tests
    skips = run_tests.android_skips()
    assert skips
    for name, reason in skips.items():
        assert os.path.isfile(os.path.join(ROOT, name)) and len(reason) > 10, name


if __name__ == "__main__":
    tests = [(n, f) for n, f in list(globals().items()) if n.startswith("test_") and (len(sys.argv) < 2 or sys.argv[1] in n)]
    for name, test in tests:
        with tempfile.TemporaryDirectory() as folder:
            try:
                test(os.path.realpath(folder))
            except Exception:
                print(f"in {name}:", flush=True)
                raise
    print(f"{len(tests)} checks")

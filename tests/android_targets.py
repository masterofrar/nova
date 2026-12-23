"""The Android targets: finding the NDK, what cargo is told, and running programs through adb.

Uses a made-up NDK and a stand-in for adb, so it needs neither. Run by tests/run_tests.py.
"""
import os
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NOVA = os.path.join(ROOT, "nova")
sys.path.insert(0, ROOT)

from compiler import targets as T      # noqa: E402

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
    # a library is built for each target in turn (here it stops at the first when Rust can't build for Android)
    p = subprocess.run([sys.executable, NOVA, "build", os.path.join(HERE, "android", "androidlib.nv"), "--lib",
                        "--target", "android"], cwd=tmp, capture_output=True, text=True)
    assert p.returncode == 0 or "android-arm64" in p.stderr, p.stderr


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


def test_skip_list(tmp):
    """tests/android/skip.txt names tests that exist, each with its reason."""
    import run_tests
    skips = run_tests.android_skips()
    assert skips
    for name, reason in skips.items():
        assert os.path.isfile(os.path.join(ROOT, name)) and len(reason) > 10, name


if __name__ == "__main__":
    tests = [(n, f) for n, f in list(globals().items()) if n.startswith("test_")]
    for name, test in tests:
        with tempfile.TemporaryDirectory() as folder:
            try:
                test(os.path.realpath(folder))
            except Exception:
                print(f"in {name}:", flush=True)
                raise
    print(f"{len(tests)} checks")

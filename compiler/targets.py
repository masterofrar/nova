"""Build targets: `--target` names, Rust target triples, and the checks that explain what a
cross build needs (the target's standard library, a linker, and a way to run the result)."""
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class Target:
    name: str          # Nova name, e.g. linux-arm64
    triple: str        # Rust target triple
    os: str            # linux | windows | macos | android
    arch: str          # x86_64 | aarch64 | riscv64 | arm | x86
    tier: int

    @property
    def exe_ext(self):
        return ".exe" if self.os == "windows" else ""

    @property
    def arch_label(self):
        return {"x86_64": "x86-64", "aarch64": "ARM64", "riscv64": "RISC-V 64", "arm": "ARMv7", "x86": "32-bit x86"}[self.arch]

    @property
    def os_label(self):
        return {"linux": "Linux", "windows": "Windows", "macos": "macOS", "android": "Android"}[self.os]

    @property
    def nova_os(self):
        return {"linux": "Linux", "windows": "Windows", "macos": "MacOS", "android": "Android"}[self.os]

    @property
    def nova_arch(self):
        return {"x86_64": "X86_64", "aarch64": "Arm64", "riscv64": "RiscV64", "arm": "Arm32", "x86": "X86"}[self.arch]


TARGETS = {t.name: t for t in [
    # tier 1: full standard library, tested on every change (see .github/workflows/ci.yml)
    Target("linux-x64", "x86_64-unknown-linux-gnu", "linux", "x86_64", 1),
    Target("linux-arm64", "aarch64-unknown-linux-gnu", "linux", "aarch64", 1),
    Target("windows-x64", "x86_64-pc-windows-msvc", "windows", "x86_64", 1),
    Target("windows-arm64", "aarch64-pc-windows-msvc", "windows", "aarch64", 1),
    Target("macos-x64", "x86_64-apple-darwin", "macos", "x86_64", 1),
    Target("macos-arm64", "aarch64-apple-darwin", "macos", "aarch64", 1),
    # tier 2: builds, tested under emulation
    Target("linux-riscv64", "riscv64gc-unknown-linux-gnu", "linux", "riscv64", 2),
    Target("linux-armv7", "armv7-unknown-linux-gnueabihf", "linux", "arm", 2),
    Target("linux-x86", "i686-unknown-linux-gnu", "linux", "x86", 2),
    Target("android-arm64", "aarch64-linux-android", "android", "aarch64", 2),
    Target("android-x64", "x86_64-linux-android", "android", "x86_64", 2),
    Target("android-armv7", "armv7-linux-androideabi", "android", "arm", 2),
]}

ALIASES = {
    "linux": "linux-x64", "linux-x86_64": "linux-x64", "linux-amd64": "linux-x64",
    "linux-aarch64": "linux-arm64",
    "windows": "windows-x64", "windows-x86_64": "windows-x64", "windows-amd64": "windows-x64",
    "windows-aarch64": "windows-arm64",
    "macos": "macos-x64", "macos-x86_64": "macos-x64", "macos-arm": "macos-arm64", "macos-aarch64": "macos-arm64",
}

UNIVERSAL = "macos-universal"   # x64 + arm64 in one file (built on macOS with lipo)

ANDROID = "android"             # every Android target at once (`nova build --lib` only)
ANDROID_ABI = {"aarch64": "arm64-v8a", "x86_64": "x86_64", "arm": "armeabi-v7a"}   # arch -> folder in an app
ANDROID_API = 24                # the oldest Android that programs run on: 7.0

OS_NAMES = ("Linux", "Windows", "MacOS", "Android")
# @targetFeature names, by CPU family (the same names Cpu.has uses)
X86_FEATURES = {"sse2", "sse3", "ssse3", "sse4.1", "sse4.2", "popcnt", "avx", "avx2", "fma", "bmi1", "bmi2", "lzcnt",
                "f16c", "aes", "pclmulqdq", "sha", "avx512f", "avx512bw", "avx512vl"}
ARM_FEATURES = {"neon", "aes", "sha2", "sha3", "crc", "lse", "rdm", "dotprod", "fp16", "fhm", "sve", "sve2", "bf16", "i8mm"}
ARCH_NAMES = ("X86_64", "Arm64", "RiscV64", "Arm32", "X86")
ARCH_ALIASES = {"Aarch64": "Arm64", "AArch64": "Arm64", "X64": "X86_64", "Amd64": "X86_64"}

_host = None


class TargetError(Exception):
    def __init__(self, msg, hint=None):
        super().__init__(msg)
        self.msg, self.hint = msg, hint


def rustc_path():
    p = shutil.which("rustc")
    if p:
        return p
    home = os.path.join(os.path.expanduser("~"), ".cargo", "bin", "rustc" + (".exe" if os.name == "nt" else ""))
    return home if os.path.exists(home) else None


def host():
    """The machine we run on, as a Target (from `rustc -vV`, so it matches the installed toolchain)."""
    global _host
    if _host is None:
        triple = None
        rc = rustc_path()
        if rc:
            try:
                out = subprocess.run([rc, "-vV"], capture_output=True, text=True, timeout=30).stdout
                for line in out.splitlines():
                    if line.startswith("host:"):
                        triple = line.split(":", 1)[1].strip()
            except (OSError, subprocess.SubprocessError):
                pass
        _host = by_triple(triple) if triple else None
        if _host is None:
            _host = guess_host(triple)
    return _host


def guess_host(triple=None):
    import platform
    m = platform.machine().lower()
    arch = "aarch64" if m in ("arm64", "aarch64") else "x86_64"
    osn = "windows" if os.name == "nt" else ("macos" if sys.platform == "darwin" else "linux")
    for t in TARGETS.values():
        if t.os == osn and t.arch == arch and t.tier == 1:
            if triple and triple != t.triple:
                return Target(f"{osn}-host", triple, osn, arch, 1)
            return t
    return Target("host", triple or "unknown", osn, arch, 3)


def by_triple(triple):
    for t in TARGETS.values():
        if t.triple == triple:
            return t
    if triple and "windows-gnu" in triple:
        arch = "aarch64" if triple.startswith("aarch64") else "x86_64"
        return Target(triple, triple, "windows", arch, 2)
    return None


def resolve(name):
    """A --target value (Nova name, alias or Rust triple) -> Target, or TargetError."""
    if name in (None, "", "native", "host"):
        return host()
    key = ALIASES.get(name, name)
    if key in TARGETS:
        return TARGETS[key]
    t = by_triple(name)
    if t:
        return t
    if name == UNIVERSAL:
        raise TargetError("macos-universal is only for `nova build` (it makes one file with both architectures)")
    if name == ANDROID:
        raise TargetError("--target android needs --lib: it makes a library for every kind of Android phone",
                          hint="nova build lib.nv --lib --target android; for a program, use --target android-arm64 (phones) "
                               "or android-x64 (the emulator)")
    names = ", ".join(n for n, t in TARGETS.items() if t.tier == 1)
    raise TargetError(f"unknown target '{name}'", hint=f"tier 1 targets: {names}, macos-universal (see `nova targets`)")


# ------------------------------------------------------------------ what a build needs

def sysroot():
    rc = rustc_path()
    if not rc:
        return None
    try:
        return subprocess.run([rc, "--print", "sysroot"], capture_output=True, text=True, timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def std_installed(t):
    if t.triple == host().triple:
        return True
    sr = sysroot()
    return bool(sr) and os.path.isdir(os.path.join(sr, "lib", "rustlib", t.triple, "lib"))


GNU_PREFIX = {"aarch64": "aarch64-linux-gnu", "x86_64": "x86_64-linux-gnu", "riscv64": "riscv64-linux-gnu",
              "arm": "arm-linux-gnueabihf", "x86": "i686-linux-gnu"}
APT_PACKAGE = {"aarch64": "gcc-aarch64-linux-gnu", "x86_64": "gcc-x86-64-linux-gnu", "riscv64": "gcc-riscv64-linux-gnu",
               "arm": "gcc-arm-linux-gnueabihf", "x86": "gcc-i686-linux-gnu"}
QEMU = {"aarch64": "aarch64", "x86_64": "x86_64", "riscv64": "riscv64", "arm": "arm", "x86": "i386"}


def env_key(t, what):
    return f"CARGO_TARGET_{t.triple.upper().replace('-', '_')}_{what}"


def android_sdks(env):
    """Folders that may hold an Android SDK: ANDROID_HOME, then where Android Studio puts it."""
    home = env.get("HOME") or env.get("USERPROFILE") or os.path.expanduser("~")
    dirs = [env.get("ANDROID_HOME"), os.path.join(home, "Android", "Sdk"), os.path.join(home, "Library", "Android", "sdk"),
            env.get("LOCALAPPDATA") and os.path.join(env["LOCALAPPDATA"], "Android", "Sdk")]
    return [d for d in dirs if d]


def ndk_host():
    """The NDK's name for this machine (Macs with Apple silicon use the same folder as Intel ones)."""
    return {"win32": "windows", "darwin": "darwin"}.get(sys.platform, "linux") + "-x86_64"


def ndk_bin(ndk):
    return os.path.join(ndk, "toolchains", "llvm", "prebuilt", ndk_host(), "bin")


def find_ndk_in(env):
    own = env.get("ANDROID_NDK_HOME")
    if own:
        if os.path.isdir(ndk_bin(own)):
            return own
        raise TargetError(f"ANDROID_NDK_HOME is {own}, but there is no Android NDK for this machine there")
    for sdk in android_sdks(env):
        folder = os.path.join(sdk, "ndk")
        versions = os.listdir(folder) if os.path.isdir(folder) else []
        versions = [v for v in versions if re.fullmatch(r"\d+(\.\d+)*", v) and os.path.isdir(ndk_bin(os.path.join(folder, v)))]
        if versions:
            return os.path.join(folder, max(versions, key=lambda v: [int(n) for n in v.split(".")]))
    raise TargetError("building for Android needs the Android NDK, which isn't installed",
                      hint="in Android Studio: SDK Manager > SDK Tools > NDK (Side by side). Or unpack the NDK anywhere "
                           "and set ANDROID_NDK_HOME to its folder")


def find_ndk():
    """The Android NDK's folder: ANDROID_NDK_HOME, or the newest one in an Android SDK."""
    return find_ndk_in(os.environ)


def clang_target(t):
    """clang's name for an Android target, with the oldest Android that the code runs on."""
    return t.triple.replace("armv7-", "armv7a-") + str(ANDROID_API)


def android_env(t):
    """Environment for building t with the NDK: the linker and its options for cargo, CC and AR for C code."""
    tools = ndk_bin(find_ndk())
    clang = os.path.join(tools, f"{clang_target(t)}-clang" + (".cmd" if os.name == "nt" else ""))
    env = {"CC": clang, "AR": os.path.join(tools, "llvm-ar" + (".exe" if os.name == "nt" else ""))}
    if not os.environ.get(env_key(t, "LINKER")):           # the user's own choice stays
        env[env_key(t, "LINKER")] = clang
    page_size = "-Clink-arg=-Wl,-z,max-page-size=16384"    # Android 15 phones may use 16 KB memory pages
    flags = env_key(t, "RUSTFLAGS")
    env[flags] = f"{os.environ.get(flags, '')} {page_size}".strip()
    for var, sep in (("RUSTFLAGS", " "), ("CARGO_ENCODED_RUSTFLAGS", "\x1f")):      # when set, cargo reads only these
        if os.environ.get(var):
            env[var] = os.environ[var] + sep + page_size
    return env


def linker_for(t):
    """Extra environment for linking t from this host, or TargetError explaining what to install."""
    h = host()
    if t.triple == h.triple:
        return {}
    if t.os == "android":
        return android_env(t)
    if os.environ.get(env_key(t, "LINKER")):
        return {}
    if t.os != h.os:
        raise TargetError(f"building {t.os_label} programs on {h.os_label} isn't supported")
    if t.os == "linux":
        gcc = shutil.which(GNU_PREFIX[t.arch] + "-gcc")
        if gcc:
            return {env_key(t, "LINKER"): gcc}
        raise TargetError(f"linking for {t.name} needs a cross linker ({GNU_PREFIX[t.arch]}-gcc), which isn't installed",
                          hint=f"Debian/Ubuntu: sudo apt install {APT_PACKAGE[t.arch]}   "
                               f"Fedora: sudo dnf install gcc-{GNU_PREFIX[t.arch].split('-')[0]}-linux-gnu")
    return {}      # macOS (Xcode's clang links both architectures) and Windows (MSVC) handle it


def check_buildable(t):
    """Raise TargetError if this machine can't build for t; return extra environment for cargo."""
    h = host()
    if t.os not in (h.os, "android"):
        where = {"windows": "a Windows machine", "macos": "a Mac", "linux": "a Linux machine"}[t.os]
        raise TargetError(f"building {t.os_label} programs on {h.os_label} isn't supported",
                          hint=f"build {t.name} on {where} (`rustup target add {t.triple}` there for the other CPU), "
                               f"or let the GitHub workflow in .github/workflows/ci.yml build it")
    if not std_installed(t):
        raise TargetError(f"Rust's standard library for {t.name} ({t.triple}) isn't installed",
                          hint=f"run: rustup target add {t.triple}")
    return linker_for(t)


def find_adb():
    """Android's tool for talking to a phone or emulator: on the PATH, or in an Android SDK."""
    folders = [None] + [os.path.join(sdk, "platform-tools") for sdk in android_sdks(os.environ)]     # None: the PATH
    return next(filter(None, (shutil.which("adb", path=f) for f in folders)), None)


def adb_runner():
    """The command prefix that runs a program on the connected phone or emulator."""
    adb = find_adb()
    if not adb:
        raise TargetError("running Android programs needs adb, which isn't installed",
                          hint="in Android Studio: SDK Manager > SDK Tools > Android SDK Platform-Tools")
    out = subprocess.run([adb, "devices"], stdin=subprocess.DEVNULL, capture_output=True, text=True).stdout
    devices = dict(line.split("\t", 1) for line in out.splitlines() if "\t" in line)
    ready = [d for d, state in devices.items() if state.strip() == "device"]
    if not ready:
        if any(state.startswith("unauthorized") for state in devices.values()):
            raise TargetError("the connected phone hasn't allowed this computer yet",
                              hint="unlock the phone and allow USB debugging when it asks")
        raise TargetError("no Android phone or emulator is connected",
                          hint="connect a phone with USB debugging on, or start an emulator")
    if len(ready) > 1 and not os.environ.get("ANDROID_SERIAL"):
        raise TargetError("more than one Android phone or emulator is connected",
                          hint="set ANDROID_SERIAL to the one to use: " + ", ".join(ready))
    return [sys.executable, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "adbrun.py"), adb]


def runner_for(t):
    """The command prefix that runs a binary built for t on this machine ([] = run directly)."""
    h = host()
    if t.triple == h.triple or t.os == h.os and t.arch == h.arch:
        return [], {}
    if t.os == "android":
        return adb_runner(), {}
    if t.os != h.os:
        raise TargetError(f"a {t.os_label} program can't run on {h.os_label}",
                          hint=f"build it with `nova build --target {t.name}` and copy it to a {t.os_label} machine")
    if t.os == "macos" and h.arch == "aarch64" and t.arch == "x86_64":
        return [], {}            # Rosetta 2
    if t.os == "windows" and h.arch == "aarch64" and t.arch == "x86_64":
        return [], {}            # Windows on ARM emulates x64
    if t.os == "linux":
        q = shutil.which(f"qemu-{QEMU[t.arch]}") or shutil.which(f"qemu-{QEMU[t.arch]}-static")
        if q:
            env = {}
            prefix = f"/usr/{GNU_PREFIX[t.arch]}"
            if os.path.isdir(prefix):
                env["QEMU_LD_PREFIX"] = prefix
            return [q], env
        raise TargetError(f"this {h.arch_label} machine can't run {t.arch_label} programs",
                          hint=f"install QEMU user emulation (Debian/Ubuntu: sudo apt install qemu-user), or "
                               f"`nova build --target {t.name}` and run the file on an {t.arch_label} machine")
    raise TargetError(f"this {h.arch_label} machine can't run {t.arch_label} programs",
                      hint=f"build with `nova build --target {t.name}` and run it on an {t.arch_label} machine")


def describe_all():
    """The text of `nova targets`."""
    h = host()
    lines = [f"this machine: {h.name} ({h.triple})", ""]
    lines.append(f"{'target':<16}{'Rust triple':<34}{'tier':<6}status")
    for t in TARGETS.values():
        if t.triple == h.triple:
            status = "ready (this machine)"
        elif t.os not in (h.os, "android"):
            status = "built on " + {"windows": "Windows", "macos": "a Mac", "linux": "Linux"}[t.os]
        elif not std_installed(t):
            status = f"needs: rustup target add {t.triple}"
        else:
            try:
                linker_for(t)
                try:
                    runner_for(t)
                    status = "ready"
                except TargetError:
                    why = "no phone or emulator to run on" if t.os == "android" else "can't run here"
                    status = f"ready to build ({why})"
            except TargetError as ex:
                if t.os == "android":
                    status = "needs the Android NDK"
                else:
                    status = "can't build here: " + ex.msg.split(" isn't")[0].split(" from ")[-1] if " from " in ex.msg else "needs a cross linker"
        lines.append(f"{t.name:<16}{t.triple:<34}{t.tier:<6}{status}")
    lines.append(f"{UNIVERSAL:<16}{'x86_64 + aarch64 apple-darwin':<34}{1:<6}"
                 + ("ready" if h.os == "macos" and shutil.which("lipo") else "built on a Mac (uses lipo)"))
    return "\n".join(lines)

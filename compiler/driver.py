"""The `nova` command: check, build and run Nova programs."""
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys

from .diagnostics import NovaError, NovaErrors, format_error, register_source, Loc
from .parser import parse
from .modules import load as load_modules
from .checker import Checker
from .codegen import generate
from .project import find_project
from . import androidgen
from . import targets as T
from .sqlitelib import ensure_sqlite

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNTIME = os.path.join(ROOT, "runtime")
BUILD_ROOT = os.path.abspath(os.environ.get("NOVA_BUILD_DIR") or os.path.join(os.path.expanduser("~"), ".cache", "nova"))
VERSION = "1.3.0"

USAGE = """Nova {v} - a simple, safe systems language

usage:
  nova new <name> [--lib]          start a project in a new folder (a program, or a library)
  nova run <file.nv> [args...]     compile and run
  nova build <file.nv> [-o out] [--release | --small]
                                   compile to a native executable (--small: optimized for size)
  nova build <file.nv> --lib [--release]
                                   compile the @export functions into a C library
                                   (shared + static) and write a C header <name>.h
  nova build <file.nv> --lib --target android [--package com.example.app] [--release]
                                   compile them for Android apps: the folder <name>-android gets
                                   the libraries and a Kotlin file that calls them
  nova test <file.nv> [filter...]  run the @Test functions (only those whose name contains a filter)
  nova bench <file.nv> [filter...] time the @Bench functions (release build)
  nova debug <file.nv> [args...]   build with debug information and start gdb or lldb on it:
                                   breakpoints, stepping and variables on the Nova source
                                   (`-g` with run, build or test: a debug build without the debugger)
  nova check <file.nv> [--lib] [--target NAME] [--json] [--stdin]
                                   check for errors without building (--json: for editors)
  nova expand <file.nv>            print the code that @macro functions generated
  nova emit-rust <file.nv>         print the generated Rust (for compiler debugging)
  nova add github.com/user/repo[@version] [--name N] [--branch B]
                                   add a package to the project (nova add ../folder --path for a local one)
  nova add <name>                  add a package listed in the package index
  nova search <words>              search the package index
  nova publish                     check that this library is ready to share, and print its index entry
  nova remove <name>               remove a package
  nova update [name...]            move packages to their newest allowed versions
  nova install                     download the packages nova.lock lists (run/build do this too)
  nova deps                        show the project's packages
  nova fmt [files or folders] [--check]
                                   format .nv files (--check: only list the ones that need it)
  nova lsp                         the language server, for editors (LSP over stdin/stdout)
  nova targets                     list the CPU / OS targets and what this machine can build
  nova warmup [--all]              compile the runtime library now, so the first build is quick
                                   (--all: also for debug and --small builds)
  nova version

  Inside a project (a folder with nova.toml), run, build, test and check need no file name:
  `nova run`, `nova build --release`, `nova test`.

  --target <name>  with run, build, test, bench, check or emit-rust: build for another OS or CPU, e.g.
                   linux-arm64, windows-arm64, macos-arm64, linux-x64, windows-x64, macos-x64,
                   macos-universal (build only), android-arm64 (phones), android-x64 (the Android
                   emulator), or android with --lib (every kind of phone)
""".format(v=VERSION)


def fail(errors):
    for e in errors:
        print(format_error(e), file=sys.stderr)
        print(file=sys.stderr)
    n = len(errors)
    print(f"nova: {n} error{'s' if n != 1 else ''}", file=sys.stderr)
    sys.exit(1)


def target_error(ex):
    print(f"error: {ex.msg}", file=sys.stderr)
    if ex.hint:
        print(f"hint: {ex.hint}", file=sys.stderr)
    sys.exit(2)


def take_target(cmd, argv):
    """Remove `--target <name>` from argv; return the Target (the host if absent), or the name of a
    group of targets that `cmd` can build together."""
    if "--target" not in argv:
        return T.host(), False
    i = argv.index("--target")
    if i + 1 >= len(argv):
        target_error(T.TargetError("--target needs a name", hint="see `nova targets`"))
    name = argv[i + 1]
    del argv[i:i + 2]
    if name == T.UNIVERSAL or (name == T.ANDROID and (cmd == "check" or cmd == "build" and "--lib" in argv)):
        return name, True
    try:
        return T.resolve(name), True
    except T.TargetError as ex:
        target_error(ex)


def front_end(path, lib=False, mode=None, target=None, jvm=False):
    try:
        with open(path, encoding="utf-8") as f:
            src = f.read()
    except OSError as ex:
        print(f"nova: can't read {path}: {ex.strerror}", file=sys.stderr)
        sys.exit(1)
    try:
        prog, _ = load_modules(path, src)
        checker = Checker(prog)
        checker.root_path = os.path.abspath(path)
        checker.target = target or T.host()
        checker.lib_mode = lib
        kotlin = jvm or checker.target.os == "android"
        checker.exports_to = "Kotlin" if kotlin else "C" if lib else None
        checker.kotlin_lib = lib and kotlin
        checker.run_mode = mode
        checker.run()
    except NovaErrors as es:
        fail(sorted(es.errors, key=lambda e: (e.loc.line, e.loc.col) if e.loc else (0, 0)))
    except NovaError as e:
        fail([e])
    return checker, src


def imported_elsewhere(path, levels=4, limit=400):
    """Is this file a module that another .nv file in the project imports?"""
    path = os.path.abspath(path)
    d = os.path.dirname(path)
    for _ in range(levels):
        rel = os.path.splitext(os.path.relpath(path, d))[0].replace(os.sep, ".")
        pat = re.compile(r"^\s*import\s+" + re.escape(rel) + r"(\.|\s|$)", re.M)
        n = 0
        for dp, dirs, files in os.walk(d):
            dirs[:] = [x for x in dirs if not x.startswith(".") and x not in ("target", "node_modules")]
            for f in files:
                if f.endswith(".nv") and os.path.join(dp, f) != path:
                    n += 1
                    if n > limit:
                        return False
                    try:
                        with open(os.path.join(dp, f), encoding="utf-8") as fh:
                            if pat.search(fh.read()):
                                return True
                    except OSError:
                        pass
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return False


def diagnose(src, path, want_symbols=False):
    """Check source text; return diagnostics (and symbols) as dicts, for editors.
    `path` is the file's path: modules it imports are read from disk next to it."""
    from .symbols import collect, outline
    name = os.path.basename(path)
    checker = None
    errs = []
    try:
        prog, mm = load_modules(path, src)
        checker = Checker(prog)
        checker.editor = True
        checker.run()
    except NovaErrors as es:
        errs = es.errors
    except NovaError as e:
        errs = [e]
    syms, outl = [], []
    if want_symbols and checker is not None:
        try:
            syms = collect(checker)
            outl = outline(checker)
        except Exception:
            pass
    if any(e.message == "the program has no `fun main()`" for e in errs) and imported_elsewhere(path):
        errs = [e for e in errs if e.message != "the program has no `fun main()`"]   # a module, not a program
    out = []
    for e in errs:
        here = e.loc is None or e.loc.file == name
        if not here and e.loc.file.startswith("<"):
            here = True       # standard library: show it where it is reported
        out.append({
            "line": e.loc.line if e.loc and here else 1,
            "col": e.loc.col if e.loc and here else 1,
            "message": e.message if here else f"in {e.loc.file}:{e.loc.line}: {e.message}",
            "hint": e.hint,
            "notes": [n for _, n in e.notes],
            "severity": "error",
        })
    if want_symbols:
        return {"diagnostics": out, "symbols": syms, "outline": outl}
    return out


def crate_dir(path):
    absp = os.path.abspath(path)
    stem = re.sub(r"[^A-Za-z0-9_]", "_", os.path.splitext(os.path.basename(path))[0]).lower() or "main"
    h = hashlib.sha1(absp.encode()).hexdigest()[:10]
    return os.path.join(BUILD_ROOT, "crates", f"{stem}_{h}"), f"nv_{stem}"


def lib_stem(path):
    """The name of the library made from this file: shop.nv -> shop."""
    return re.sub(r"[^A-Za-z0-9_]", "_", os.path.splitext(os.path.basename(path))[0]).lower()


CRATE_FEATURES = set()     # optional runtime features the program uses (set by generate_for)


def write_crate(path, rust, release, lib=False):
    d, pkg = crate_dir(path)
    if lib:
        d, pkg = d + "_lib", pkg + "_lib"
    os.makedirs(os.path.join(d, "src"), exist_ok=True)
    lib_section = '[lib]\ncrate-type = ["cdylib", "staticlib"]\npath = "src/lib.rs"\n' if lib else ""
    features = f", features = {json.dumps(sorted(CRATE_FEATURES))}" if CRATE_FEATURES else ""
    toml = f"""[package]
name = "{pkg}"
version = "0.1.0"
edition = "2024"

[dependencies]
nova_rt = {{ path = {json.dumps(RUNTIME)}{features} }}

{lib_section}
[profile.dev]
debug = false
opt-level = 0
overflow-checks = true

[profile.dev.package.nova_rt]
opt-level = 2          # the runtime (crypto, compression, collections) is fast even in `nova run`

[profile.release]
opt-level = 3
overflow-checks = true
lto = "fat"
codegen-units = 1
strip = true

[profile.small]
inherits = "release"
opt-level = "s"

[profile.nova-debug]       # nova build -g / nova debug: full debug information, no optimisation
inherits = "dev"
debug = true

[profile.nova-debug.package.nova_rt]
opt-level = 1
debug = "line-tables-only"
"""
    tp = os.path.join(d, "Cargo.toml")
    if not os.path.exists(tp) or open(tp).read() != toml:
        with open(tp, "w") as f:
            f.write(toml)
    REMAPS.clear()
    if release == "debug" and not lib:
        from . import debuglayout
        try:
            rust, remaps = debuglayout.write(os.path.join(d, "src"), rust)
            REMAPS.extend(remaps)
        except debuglayout.LayoutError as ex:
            print(f"nova: note: debug information will point at generated code ({ex})", file=sys.stderr)
    mp = os.path.join(d, "src", "lib.rs" if lib else "main.rs")
    if not os.path.exists(mp) or open(mp).read() != rust:
        with open(mp, "w") as f:
            f.write(rust)
    return d, pkg


REMAPS = []     # (generated folder, real folder): debug builds name the real .nv files


def read_text(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None


def build_stamp(crate, release, tgt, env, link):
    """What a build depends on: the crate's files, the runtime's files (by size and time),
    the profile, the target and the toolchain. Equal stamps mean cargo would do nothing."""
    h = hashlib.sha256()
    h.update(f"{VERSION}|{release}|{tgt.triple}|{sorted(env.items())}|{sorted(CRATE_FEATURES)}|{link}".encode())
    for var in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTUP_TOOLCHAIN", "PATH"):
        h.update(f"|{os.environ.get(var, '')}".encode())
    for root in (os.path.join(crate, "src"), os.path.join(RUNTIME, "src")):
        for dirpath, _, names in os.walk(root):
            for nm in sorted(names):
                p = os.path.join(dirpath, nm)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                h.update(f"{p}|{st.st_size}|{st.st_mtime_ns}".encode())
    for p in (os.path.join(crate, "Cargo.toml"), os.path.join(RUNTIME, "Cargo.toml")):
        h.update((read_text(p) or "").encode())
    return h.hexdigest()


def map_line(rust_lines, line):
    """Find the Nova location for a line of generated Rust by scanning back to a marker."""
    for i in range(min(line, len(rust_lines)) - 1, -1, -1):
        m = re.search(r"// @nova:(\d+):(\d+)", rust_lines[i])
        if m:
            return int(m.group(1)), int(m.group(2))
    return None


FRIENDLY = [
    (r"use of moved value: `(\w+)`", "'{0}' was moved and can't be used again",
     "pass it with `ref {0}` to lend it instead, or make a copy with `.copy()`"),
    (r"borrow of moved value: `(\w+)`", "'{0}' was moved and can't be used again",
     "pass it with `ref {0}` to lend it instead, or make a copy with `.copy()`"),
    (r"cannot move out of `(\w+)` because it is borrowed", "'{0}' is lent out, so it can't be moved here",
     "use `{0}.copy()`, or finish using the borrow first"),
    (r"cannot move out of", "this value is borrowed and can't be moved out",
     "make an owned copy with `.copy()`"),
    (r"cannot borrow `(\*?\w+)` as mutable more than once", "'{0}' is already lent as `mut ref`", None),
    (r"cannot borrow `(\*?[\w.]+)` as mutable, as it is not declared as mutable",
     "'{0}' can't be changed here", "declare it with `var`, or take it as `mut ref`"),
    (r"cannot borrow `(\*?[\w.]+)` as mutable, as it is behind a `&` reference",
     "'{0}' is borrowed read-only here, so it can't be changed", "take it as `mut ref`, or use a `mut fun`"),
    (r"cannot borrow .* as mutable because it is also borrowed as immutable",
     "a value can't be changed while it is lent out", None),
    (r"cannot borrow .* as immutable because it is also borrowed as mutable",
     "a value can't be read while it is lent out as `mut ref`", None),
    (r"cannot assign to .* because it is borrowed", "a value can't be changed while it is lent out", None),
    (r"cannot assign twice to immutable variable `(\w+)`", "'{0}' is a `val`, so it can't be changed",
     "declare it with `var`"),
    (r"cannot assign to `(\*?[\w.]+)`, which is behind a `&` reference",
     "'{0}' is borrowed read-only here, so it can't be changed", "take it as `mut ref`, or use a `mut fun`"),
    (r"does not live long enough", "a borrowed value doesn't live long enough",
     "make an owned copy with `.copy()`, or keep the original alive longer"),
    (r"temporary value dropped while borrowed", "a temporary value is borrowed after it's gone",
     "store it in a `val` first"),
    (r"borrowed data escapes", "a borrowed value escapes the function that borrowed it",
     "return or store an owned copy with `.copy()`"),
    (r"lifetime may not live long enough", "a borrowed value doesn't live long enough",
     "return or store an owned copy with `.copy()`"),
    (r"may outlive borrowed value `(\w+)`", "a function or thread may outlive '{0}', which it borrows",
     "give it its own copy: `val {0}2 = {0}.copy()`, then use {0}2"),
    (r"`(.+)` cannot be sent between threads safely", "a {0} can't be sent to another thread",
     "use Shared instead of Rc in values that cross threads"),
    (r"`(.+)` cannot be shared between threads safely", "a {0} can't be shared between threads",
     "use Shared or an atomic type for values several threads use"),
    (r"the trait bound `(.+): (?:Clone|std::clone::Clone)` is not satisfied", "a {0} can't be copied", None),
    (r"the trait bound `(.+): (?:PartialEq|std::cmp::PartialEq)` is not satisfied", "{0} values can't be compared with ==",
     "make it a `data class`, or declare `equals`"),
    (r"the trait bound `(.+): (?:Show|nova_rt::Show)` is not satisfied", "a {0} can't be shown as text",
     "declare `toString()`, or make it a `data class`"),
    (r"binary operation `(.+)` cannot be applied to type `(.+)`", "'{0}' doesn't work on {1}",
     "declare `operator fun` for it in the class"),
    (r"mismatched types", "the types don't match here", None),
    (r"no method named `(\w+)` found", "'{0}' isn't available on this value here", None),
    (r"cannot find value `(\w+)` in this scope", "'{0}' isn't known here", None),
]

# Rust type names in messages, in Nova's words
_RUST_TYPES = [
    (r"\bnova_rt::", ""), (r"\bstd::(?:\w+::)*", ""), (r"\balloc::(?:\w+::)*", ""), (r"\bcore::(?:\w+::)*", ""),
    (r"\bi64\b", "Int"), (r"\bf64\b", "Float"), (r"\bbool\b", "Bool"), (r"\bchar\b", "Char"),
    (r"\bi32\b", "Int32"), (r"\bi16\b", "Int16"), (r"\bi8\b", "Int8"), (r"\bu8\b", "UInt8"),
    (r"\bu16\b", "UInt16"), (r"\bu32\b", "UInt32"), (r"\bu64\b", "UInt64"), (r"\bf32\b", "Float32"),
    (r"\bStr\b", "String"), (r"\bNStrBuf\b", "StringBuilder"), (r"\bNAny\b", "Any"),
    (r"\bVec<", "List<"), (r"\bNMap<", "Map<"), (r"\bNSet<", "Set<"), (r"\(\)", "Unit"),
    (r"&'?\w* ?mut ", "mut ref "), (r"&'?\w* ?", "ref "), (r"\bBox<dyn (\w+)(?: \+ [\w']+)*>", r"\1"),
    (r"\bNFn<dyn Fn\((.*?)\)(?: -> (\w+))?(?: \+ \w+)*>", r"(\1) -> \2"), (r"__", "."),
    (r"<'\w+>", ""), (r"'\w+, ", ""),
]


def nova_words(text):
    """Rewrite Rust type names in a backend message the way Nova writes them."""
    for pat, rep in _RUST_TYPES:
        text = re.sub(pat, rep, text)
    for _ in range(4):                      # Option<T> -> T?, innermost first
        text = re.sub(r"\bOption<([^<>]*(?:<[^<>]*>[^<>]*)*)>", r"\1?", text)
    return text.replace("() -> ", "() -> ").replace("-> )", "-> Unit)")


def friendly(msg):
    for pat, text, hint in FRIENDLY:
        m = re.search(pat, msg)
        if m:
            g = [nova_words(x) for x in m.groups()]
            return text.format(*g), (hint.format(*g) if hint else None)
    return nova_words(msg), None


def find_cargo():
    """cargo on PATH, or in rustup's usual folder (PATH may not be refreshed yet after installing)."""
    c = shutil.which("cargo")
    if c:
        return c
    home = os.environ.get("CARGO_HOME") or os.path.join(os.path.expanduser("~"), ".cargo")
    for name in ("cargo.exe", "cargo"):
        cand = os.path.join(home, "bin", name)
        if os.path.isfile(cand):
            return cand
    print("nova: Rust is not installed (Nova needs Rust's `cargo` tool to build programs).\n"
          "  Install it from https://rustup.rs", file=sys.stderr)
    if os.name == "nt":
        print("  On Windows: download and run rustup-init.exe, press Enter to accept the defaults,\n"
              "  and say yes when it offers to install the Visual Studio C++ Build Tools.\n"
              "  Or double-click setup-windows.bat in the nova folder, which does all of this.", file=sys.stderr)
    print("  Then close this window, open a new one, and try again.", file=sys.stderr)
    sys.exit(1)


def cargo_build(path, rust, release=False, quiet=True, lib=False, tgt=None):
    cargo = find_cargo()
    tgt = tgt or T.host()
    cross = tgt.triple != T.host().triple
    extra_env, link = {}, []
    if cross:
        try:
            extra_env = T.check_buildable(tgt)
            if "sqlite" in CRATE_FEATURES:
                link = ["-L", "native=" + ensure_sqlite(tgt, extra_env), "-l", "static=sqlite3"]
        except T.TargetError as ex:
            target_error(ex)
    d, pkg = write_crate(path + ("@" + tgt.triple if cross else ""), rust, release, lib)
    target = os.path.join(BUILD_ROOT, "target")
    outdir = os.path.join(target, *([tgt.triple] if cross else []),
                          {"small": "small", "debug": "nova-debug"}.get(release, "release" if release else "debug"))
    exe = os.path.join(outdir, pkg + tgt.exe_ext)
    stamp = build_stamp(d, release, tgt, extra_env, link)
    stamp_file = os.path.join(d, "nova-built-" + {"small": "small", "debug": "debug"}.get(release, "release" if release else "dev")
                              + ("-" + tgt.triple if cross else "") + ".txt")
    if not lib and os.path.isfile(exe) and read_text(stamp_file) == stamp:
        return exe              # nothing changed since the last build: skip cargo altogether
    cmd = [cargo, "rustc" if release == "debug" or link else "build", "--offline", "--message-format=json",
           "--manifest-path", os.path.join(d, "Cargo.toml")]
    if release == "small":
        cmd += ["--profile", "small"]
    elif release == "debug":
        cmd += ["--profile", "nova-debug"]
    elif release:
        cmd.append("--release")
    if cross:
        cmd += ["--target", tgt.triple]
    if link or (release == "debug" and REMAPS):
        cmd.append("--")
    if release == "debug":
        # the debug information names the real .nv files, wherever cargo ran rustc from
        for gen, real in REMAPS:
            rel = os.path.relpath(gen, d)
            prefixes = {gen, rel}
            if os.sep == "\\":
                prefixes |= {p.replace("\\", "/") for p in prefixes}
                prefixes.add("\\\\?\\" + gen)          # rustc may see the long-path form \\?\C:\...
            for prefix in sorted(prefixes, key=len, reverse=True):
                cmd.append(f"--remap-path-prefix={prefix}={real}")
    cmd += link
    env = dict(os.environ, CARGO_TARGET_DIR=target, **extra_env)
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if p.returncode != 0:
        out = p.stdout + p.stderr
        if cross and re.search(r"linking with .* failed|LNK\d{4}|cannot find -l|undefined reference|ld returned", out):
            hint = {"windows": "in the Visual Studio Installer, add \"MSVC ARM64 build tools\" (or x64 tools) to C++ Build Tools",
                    "macos": "install Xcode's command line tools: xcode-select --install",
                    "android": "update the Android NDK (Android Studio: SDK Manager > SDK Tools > NDK), or set ANDROID_NDK_HOME to a newer one",
                    "linux": f"install the cross C library and linker: sudo apt install {T.APT_PACKAGE.get(tgt.arch, 'gcc-cross')}"}[tgt.os]
            print(f"error: linking the {tgt.name} program failed\nhint: {hint}", file=sys.stderr)
            if os.environ.get("NOVA_DEBUG"):
                sys.stderr.write(out[-4000:])
            sys.exit(1)
        rust_lines = rust.split("\n")
        name = os.path.basename(path)
        errors = []
        seen = set()
        for line in p.stdout.splitlines():
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("reason") != "compiler-message":
                continue
            m = msg["message"]
            if m.get("level") != "error":
                continue
            spans = [s for s in m.get("spans", []) if s.get("is_primary")]
            if spans and not spans[0]["file_name"].endswith("main.rs") and "nova_rt" in json.dumps(msg.get("target", {})):
                # a bug in Nova's runtime itself: show the backend's message as it is
                errors.append(NovaError("internal error in Nova's runtime library; please report it at "
                                        "https://github.com/masterofrar/nova/issues", None,
                                        notes=[(None, m.get("rendered", m["message"]))]))
                continue
            loc = None
            if spans and spans[0]["file_name"].endswith("main.rs"):
                mapped = map_line(rust_lines, spans[0]["line_start"])
                if mapped:
                    loc = Loc(name, *mapped)
            text, hint = friendly(m["message"])
            key = (text, loc)
            if key in seen:
                continue
            seen.add(key)
            err = NovaError(text, loc, hint)
            err.notes.append((None, "the Nova checker should have caught this before the Rust backend did; "
                                    "please report it at https://github.com/masterofrar/nova/issues "
                                    "(NOVA_DEBUG=1 shows the backend's own message)"))
            if os.environ.get("NOVA_DEBUG"):
                err.notes.append((None, "rustc: " + m.get("rendered", "")))
            errors.append(err)
        if not errors:
            sys.stderr.write(p.stderr)
            print("nova: the Rust build failed (see above)", file=sys.stderr)
            sys.exit(1)
        fail(errors)
    if lib:
        return outdir, pkg
    try:
        with open(stamp_file, "w") as f:
            f.write(stamp)
    except OSError:
        pass
    return exe


DEBUG_HELPERS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "debug")


def launch_debugger(exe, args):
    """`nova debug`: start gdb or lldb on a debug build, with Nova's value printers loaded."""
    gdb, lldb = shutil.which("gdb"), shutil.which("lldb")
    use = os.environ.get("NOVA_DEBUGGER")
    if use == "lldb" or (use != "gdb" and lldb and (sys.platform == "darwin" or not gdb)):
        cmd = [lldb, "-o", f"command script import {os.path.join(DEBUG_HELPERS, 'nova_lldb.py')}",
               "--", exe] + args
    elif gdb:
        cmd = [gdb, "-q", "-ex", f"source {os.path.join(DEBUG_HELPERS, 'nova_gdb.py')}", "--args", exe] + args
    else:
        print(f"nova: built {exe} with debug information, but found no command-line debugger (gdb or lldb).\n"
              "  In VS Code, press F5 in a .nv file (see docs/debugging.md); on Windows, Visual Studio\n"
              "  can open the program directly: devenv /debugexe " + exe, file=sys.stderr)
        return 1
    try:
        root = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True).stdout.strip()
        os.environ["NOVA_RUST_ETC"] = os.path.join(root, "lib", "rustlib", "etc")
    except OSError:
        pass
    if os.name == "nt":
        return subprocess.run(cmd).returncode
    os.execv(cmd[0], cmd)


def warmup(argv):
    """`nova warmup`: compile the runtime library ahead of time, so the first real build is fast.

    The runtime is built once per profile and kept in the build cache; this does it now
    (setup scripts and installers run it) instead of during your first `nova run`.
    """
    profiles = [False, True] + (["debug", "small"] if "--all" in argv else [])
    os.makedirs(BUILD_ROOT, exist_ok=True)
    path = os.path.join(BUILD_ROOT, "warmup.nv")
    with open(path, "w", encoding="utf-8") as f:
        f.write('fun main() {\n    println("ready")\n}\n')
    checker, _ = front_end(path)
    rust = generate_for(checker)
    names = {False: "nova run", True: "release builds", "debug": "debug builds", "small": "--small builds"}
    for prof in profiles:
        print(f"preparing the runtime for {names[prof]}...", flush=True)
        cargo_build(path, rust, prof)
    print("ready: builds start from a compiled runtime")
    return 0


def run_exe(exe, args, tgt):
    try:
        prefix, env = T.runner_for(tgt)
    except T.TargetError as ex:
        target_error(ex)
    return subprocess.run(prefix + [exe] + args, env=dict(os.environ, **env)).returncode


def build_universal(path, argv):
    """macos-universal: build for x64 and arm64, then join them with lipo into one file."""
    if T.host().os != "macos" or not shutil.which("lipo"):
        target_error(T.TargetError("macos-universal is built on a Mac (it uses Apple's lipo tool)",
                                   hint="on a Mac: nova build app.nv --target macos-universal; or use the GitHub workflow"))
    release = "small" if "--small" in argv else "--release" in argv
    out = argv[argv.index("-o") + 1] if "-o" in argv else os.path.splitext(os.path.basename(path))[0] + "-macos-universal"
    parts = []
    for name in ("macos-x64", "macos-arm64"):
        t = T.resolve(name)
        checker, _ = front_end(path, target=t)
        rust = generate_for(checker)
        parts.append(cargo_build(path, rust, release, tgt=t))
    p = subprocess.run(["lipo", "-create", "-output", out] + parts, capture_output=True, text=True)
    if p.returncode != 0:
        print(p.stderr, file=sys.stderr)
        return 1
    print(f"built {out} (x86_64 + arm64)")
    return 0


def generate_for(checker):
    """Generate Rust and remember which optional runtime features (cargo features) it needs."""
    CRATE_FEATURES.clear()
    CRATE_FEATURES.update(getattr(checker, "used_features", set()))
    if checker.target.os != "android" or checker.target.triple == T.host().triple:
        CRATE_FEATURES.discard("sqlite")        # there a program loads the system's SQLite when it opens a database
    return generate(checker)


def take_package(argv, stem):
    """The Kotlin package for an Android library: `--package <name>`, or nova.<file name>."""
    if "--package" not in argv:
        return androidgen.default_package(stem)
    i = argv.index("--package")
    if i + 1 >= len(argv):
        target_error(T.TargetError("--package needs a name", hint="for example: --package com.example.shop"))
    if not androidgen.package_ok(argv[i + 1]):
        target_error(T.TargetError(f"'{argv[i + 1]}' isn't a package name",
                                   hint="write words of a-z, 0-9 and _ with dots between them: com.example.shop"))
    return argv[i + 1]


def elf_page_alignment(path):
    """The smallest memory page that a 64-bit ELF file is laid out for: its loaded parts' least alignment."""
    with open(path, "rb") as f:
        data = f.read()
    loaded = []
    if data[:6] == b"\x7fELF\2\1":                                   # 64-bit, little-endian
        try:
            (start,), (size, count) = struct.unpack_from("<Q", data, 32), struct.unpack_from("<HH", data, 54)
            parts = [struct.unpack_from("<I44xQ", data, start + i * size) for i in range(count)]
            loaded = [align for kind, align in parts if kind == 1]     # 1: PT_LOAD
        except struct.error:                                           # it ends too early
            pass
    if not loaded:
        raise T.TargetError(f"the linker made something that isn't a whole library for 64-bit phones: {path}",
                            hint="take linker options out of RUSTFLAGS and CARGO_TARGET_..., delete the file and build again")
    return min(loaded)


def check_page_size(lib, tgt):
    """Stop when a library for 64-bit phones can't be loaded on one with 16 KB pages (32-bit ones all have 4 KB)."""
    if tgt.os != "android" or tgt.arch == "arm":
        return
    try:
        alignment = elf_page_alignment(lib)
    except T.TargetError as ex:
        target_error(ex)
    if alignment < 16384:
        target_error(T.TargetError(f"the {tgt.name} library is laid out for memory pages of {alignment // 1024} KB, "
                                   "but some newer phones have pages of 16 KB, and Google Play asks for that",
                                   hint="update the Android NDK (Android Studio: SDK Manager > SDK Tools > NDK), take any "
                                        "linker options for the page size out of RUSTFLAGS, and build again"))


def build_kotlin_lib(path, argv, release, tgt, jvm):
    """`nova build --lib` for Android: the library for one kind of phone, and the Kotlin file.
    With jvm, for this machine's Java instead, which is how the tests reach the JNI code."""
    stem = lib_stem(path)
    package = take_package(argv, stem)
    checker, _ = front_end(path, lib=True, target=tgt, jvm=jvm)
    rust = generate_for(checker) + androidgen.jni_rust(checker, stem, package)
    if jvm:
        CRATE_FEATURES.add("jvm")
    outdir, pkg = cargo_build(path, rust, release, lib=True, tgt=tgt)
    prefix, ext = {"windows": ("", ".dll"), "macos": ("lib", ".dylib")}.get(tgt.os, ("lib", ".so"))
    built = os.path.join(outdir, prefix + pkg + ext)
    check_page_size(built, tgt)
    lib_dir = os.path.join(stem + "-android", "jniLibs", tgt.name if jvm else T.ANDROID_ABI[tgt.arch])
    kotlin_dir = os.path.join(stem + "-android", "kotlin", *package.split("."))
    os.makedirs(lib_dir, exist_ok=True)
    os.makedirs(kotlin_dir, exist_ok=True)
    lib = os.path.join(lib_dir, prefix + stem + ext)
    shutil.copy2(built, lib)
    kotlin = os.path.join(kotlin_dir, androidgen.object_name(stem) + ".kt")
    with open(kotlin, "w", encoding="utf-8") as f:
        f.write(androidgen.kotlin_file(checker, stem, package))
    print(f"built {lib}, {kotlin}")
    return 0


def checker_fname(f):
    from .codegen import rid
    return getattr(f, "rust_name", None) or rid(f.name)


def new_command(argv):
    from .project import new_project
    lib = "--lib" in argv
    names = [a for a in argv if not a.startswith("--")]
    if len(names) != 1:
        print("usage: nova new <name> [--lib]", file=sys.stderr)
        return 2
    try:
        root = new_project(names[0], lib=lib)
    except NovaError as ex:
        print(f"error: {ex.message}", file=sys.stderr)
        return 1
    print(f"created {'library' if lib else 'program'} '{names[0]}' in {os.path.relpath(root)}{os.sep}")
    print(f"  cd {names[0]}")
    print("  nova test" if lib else "  nova run")
    return 0


def fmt_command(argv):
    from .formatter import format_source, nv_files
    check = "--check" in argv
    paths = [a for a in argv if not a.startswith("--")]
    if "--stdin" in argv:           # editors: unsaved text on stdin, formatted text on stdout
        src = sys.stdin.read()
        name = paths[0] if paths else "<stdin>"
        register_source(name, src)
        try:
            sys.stdout.write(format_source(src, name))
        except NovaError as ex:
            print(format_error(ex), file=sys.stderr)
            return 1
        return 0
    if not paths:
        proj = find_project()
        paths = [proj.root if proj else "."]
    changed, broken, total = [], 0, 0
    for f in nv_files(paths):
        total += 1
        with open(f, encoding="utf-8", newline="") as fh:
            src = fh.read()
        register_source(f, src)
        try:
            out = format_source(src, f)
        except NovaError as ex:
            print(format_error(ex), file=sys.stderr)
            broken += 1
            continue
        if out != src:
            changed.append(f)
            if not check:
                with open(f, "w", encoding="utf-8", newline="") as fh:
                    fh.write(out)
    for f in changed:
        print(("needs formatting: " if check else "formatted ") + os.path.relpath(f))
    if broken:
        print(f"nova fmt: {broken} file{'s' if broken != 1 else ''} not formatted because of errors", file=sys.stderr)
    if not changed and not broken:
        print(f"{total} file{'s' if total != 1 else ''} already formatted")
    return 1 if broken or (check and changed) else 0


def project_command(cmd, proj, argv, tgt, explicit_target):
    """`nova run` / `nova build` / `nova test` / `nova check` inside a project folder."""
    target_args = ["--target", tgt if isinstance(tgt, str) else tgt.name] if explicit_target else []
    try:
        if cmd == "test":
            files = proj.test_files()
            if not files:
                print("no test files: name them *_test.nv and mark tests with @Test")
                return 1
            worst = 0
            for f in files:
                if len(files) > 1:
                    print(f"-- {os.path.relpath(f)}")
                worst = max(worst, main(["test", f] + argv + target_args))
            return worst
        if cmd == "check":
            files = [proj.main_file()] if proj.main else [os.path.join(proj.root, "lib.nv")]
            files = [f for f in files + proj.test_files() if f and os.path.isfile(f)]
            for f in files:
                front_end(f, target=T.resolve("macos-arm64") if tgt == T.UNIVERSAL else tgt,
                          mode="test" if f.endswith("_test.nv") else ("module" if not proj.main else None))
            print(f"ok: no errors in {len(files)} file{'s' if len(files) != 1 else ''}")
            return 0
        main_file = proj.main_file()
        if main_file is None:
            print(f"error: '{proj.name}' is a library (nova.toml has no main = ...), so there is nothing to "
                  f"{cmd}; use `nova test`", file=sys.stderr)
            return 1
        extra = list(argv)
        if cmd == "build" and "-o" not in extra and "--lib" not in extra:
            extra += ["-o", os.path.join(proj.root, "build", proj.name)]
            os.makedirs(os.path.join(proj.root, "build"), exist_ok=True)
        return main([cmd, main_file] + extra + target_args)
    except NovaError as ex:
        print(f"error: {ex.message}", file=sys.stderr)
        return 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    cmd = argv.pop(0)
    if cmd in ("version", "--version"):
        print(f"nova {VERSION}")
        return 0
    if cmd == "targets":
        print(T.describe_all())
        return 0
    if cmd == "new":
        return new_command(argv)
    if cmd == "fmt":
        return fmt_command(argv)
    if cmd in ("search", "publish"):
        from . import pkgindex
        try:
            return getattr(pkgindex, "cmd_" + cmd)(argv)
        except NovaError as ex:
            print(f"error: {ex.message}" + (f"\nhint: {ex.hint}" if ex.hint else ""), file=sys.stderr)
            return 1
    if cmd in ("add", "remove", "update", "install", "deps"):
        from . import packages
        try:
            return getattr(packages, "cmd_" + cmd)(argv)
        except NovaError as ex:
            print(f"error: {ex.message}" + (f"\nhint: {ex.hint}" if ex.hint else ""), file=sys.stderr)
            return 1
    if cmd == "warmup":
        return warmup(argv)
    if cmd == "lsp":
        from .lsp import main as lsp_main
        return lsp_main()
    tgt, explicit_target = take_target(cmd, argv)
    if cmd in ("run", "build", "test", "bench", "check", "debug") and argv and argv[0] in ("-g", "--release", "--small", "--lib"):
        # options before the file name: `nova build -g app.nv` is `nova build app.nv -g`
        for i, a in enumerate(argv):
            if a.endswith(".nv") or (not a.startswith("-") and os.path.isfile(a)):
                argv.insert(0, argv.pop(i))
                break
    if cmd in ("run", "build", "test", "bench", "check", "expand", "emit-rust", "debug") and \
            not (argv and (argv[0].endswith(".nv") or os.path.isfile(argv[0]))):
        proj = find_project()
        if proj is not None:
            return project_command(cmd, proj, argv, tgt, explicit_target)
    if tgt == T.UNIVERSAL and cmd != "build":
        target_error(T.TargetError("macos-universal is only for `nova build`", hint="use macos-arm64 or macos-x64 to run or test"))
    if not argv:
        print(USAGE, file=sys.stderr)
        return 2
    path = argv.pop(0)
    if cmd == "check":
        if "--json" in argv:
            # editors: `nova check <name> --json [--stdin]` reads unsaved text from stdin
            if "--stdin" in argv:
                src = sys.stdin.read()
            else:
                with open(path, encoding="utf-8") as f:
                    src = f.read()
            want = "--symbols" in argv
            try:
                result = diagnose(src, path, want)
            except Exception as ex:   # never crash the editor
                d = [{"line": 1, "col": 1, "message": f"internal compiler error: {ex}", "hint": None,
                      "notes": [], "severity": "error"}]
                result = {"diagnostics": d, "symbols": [], "outline": []} if want else d
            print(json.dumps(result))
            return 0
        one = {T.UNIVERSAL: "macos-arm64", T.ANDROID: "android-arm64"}.get(tgt)
        front_end(path, lib="--lib" in argv, target=T.resolve(one) if one else tgt,
                  mode="module" if imported_elsewhere(path) else "check")
        print("ok: no errors" + (f" for {tgt if one else tgt.name}" if explicit_target else ""))
        return 0
    if cmd == "expand":
        checker, _ = front_end(path, target=tgt, mode="module")
        out = getattr(checker, "macro_output", [])
        if not out:
            print("(no @macro was used)")
        for file, code in out:
            print(f"// ---- {file}\n{code.rstrip()}\n")
        return 0
    if cmd == "emit-rust":
        checker, _ = front_end(path, target=tgt)
        print(generate(checker))
        return 0
    if cmd == "run":
        if explicit_target:
            try:
                T.runner_for(tgt)          # say early if it can't run here
            except T.TargetError as ex:
                target_error(ex)
        checker, _ = front_end(path, target=tgt)
        rust = generate_for(checker)
        exe = cargo_build(path, rust, release="debug" if "-g" in argv else "--release" in argv, tgt=tgt)
        args = [a for a in argv if a not in ("--release", "-g")]
        return run_exe(exe, args, tgt)
    if cmd == "debug":
        checker, _ = front_end(path, target=tgt)
        rust = generate_for(checker)
        exe = cargo_build(path, rust, release="debug", tgt=tgt)
        return launch_debugger(exe, argv)
    if cmd in ("test", "bench"):
        checker, _ = front_end(path, mode=cmd, target=tgt)
        rust = generate_for(checker)
        runner = "run_tests" if cmd == "test" else "run_benches"
        entries = ", ".join(f'("{f.name}", {checker_fname(f)} as fn())' for f in checker.tests)
        rust += ("\nfn main() {\n    nova_rt::install_panic_hook();\n    __nova_init();\n"
                 f'    std::process::exit(nova_rt::{runner}("{os.path.basename(path)}", &[{entries}]));\n}}\n')
        exe = cargo_build(path, rust, release=("debug" if "-g" in argv and cmd == "test" else
                                               cmd == "bench" or "--release" in argv), tgt=tgt)
        return run_exe(exe, [a for a in argv if a not in ("--release", "-g")], tgt)
    jvm = cmd == "build" and "--jvm" in argv
    if jvm and ("--lib" not in argv or explicit_target):
        target_error(T.TargetError("--jvm goes with --lib, and without --target"))
    if cmd == "build" and tgt == T.UNIVERSAL:
        return build_universal(path, argv)
    if tgt == T.ANDROID:
        return max(main(["build", path] + argv + ["--target", t.name]) for t in T.TARGETS.values() if t.os == "android")
    if cmd == "build" and "--lib" in argv:
        release = "small" if "--small" in argv else "--release" in argv
        if jvm or tgt.os == "android":
            return build_kotlin_lib(path, argv, release, tgt, jvm)
        if "--package" in argv:
            target_error(T.TargetError("--package is for Android libraries", hint="add --target android"))
        checker, _ = front_end(path, lib=True, target=tgt)
        rust = generate_for(checker)
        outdir, pkg = cargo_build(path, rust, release, lib=True, tgt=tgt)
        stem = lib_stem(path)
        made = []
        for fn in os.listdir(outdir):
            base, ext = os.path.splitext(fn)
            if base in (pkg, "lib" + pkg) or fn in (pkg + ".dll.lib",):
                if ext in (".so", ".dylib", ".dll", ".a", ".lib") or fn.endswith(".dll.lib"):
                    new = fn.replace(pkg, stem + (f"-{tgt.name}" if explicit_target else ""))
                    shutil.copy2(os.path.join(outdir, fn), new)
                    made.append(new)
        from .cheader import c_header
        with open(stem + ".h", "w", encoding="utf-8") as f:
            f.write(c_header(checker, stem))
        made.append(stem + ".h")
        print("built " + ", ".join(sorted(made)))
        return 0
    if cmd == "build":
        release = "small" if "--small" in argv else "--release" in argv
        if "-g" in argv:
            release = "debug"
        out = None
        if "-o" in argv:
            i = argv.index("-o")
            out = argv[i + 1]
        checker, _ = front_end(path, target=tgt)
        rust = generate_for(checker)
        exe = cargo_build(path, rust, release, tgt=tgt)
        stem = os.path.splitext(os.path.basename(path))[0]
        if out and tgt.exe_ext and not out.lower().endswith(tgt.exe_ext):
            out += tgt.exe_ext
        out = out or stem + (f"-{tgt.name}" if explicit_target else "") + tgt.exe_ext
        shutil.copy2(exe, out)
        if release == "debug" and tgt.os == "windows":
            # Windows keeps debug information in a .pdb file: put it next to the program, under
            # the name the program records, where Visual Studio and cdb look for it
            pdb = os.path.splitext(exe)[0] + ".pdb"
            if os.path.isfile(pdb):
                shutil.copy2(pdb, os.path.join(os.path.dirname(os.path.abspath(out)), os.path.basename(pdb)))
        print(f"built {out}" + (f" for {tgt.name} ({tgt.triple})" if explicit_target else ""))
        return 0
    print(f"nova: unknown command '{cmd}'\n\n{USAGE}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())

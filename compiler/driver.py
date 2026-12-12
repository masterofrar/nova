"""The `nova` command: check, build and run Nova programs."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

from .diagnostics import NovaError, NovaErrors, format_error, register_source, Loc
from .parser import parse
from .checker import Checker
from .codegen import generate

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNTIME = os.path.join(ROOT, "runtime")
BUILD_ROOT = os.environ.get("NOVA_BUILD_DIR", os.path.join(os.path.expanduser("~"), ".cache", "nova"))
VERSION = "0.4.0"

USAGE = """Nova {v} - a simple, safe systems language

usage:
  nova run <file.nv> [args...]     compile and run
  nova build <file.nv> [-o out] [--release]
                                   compile to a native executable
  nova build <file.nv> --lib [--release]
                                   compile the @export functions into a C library
                                   (shared + static) and write a C header <name>.h
  nova test <file.nv> [filter...]  run the @Test functions (only those whose name contains a filter)
  nova bench <file.nv> [filter...] time the @Bench functions (release build)
  nova check <file.nv> [--json] [--stdin]
                                   check for errors without building (--json: for editors)
  nova emit-rust <file.nv>         print the generated Rust (for compiler debugging)
  nova version
""".format(v=VERSION)


def fail(errors):
    for e in errors:
        print(format_error(e), file=sys.stderr)
        print(file=sys.stderr)
    n = len(errors)
    print(f"nova: {n} error{'s' if n != 1 else ''}", file=sys.stderr)
    sys.exit(1)


def front_end(path, lib=False, mode=None):
    try:
        with open(path, encoding="utf-8") as f:
            src = f.read()
    except OSError as ex:
        print(f"nova: can't read {path}: {ex.strerror}", file=sys.stderr)
        sys.exit(1)
    name = os.path.basename(path)
    register_source(name, src)
    try:
        prog = parse(src, name)
        checker = Checker(prog)
        checker.lib_mode = lib
        checker.run_mode = mode
        checker.run()
    except NovaErrors as es:
        fail(sorted(es.errors, key=lambda e: (e.loc.line, e.loc.col) if e.loc else (0, 0)))
    except NovaError as e:
        fail([e])
    return checker, src


def diagnose(src, name, want_symbols=False):
    """Check source text; return diagnostics (and symbols) as dicts, for editors."""
    from .symbols import collect, outline
    register_source(name, src)
    checker = None
    errs = []
    try:
        prog = parse(src, name)
        checker = Checker(prog)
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
    out = []
    for e in errs:
        out.append({
            "line": e.loc.line if e.loc else 1,
            "col": e.loc.col if e.loc else 1,
            "message": e.message,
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

[profile.release]
opt-level = 3
overflow-checks = true
"""
    tp = os.path.join(d, "Cargo.toml")
    if not os.path.exists(tp) or open(tp).read() != toml:
        with open(tp, "w") as f:
            f.write(toml)
    mp = os.path.join(d, "src", "lib.rs" if lib else "main.rs")
    if not os.path.exists(mp) or open(mp).read() != rust:
        with open(mp, "w") as f:
            f.write(rust)
    return d, pkg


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
    (r"cannot move out of", "this value is borrowed and can't be moved out",
     "make an owned copy with `.copy()`"),
    (r"cannot borrow `(\*?\w+)` as mutable more than once", "'{0}' is already lent as `mut ref`", None),
    (r"cannot borrow .* as mutable because it is also borrowed as immutable",
     "a value can't be changed while it is lent out", None),
    (r"cannot assign to .* because it is borrowed", "a value can't be changed while it is lent out", None),
    (r"does not live long enough", "a borrowed value doesn't live long enough", None),
]


def friendly(msg):
    for pat, text, hint in FRIENDLY:
        m = re.search(pat, msg)
        if m:
            g = m.groups()
            return text.format(*g), (hint.format(*g) if hint else None)
    return msg, None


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


def cargo_build(path, rust, release=False, quiet=True, lib=False):
    cargo = find_cargo()
    d, pkg = write_crate(path, rust, release, lib)
    target = os.path.join(BUILD_ROOT, "target")
    cmd = [cargo, "build", "--offline", "--message-format=json", "--manifest-path", os.path.join(d, "Cargo.toml")]
    if release:
        cmd.append("--release")
    env = dict(os.environ, CARGO_TARGET_DIR=target)
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if p.returncode != 0:
        if "sqlite" in CRATE_FEATURES and re.search(r"cannot find -lsqlite3|unable to find library -lsqlite3|library not found for -lsqlite3|"
                                                 r"sqlite3\.lib|cannot open input file .?sqlite3", p.stdout + p.stderr):
            print("error: this program uses SQLite, but the SQLite library (libsqlite3) isn't installed\n"
                  "hint: Linux: `sudo apt install libsqlite3-dev` (or your distro's sqlite-devel); "
                  "macOS: it's built in (or `brew install sqlite`); Windows: put sqlite3.lib on the library path",
                  file=sys.stderr)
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
            if text == m["message"]:
                err.notes.append((None, "this error comes from the Rust backend, which means the Nova compiler "
                                        "missed it; please report it (run with NOVA_DEBUG=1 for details)"))
            if os.environ.get("NOVA_DEBUG"):
                err.notes.append((None, "rustc: " + m.get("rendered", "")))
            errors.append(err)
        if not errors:
            sys.stderr.write(p.stderr)
            print("nova: the Rust build failed (see above)", file=sys.stderr)
            sys.exit(1)
        fail(errors)
    outdir = os.path.join(target, "release" if release else "debug")
    if lib:
        return outdir, pkg
    exe = os.path.join(outdir, pkg + (".exe" if os.name == "nt" else ""))
    return exe


def generate_for(checker):
    """Generate Rust and remember which optional runtime features (cargo features) it needs."""
    CRATE_FEATURES.clear()
    CRATE_FEATURES.update(getattr(checker, "used_features", set()))
    return generate(checker)


def checker_fname(f):
    from .codegen import rid
    return getattr(f, "rust_name", None) or rid(f.name)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0
    cmd = argv.pop(0)
    if cmd in ("version", "--version"):
        print(f"nova {VERSION}")
        return 0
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
                result = diagnose(src, os.path.basename(path), want)
            except Exception as ex:   # never crash the editor
                d = [{"line": 1, "col": 1, "message": f"internal compiler error: {ex}", "hint": None,
                      "notes": [], "severity": "error"}]
                result = {"diagnostics": d, "symbols": [], "outline": []} if want else d
            print(json.dumps(result))
            return 0
        front_end(path)
        print("ok: no errors")
        return 0
    if cmd == "emit-rust":
        checker, _ = front_end(path)
        print(generate(checker))
        return 0
    if cmd == "run":
        checker, _ = front_end(path)
        rust = generate_for(checker)
        exe = cargo_build(path, rust, release="--release" in argv)
        args = [a for a in argv if a != "--release"]
        p = subprocess.run([exe] + args)
        return p.returncode
    if cmd in ("test", "bench"):
        checker, _ = front_end(path, mode=cmd)
        rust = generate_for(checker)
        runner = "run_tests" if cmd == "test" else "run_benches"
        entries = ", ".join(f'("{f.name}", {checker_fname(f)} as fn())' for f in checker.tests)
        rust += ("\nfn main() {\n    nova_rt::install_panic_hook();\n    __nova_init();\n"
                 f'    std::process::exit(nova_rt::{runner}("{os.path.basename(path)}", &[{entries}]));\n}}\n')
        exe = cargo_build(path, rust, release=(cmd == "bench" or "--release" in argv))
        p = subprocess.run([exe] + [a for a in argv if a != "--release"])
        return p.returncode
    if cmd == "build" and "--lib" in argv:
        release = "--release" in argv
        checker, _ = front_end(path, lib=True)
        rust = generate_for(checker)
        outdir, pkg = cargo_build(path, rust, release, lib=True)
        stem = re.sub(r"[^A-Za-z0-9_]", "_", os.path.splitext(os.path.basename(path))[0]).lower()
        made = []
        for fn in os.listdir(outdir):
            base, ext = os.path.splitext(fn)
            if base in (pkg, "lib" + pkg) or fn in (pkg + ".dll.lib",):
                if ext in (".so", ".dylib", ".dll", ".a", ".lib") or fn.endswith(".dll.lib"):
                    new = fn.replace(pkg, stem)
                    shutil.copy2(os.path.join(outdir, fn), new)
                    made.append(new)
        from .cheader import c_header
        with open(stem + ".h", "w", encoding="utf-8") as f:
            f.write(c_header(checker, stem))
        made.append(stem + ".h")
        print("built " + ", ".join(sorted(made)))
        return 0
    if cmd == "build":
        release = "--release" in argv
        out = None
        if "-o" in argv:
            i = argv.index("-o")
            out = argv[i + 1]
        checker, _ = front_end(path)
        rust = generate_for(checker)
        exe = cargo_build(path, rust, release)
        out = out or os.path.splitext(os.path.basename(path))[0] + (".exe" if os.name == "nt" else "")
        shutil.copy2(exe, out)
        print(f"built {out}")
        return 0
    print(f"nova: unknown command '{cmd}'\n\n{USAGE}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())

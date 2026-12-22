"""Debugging test: builds tests/debug with `nova build -g` and drives gdb or lldb over it.

Checks that breakpoints set on .nv lines are hit, that the call stack names the .nv files
and lines, and that Nova values print as Nova values. Skips (exit 0, prints "skip") when no
debugger is installed. Run by tests/run_tests.py.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NOVA = os.path.join(ROOT, "nova")
HELPERS = os.path.join(ROOT, "tools", "debug")
SRC = os.path.join(HERE, "debug")

checks = []


def expect(what, cond, detail=""):
    checks.append(cond)
    print(("  ok    " if cond else "  FAIL  ") + what + ("" if cond else "\n" + detail))


def main():
    gdb, lldb = shutil.which("gdb"), shutil.which("lldb")
    cdb = None
    if sys.platform == "darwin":
        gdb = None                     # gdb on macOS needs code signing; lldb is the debugger there
    if os.name == "nt":
        gdb = lldb = None              # Windows programs carry PDB debug information: use cdb
        kits = os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Windows Kits", "10", "Debuggers")
        arch = "arm64" if "ARM" in os.environ.get("PROCESSOR_ARCHITECTURE", "").upper() else "x64"
        cand = shutil.which("cdb") or os.path.join(kits, arch, "cdb.exe")
        cdb = cand if os.path.isfile(cand) else None
    if cdb:
        return windows(cdb)
    if not gdb and not lldb:
        print("skip: no gdb or lldb on this machine")
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        exe = os.path.join(tmp, "prog" + (".exe" if os.name == "nt" else ""))
        p = subprocess.run([sys.executable, NOVA, "build", "-g", os.path.join(SRC, "main.nv"), "-o", exe],
                           capture_output=True, text=True)
        if p.returncode != 0:
            print(p.stdout + p.stderr)
            expect("debug build", False)
            return 1
        if gdb:
            cmd = [gdb, "-q", "-batch", "-nx", "-ex", f"source {os.path.join(HELPERS, 'nova_gdb.py')}",
                   "-ex", "break shapes.nv:5", "-ex", "run", "-ex", "next", "-ex", "bt", "-ex", "print a",
                   "-ex", "up", "-ex", "print name", "-ex", "print sizes", "-ex", "print tags",
                   "-ex", "continue", exe]
        else:
            cmd = [lldb, "-b", "-o", f"command script import {os.path.join(HELPERS, 'nova_lldb.py')}",
                   "-o", "breakpoint set -f shapes.nv -l 5", "-o", "run", "-o", "next", "-o", "bt", "-o", "frame variable a",
                   "-o", "up", "-o", "frame variable name sizes tags", "-o", "continue", exe]
        env = dict(os.environ)
        try:
            root = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True).stdout.strip()
            env["NOVA_RUST_ETC"] = os.path.join(root, "lib", "rustlib", "etc")
        except OSError:
            pass
        for var in ("PYTHONHOME", "PYTHONPATH"):     # the debugger's Python is not this Python
            env.pop(var, None)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env)
        out = p.stdout + p.stderr
        which = "gdb" if gdb else "lldb"
        print(f"  ({which})")
        expect("breakpoint on a .nv line is hit", re.search(r"shapes\.nv:5", out) is not None, out[-3000:])
        expect("`next` steps to the next Nova line", re.search(r"shapes\.nv:6|^6\s+return a", out, re.M) is not None, out[-3000:])
        expect("the call stack names main.nv and its line", re.search(r"main\.nv:8", out) is not None, out[-3000:])
        expect("a local Int prints", re.search(r"\ba = 10\b|\$\d+ = 10\b", out) is not None, out[-3000:])
        expect("a String prints as text", '"Nova"' in out, out[-3000:])
        expect("a Map prints its entries", re.search(r'\["small"\] = 1', out) is not None, out[-3000:])
        expect("a List prints its items", re.search(r"\{3, 4\}|\[0\] = 3", out) is not None, out[-3000:])
        expect("the program finishes", "Nova {small=1, large=9} [3, 4] 13" in out or "exited normally" in out
               or "exited with status = 0" in out, out[-3000:])
    return 0 if all(checks) else 1


def windows(cdb):
    """Visual Studio's debugger engine (cdb): checks the PDB names the .nv files and lines."""
    with tempfile.TemporaryDirectory() as tmp:
        exe = os.path.join(tmp, "prog.exe")
        p = subprocess.run([sys.executable, NOVA, "build", "-g", os.path.join(SRC, "main.nv"), "-o", exe],
                           capture_output=True, text=True)
        if p.returncode != 0:
            print(p.stdout + p.stderr)
            expect("debug build", False)
            return 1
        # a function breakpoint (a source-line one can match two addresses, which cdb refuses),
        # then two source-line steps (l+t) so `a` has its value
        script = (".symopt+0x40; .lines -e; l+t; ld *; bp nv_main!nv_main::Box::area; g; p; p; k; dv; q")
        p = subprocess.run([cdb, "-y", tmp, "-c", script, exe], capture_output=True, text=True, timeout=300)
        out = p.stdout + p.stderr
        print("  (cdb)")
        expect("a breakpoint stops in shapes.nv", re.search(r"shapes\.nv @ [4-6]\b", out) is not None, out[-3000:])
        expect("the call stack names main.nv and its line", re.search(r"main\.nv @ 8", out) is not None, out[-3000:])
        expect("a local Int prints", re.search(r"\ba = 0n10\b|\ba = 10\b", out) is not None, out[-3000:])
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())

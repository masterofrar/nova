#!/usr/bin/env python3
"""Compare Nova with C and Rust on the same five programs.

    python benchmarks/run.py

Builds each program with gcc -O2 (if gcc is installed), rustc -C opt-level=3 and nova build --release,
checks that all three print the same result, and prints the best of 3 run times in seconds.
"""
import os, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
NOVA = os.path.join(HERE, "..", "nova")
PROGRAMS = ["fib", "sieve", "mandel", "objects", "words"]
EXE = ".exe" if os.name == "nt" else ""


def build(out):
    made = {}
    gcc = shutil.which("gcc")
    for b in PROGRAMS:
        made[b] = {}
        if gcc:
            exe = os.path.join(out, "c_" + b + EXE)
            subprocess.run([gcc, "-O2", "-o", exe, os.path.join(HERE, b + ".c"), "-lm"], check=True)
            made[b]["C"] = exe
        exe = os.path.join(out, "rs_" + b + EXE)
        subprocess.run(["rustc", "-C", "opt-level=3", "-o", exe, os.path.join(HERE, b + ".rs")], check=True)
        made[b]["Rust"] = exe
        exe = os.path.join(out, "nova_" + b + EXE)
        subprocess.run([sys.executable, NOVA, "build", os.path.join(HERE, b + ".nv"), "--release", "-o", exe],
                       check=True, stdout=subprocess.DEVNULL)
        made[b]["Nova"] = exe
    return made


def best(exe):
    times = []
    for _ in range(3):
        start = time.perf_counter()
        subprocess.run([exe], stdout=subprocess.DEVNULL, check=True)
        times.append(time.perf_counter() - start)
    return min(times)


def main():
    with tempfile.TemporaryDirectory() as out:
        made = build(out)
        langs = list(made[PROGRAMS[0]])
        print("%-9s" % "" + "".join("%9s" % l for l in langs))
        for b in PROGRAMS:
            outputs = {subprocess.run([e], capture_output=True, text=True).stdout for e in made[b].values()}
            if len(outputs) != 1:
                print(f"{b}: the programs print different results: {outputs}")
                return 1
            print("%-9s" % b + "".join("%8.3fs" % best(made[b][l]) for l in langs))
    return 0


if __name__ == "__main__":
    sys.exit(main())

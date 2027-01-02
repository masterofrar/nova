"""Run a program on the connected Android phone or emulator: copy it there with adb, start it in its
folder, pass its input, output and exit code through, and delete it.

    python -I adbrun.py <adb> <program> [args...]

A command of its own, because `targets.runner_for` gives the command to put in front of a program.
(-I keeps this folder off Python's module path: it has modules named like the standard library's.)
"""
import os
import shlex
import subprocess
import sys

FOLDER = "/data/local/tmp/nova"


def main():
    adb, exe, *args = sys.argv[1:]
    prog = f"{FOLDER}/{os.path.basename(exe)}-{os.getpid()}"
    try:
        p = subprocess.run([adb, "push", exe, prog], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT)
        if p.returncode != 0:
            print("error: can't copy the program to the phone\n" + p.stdout.decode(errors="replace"), file=sys.stderr)
            return 1
        # adb joins its arguments into one line for the phone's shell
        start = shlex.join([prog] + args)
        return subprocess.run([adb, "shell", f"chmod 755 {shlex.quote(prog)} && cd {FOLDER} && exec {start}"]).returncode
    except KeyboardInterrupt:
        return 130
    finally:
        subprocess.run([adb, "shell", f"rm -f {shlex.quote(prog)}"], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    sys.exit(main())

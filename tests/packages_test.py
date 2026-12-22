#!/usr/bin/env python3
"""The package manager, end to end, with local git repositories (no network needed).
Run by tests/run_tests.py when git is installed."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
NOVA = os.path.join(os.path.dirname(HERE), "nova")
fails = []


def nova(args, cwd, env):
    return subprocess.run([sys.executable, NOVA] + args, cwd=cwd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env)


def git(args, cwd):
    subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "init.defaultBranch=main"]
                   + args, cwd=cwd, check=True, capture_output=True)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def expect(what, cond, detail=""):
    print(("  ok    " if cond else "  FAIL  ") + what)
    if not cond:
        fails.append(what)
        if detail:
            print("\n".join("        " + l for l in detail.splitlines()[-25:]))


def url(p):
    return "file://" + ("" if p.startswith("/") else "/") + p.replace("\\", "/")


def main():
    tmp = tempfile.mkdtemp(prefix="nova-pkgtest-")
    env = dict(os.environ, NOVA_BUILD_DIR=os.environ.get("NOVA_BUILD_DIR", os.path.join(os.path.expanduser("~"), ".cache", "nova")))
    try:
        # textkit: versions 1.0.0, 1.1.0 and 2.0.0
        tk = os.path.join(tmp, "textkit")
        write(os.path.join(tk, "nova.toml"), '[package]\nname = "textkit"\nversion = "1.0.0"\n')
        write(os.path.join(tk, "util", "case.nv"), "fun upper(text: String): String = text.uppercase()\n")
        write(os.path.join(tk, "lib.nv"), 'import util.case.*\n\nfun shout(text: String): String = upper(text) + "!"\n\n'
                                          'fun version(): String = "1.0.0"\n')
        git(["init", "-q"], tk)
        git(["add", "-A"], tk)
        git(["commit", "-qm", "1.0"], tk)
        git(["tag", "v1.0.0"], tk)
        write(os.path.join(tk, "lib.nv"), 'import util.case.*\n\nfun shout(text: String): String = upper(text) + "!"\n\n'
                                          'fun version(): String = "1.1.0"\n')
        git(["commit", "-qam", "1.1"], tk)
        git(["tag", "-a", "v1.1.0", "-m", "1.1"], tk)          # an annotated tag
        write(os.path.join(tk, "lib.nv"), 'fun shout(text: String): String = text + "!!"\n\nfun version(): String = "2.0.0"\n')
        git(["commit", "-qam", "2.0"], tk)
        git(["tag", "v2.0.0"], tk)
        # fmtkit 0.1.0 depends on textkit 2.x
        fk = os.path.join(tmp, "fmtkit")
        write(os.path.join(fk, "nova.toml"), '[package]\nname = "fmtkit"\nversion = "0.1.0"\n\n[dependencies]\n'
                                             f'textkit = {{ git = "{url(tk)}", version = "2.0" }}\n')
        write(os.path.join(fk, "lib.nv"), 'import textkit.*\n\nfun banner(text: String): String = "[" + shout(text) + " v" + version() + "]"\n')
        git(["init", "-q"], fk)
        git(["add", "-A"], fk)
        git(["commit", "-qm", "0.1"], fk)
        git(["tag", "v0.1.0"], fk)
        # a local helper package
        write(os.path.join(tmp, "helpers", "nova.toml"), '[package]\nname = "helpers"\nversion = "0.1.0"\n')
        write(os.path.join(tmp, "helpers", "lib.nv"), "fun twice(n: Int): Int = n * 2\n")

        r = nova(["new", "app"], tmp, env)
        app = os.path.join(tmp, "app")
        r = nova(["add", url(tk) + "@1.0"], app, env)
        expect("nova add picks the newest compatible version (1.0 -> 1.1.0)", r.returncode == 0 and "textkit 1.1.0" in r.stdout,
               r.stdout + r.stderr)
        write(os.path.join(app, "main.nv"), 'import textkit.*\nimport textkit.util.case.upper\n\nfun main() {\n'
                                            '    println(shout("hi") + " " + version() + " " + upper("x"))\n}\n')
        r = nova(["run"], app, env)
        expect("a program uses the package (and a module inside it)", r.stdout == "HI! 1.1.0 X\n", r.stdout + r.stderr)

        r = nova(["add", url(fk)], app, env)
        expect("a package with its own package (textkit 2.x next to the app's 1.x)", r.returncode == 0, r.stdout + r.stderr)
        write(os.path.join(app, "main.nv"), 'import textkit.*\nimport fmtkit.banner\n\nfun main() {\n'
                                            '    println(shout("hi") + " " + version())\n    println(banner("ok"))\n}\n')
        r = nova(["run"], app, env)
        expect("two major versions of one package in one program", r.stdout == "HI! 1.1.0\n[ok!! v2.0.0]\n", r.stdout + r.stderr)

        r = nova(["add", os.path.join(tmp, "helpers"), "--path"], app, env)
        write(os.path.join(app, "main.nv"), 'import helpers.twice\n\nfun main() { println(twice(21)) }\n')
        r = nova(["run"], app, env)
        expect("a local folder as a package", r.stdout == "42\n", r.stdout + r.stderr)

        r = nova(["deps"], app, env)
        expect("nova deps lists the tree", "textkit 1.1.0" in r.stdout and "fmtkit 0.1.0" in r.stdout
               and "textkit 2.0.0" in r.stdout and "helpers" in r.stdout, r.stdout + r.stderr)

        # offline: the source disappears; nova.lock and the cache still build the program
        shutil.move(tk, tk + "-gone")
        shutil.move(fk, fk + "-gone")
        write(os.path.join(app, "main.nv"), 'import textkit.*\n\nfun main() { println(version()) }\n')
        r = nova(["run"], app, env)
        expect("nova.lock + the cache work offline", r.stdout == "1.1.0\n", r.stdout + r.stderr)
        shutil.move(tk + "-gone", tk)
        shutil.move(fk + "-gone", fk)

        # update to a new major version by editing the requirement
        manifest = os.path.join(app, "nova.toml")
        text = open(manifest, encoding="utf-8").read().replace('version = "1.0"', 'version = "2.0"')
        write(manifest, text)
        r = nova(["update", "textkit"], app, env)
        r2 = nova(["run"], app, env)
        expect("nova update moves to the newest allowed version", r.returncode == 0 and "1.1.0: no longer used" in r.stdout
               and r2.stdout == "2.0.0\n",
               r.stdout + r.stderr + r2.stdout + r2.stderr)

        r = nova(["remove", "fmtkit"], app, env)
        expect("nova remove", r.returncode == 0 and "fmtkit" not in open(manifest).read(), r.stdout + r.stderr)

        r = nova(["add", url(tk) + "@3"], app, env)
        expect("a version that doesn't exist is reported", r.returncode != 0 and "no version" in r.stderr, r.stdout + r.stderr)
        write(os.path.join(app, "main.nv"), 'import nothere.*\n\nfun main() {}\n')
        r = nova(["check"], app, env)
        expect("an import of an unknown package says how to add one", r.returncode != 0 and "nova add" in r.stderr,
               r.stdout + r.stderr)

        # the package index: search, add by name, publish
        index = os.path.join(tmp, "index.json")
        write(index, json.dumps({"packages": [
            {"name": "textkit", "git": url(tk), "description": "Shouting and other text tools", "tags": ["text"]},
            {"name": "mathkit", "git": "github.com/nobody/mathkit", "description": "Numbers", "tags": []}]}))
        ienv = dict(env, NOVA_INDEX_URL=index)
        r = nova(["search", "shout"], app, ienv)
        expect("nova search finds a package", r.returncode == 0 and "textkit" in r.stdout and "mathkit" not in r.stdout,
               r.stdout + r.stderr)
        r = nova(["remove", "textkit"], app, ienv)
        write(os.path.join(app, "main.nv"), 'import textkit.shout\n\nfun main() {\n    println(shout("named"))\n}\n')
        r = nova(["add", "textkit@1"], app, ienv)
        r2 = nova(["run"], app, ienv)
        expect("nova add <name> uses the index", r.returncode == 0 and r2.stdout.strip() == "NAMED!",
               r.stdout + r.stderr + r2.stdout + r2.stderr)
        r = nova(["add", "textkt"], app, ienv)
        expect("an unknown name suggests close ones", r.returncode != 0 and "textkit" in r.stderr, r.stdout + r.stderr)
        # publish: textkit's nova.toml has no description yet
        r = nova(["publish"], tk, ienv)
        expect("nova publish lists what's missing", r.returncode != 0 and "description" in r.stdout, r.stdout + r.stderr)
        write(os.path.join(tk, "nova.toml"), '[package]\nname = "textkit"\nversion = "2.1.0"\n'
                                             'description = "Shouting and other text tools"\n')
        git(["commit", "-qam", "2.1"], tk)
        git(["tag", "v2.1.0"], tk)
        git(["remote", "add", "origin", url(tk)], tk)
        r = nova(["publish"], tk, ienv)
        expect("nova publish prints the index entry", r.returncode == 0 and '"name": "textkit"' in r.stdout,
               r.stdout + r.stderr)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())

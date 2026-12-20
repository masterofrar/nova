"""Nova projects: `nova new`, and finding the project a command runs in.

A project is a folder with a `nova.toml`:

    [package]
    name = "hello"
    version = "0.1.0"
    main = "main.nv"          # the program's entry file (a library has none)

    [dependencies]
    json = { git = "github.com/someone/nova-json", version = "1.2.0" }

Inside a project, `nova run`, `nova build`, `nova test` and `nova check` need no file name.
"""
import os
import re

from .diagnostics import NovaError

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")


# ---------------------------------------------------------------- a small TOML reader
# nova.toml only needs tables, strings, numbers, booleans, arrays and inline tables.

def _parse_value(text, where):
    text = text.strip()
    v, rest = _value(text, 0, where)
    rest_text = text[rest:].strip()
    if rest_text and not rest_text.startswith("#"):
        raise NovaError(f"{where}: unexpected text after the value: {rest_text!r}")
    return v


def _value(s, i, where):
    while i < len(s) and s[i] in " \t":
        i += 1
    if i >= len(s):
        raise NovaError(f"{where}: a value is missing")
    c = s[i]
    if c in "\"'":
        q = c
        j = i + 1
        out = []
        while j < len(s) and s[j] != q:
            if q == '"' and s[j] == "\\" and j + 1 < len(s):
                out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(s[j + 1], s[j + 1]))
                j += 2
                continue
            out.append(s[j])
            j += 1
        if j >= len(s):
            raise NovaError(f"{where}: a string is not closed")
        return "".join(out), j + 1
    if c == "[":
        items = []
        j = i + 1
        while True:
            while j < len(s) and s[j] in " \t,":
                j += 1
            if j < len(s) and s[j] == "]":
                return items, j + 1
            v, j = _value(s, j, where)
            items.append(v)
    if c == "{":
        table = {}
        j = i + 1
        while True:
            while j < len(s) and s[j] in " \t,":
                j += 1
            if j < len(s) and s[j] == "}":
                return table, j + 1
            m = re.match(r"([A-Za-z0-9_\-]+|\"[^\"]*\")\s*=", s[j:])
            if not m:
                raise NovaError(f"{where}: expected key = value inside {{ }}")
            key = m.group(1).strip('"')
            v, j = _value(s, j + m.end(), where)
            table[key] = v
    m = re.match(r"true|false|[+-]?\d+(\.\d+)?", s[i:])
    if not m:
        raise NovaError(f"{where}: can't read the value {s[i:]!r}")
    t = m.group(0)
    v = True if t == "true" else False if t == "false" else (float(t) if "." in t else int(t))
    return v, i + m.end()


def read_toml(path):
    data = {}
    table = data
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            where = f"{os.path.basename(path)}:{n}"
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("["):
                m = re.match(r"\[\s*([A-Za-z0-9_.\-]+)\s*\]\s*(#.*)?$", s)
                if not m:
                    raise NovaError(f"{where}: bad table header {s!r}")
                table = data
                for part in m.group(1).split("."):
                    table = table.setdefault(part, {})
                continue
            m = re.match(r"([A-Za-z0-9_\-]+|\"[^\"]*\")\s*=\s*(.*)$", s)
            if not m:
                raise NovaError(f"{where}: expected key = value, found {s!r}")
            table[m.group(1).strip('"')] = _parse_value(m.group(2), where)
    return data


def toml_string(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


# ---------------------------------------------------------------- projects

class Project:
    def __init__(self, root):
        self.root = root
        self.manifest = os.path.join(root, "nova.toml")
        self.data = read_toml(self.manifest)
        pkg = self.data.get("package", {})
        self.name = pkg.get("name") or os.path.basename(root)
        self.version = str(pkg.get("version", "0.1.0"))
        self.main = pkg.get("main")
        self.dependencies = self.data.get("dependencies", {})

    def main_file(self):
        if not self.main:
            return None
        p = os.path.join(self.root, self.main)
        if not os.path.isfile(p):
            raise NovaError(f"nova.toml says main = {self.main!r}, but there is no such file")
        return p

    def source_files(self):
        """Every .nv file of the project (not its downloaded packages)."""
        out = []
        for d, subdirs, files in os.walk(self.root):
            subdirs[:] = sorted(s for s in subdirs if not s.startswith(".") and s not in ("build", "target"))
            out += [os.path.join(d, f) for f in sorted(files) if f.endswith(".nv")]
        return out

    def test_files(self):
        return [f for f in self.source_files() if f.endswith("_test.nv")]


def find_project(start=None):
    d = os.path.abspath(start or os.getcwd())
    while True:
        if os.path.isfile(os.path.join(d, "nova.toml")):
            return Project(d)
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


# ---------------------------------------------------------------- nova new

APP_MAIN = """\
import greet.greeting

fun main() {
    val args = Os.args()
    val who = if (args.isEmpty()) "world" else args[0]
    println(greeting(who))
}
"""

APP_GREET = """\
// A module: other files use it with `import greet.greeting`.

fun greeting(name: String): String = "Hello, $name!"
"""

APP_TEST = """\
import greet.greeting

@Test
fun greetsByName() {
    assertEq(greeting("Nova"), "Hello, Nova!")
}
"""

LIB_MAIN = """\
// The library's public API. Programs that depend on this package use it with
// `import {name}.*` (or `import {name}.greeting`).

fun greeting(name: String): String = "Hello, $name!"

fun shout(text: String): String = text.uppercase() + "!"
"""

LIB_TEST = """\
import lib.*

@Test
fun greets() {
    assertEq(greeting("Nova"), "Hello, Nova!")
}

@Test
fun shouts() {
    assertEq(shout("hey"), "HEY!")
}
"""

GITIGNORE = """\
# build output and downloaded packages
/build/
/.nova/
"""


def new_project(name, lib=False, parent=None):
    """Create the folder `name` with a starter project; returns its path."""
    if not NAME_RE.match(name):
        raise NovaError(f"'{name}' can't be a project name: use letters, digits, - and _, starting with a letter")
    root = os.path.abspath(os.path.join(parent or os.getcwd(), name))
    if os.path.exists(root) and os.listdir(root):
        raise NovaError(f"the folder '{name}' already exists and isn't empty")
    os.makedirs(root, exist_ok=True)
    pkg = re.sub(r"[^A-Za-z0-9_]", "_", name)
    manifest = ["[package]", f"name = {toml_string(name)}", 'version = "0.1.0"']
    if not lib:
        manifest.append('main = "main.nv"')
    manifest += ["", "[dependencies]",
                 "# add packages with:  nova add github.com/someone/package", ""]
    files = {"nova.toml": "\n".join(manifest), ".gitignore": GITIGNORE}
    if lib:
        files["lib.nv"] = LIB_MAIN.replace("{name}", pkg)
        files["lib_test.nv"] = LIB_TEST
        readme_run = "nova test          # run the tests in *_test.nv"
    else:
        files["main.nv"] = APP_MAIN
        files["greet.nv"] = APP_GREET
        files["greet_test.nv"] = APP_TEST
        readme_run = ("nova run           # build and run main.nv\n"
                      "nova run Alice     # arguments go to the program\n"
                      "nova test          # run the tests in *_test.nv\n"
                      "nova build --release")
    files["README.md"] = (f"# {name}\n\nA Nova {'library' if lib else 'program'}.\n\n```\n{readme_run}\n"
                          "nova fmt           # format every .nv file\n```\n")
    for rel, text in files.items():
        with open(os.path.join(root, rel), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    return root

"""The package index: a list of Nova packages that `nova search` searches and `nova add <name>`
resolves, so a package can be added by its short name.

The index is one JSON file, packages/index.json in Nova's repository. Anyone can add a package
by sending a pull request that adds an entry; `nova publish` checks a package and prints its
entry. Packages are still fetched from their own git repositories: the index only maps names to
those repositories. NOVA_INDEX_URL points Nova at another index (a URL or a local file).
"""
import json
import os
import re
import time
import urllib.request

from .diagnostics import NovaError

DEFAULT_URL = "https://raw.githubusercontent.com/masterofrar/nova/main/packages/index.json"
CACHE_DIR = os.path.join(os.environ.get("NOVA_BUILD_DIR", os.path.join(os.path.expanduser("~"), ".cache", "nova")))
FRESH_FOR = 3600            # seconds a downloaded index is used before checking again
NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")


def _url():
    return os.environ.get("NOVA_INDEX_URL", DEFAULT_URL)


def load(refresh=False):
    """The index's packages: a list of {name, git, description, tags}."""
    url = _url()
    cache = os.path.join(CACHE_DIR, "index-" + re.sub(r"\W", "_", url)[-60:] + ".json")
    if os.path.exists(url):                                   # a local file
        with open(url, encoding="utf-8") as f:
            return _check(json.load(f))
    if not refresh and os.path.exists(cache) and time.time() - os.path.getmtime(cache) < FRESH_FOR:
        with open(cache, encoding="utf-8") as f:
            return _check(json.load(f))
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            data = json.loads(r.read().decode("utf-8"))
        os.makedirs(CACHE_DIR, exist_ok=True)
        with open(cache, "w", encoding="utf-8") as f:
            json.dump(data, f)
        return _check(data)
    except (OSError, ValueError) as ex:
        if os.path.exists(cache):                             # offline: the last copy will do
            with open(cache, encoding="utf-8") as f:
                return _check(json.load(f))
        raise NovaError(f"can't download the package index ({ex})",
                        hint="add the package by its address instead: nova add github.com/user/repo")


def _check(data):
    pkgs = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(pkgs, list):
        raise NovaError("the package index is damaged")
    return [p for p in pkgs if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("git"), str)]


def lookup(name):
    """The git address for a package name, or None."""
    for p in load():
        if p["name"] == name:
            return p["git"]
    return None


def search(words):
    words = [w.lower() for w in words]
    found = []
    for p in load():
        text = " ".join([p["name"], p.get("description", ""), " ".join(p.get("tags", []))]).lower()
        score = sum(3 if w == p["name"] else 1 for w in words if w in text)
        if score and all(w in text for w in words):
            found.append((-score, p["name"], p))
    return [p for _, _, p in sorted(found)]


def cmd_search(argv):
    if not argv:
        raise NovaError("usage: nova search <words>")
    hits = search(argv)
    if not hits:
        print(f"no packages match {' '.join(argv)}")
        return 1
    width = max(len(p["name"]) for p in hits)
    for p in hits:
        print(f"{p['name'].ljust(width)}  {p.get('description', '')}")
        print(f"{' ' * width}  {p['git']}")
    print(f"\nadd one with: nova add {hits[0]['name']}")
    return 0


def cmd_publish(argv):
    """Check that the project is ready to share, and print its index entry."""
    import subprocess
    from .project import find_project
    proj = find_project()
    if proj is None:
        raise NovaError("run nova publish inside a project (a folder with nova.toml)")
    problems = []
    data = proj.data if hasattr(proj, "data") else {}
    pkg = data.get("package", {}) if isinstance(data, dict) else {}
    name, version = proj.name, proj.version
    desc = pkg.get("description", "")
    if not NAME_RE.match(name or ""):
        problems.append(f"the name '{name}' must be lowercase letters, digits and _ (up to 40), starting with a letter")
    if not desc:
        problems.append('nova.toml needs a description:  description = "what it does, in one line"')
    if proj.main:
        problems.append("this is a program (nova.toml has main = ...); packages are libraries (lib.nv)")
    if not os.path.isfile(os.path.join(proj.root, "lib.nv")):
        problems.append("a package needs a lib.nv with the code others import")

    def git(*args):
        r = subprocess.run(["git", *args], cwd=proj.root, capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else None
    remote = git("remote", "get-url", "origin")
    if not remote:
        problems.append("the project isn't a git repository with a remote (git remote add origin <url>)")
    tags = (git("tag", "--list") or "").split()
    if version and not ({version, "v" + version} & set(tags)):
        problems.append(f"no git tag for version {version}: git tag v{version} && git push --tags")
    if git("status", "--porcelain"):
        problems.append("there are uncommitted changes")
    nova = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "nova")
    import sys
    for what in (["check"], ["test"]):
        if what == ["test"] and not proj.test_files():
            continue
        r = subprocess.run([sys.executable, nova, *what], cwd=proj.root, capture_output=True, text=True)
        if r.returncode != 0:
            problems.append(f"nova {what[0]} fails:\n    " + "\n    ".join((r.stdout + r.stderr).strip().splitlines()[-8:]))
    taken = None
    try:
        taken = lookup(name)
    except NovaError:
        pass
    git_addr = _short(remote) if remote else "github.com/you/" + (name or "package")
    if taken and _short(taken) != git_addr:
        problems.append(f"the name '{name}' is already in the index for {taken}; pick another name")
    if problems:
        print("not ready to publish yet:")
        for p in problems:
            print("  - " + p)
        return 1
    tags = pkg.get("tags", [])
    entry = {"name": name, "git": git_addr, "description": desc, "tags": tags if isinstance(tags, list) else []}
    print(f"{name} {version} is ready. To list it in the package index, add this entry to")
    print("packages/index.json in https://github.com/masterofrar/nova and open a pull request:\n")
    print(json.dumps(entry, indent=2))
    print(f"\nOthers can already use it by address:  nova add {git_addr}")
    return 0


def _short(url):
    u = re.sub(r"^(https?://|git@)", "", url.strip())
    u = u.replace(":", "/", 1) if url.startswith("git@") else u
    return re.sub(r"\.git$", "", u).rstrip("/")

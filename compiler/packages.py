"""Packages: Nova libraries fetched with git, the way Go modules work: no registry server.

In nova.toml:

    [dependencies]
    json  = { git = "github.com/someone/nova-json", version = "1.2.0" }   # tag v1.2.0 or 1.2.0
    tools = { git = "https://gitlab.com/team/tools.git", version = "0.3" }
    edge  = { git = "github.com/someone/edge", branch = "main" }
    utils = { path = "../utils" }                                        # a folder on this computer

A version means "this one or a newer compatible one", like Cargo: "1.2.0" accepts 1.2.0 up to,
not including, 2.0.0 ("0.3" accepts 0.3.x). "=1.2.0" means exactly that version.

`nova.lock` records the exact commit of every package (and of their packages), so every build
uses the same code; commit it with your project. Downloads are kept in the cache folder
(~/.cache/nova/packages), shared by all projects.

Code uses a package by the name on the left: `import json.Parser` takes `Parser` from the
package's lib.nv; `import json.util.strings` reads the package's util/strings.nv.
"""
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from .diagnostics import NovaError
from .project import read_toml, find_project, Project

CACHE = os.path.join(os.environ.get("NOVA_BUILD_DIR", os.path.join(os.path.expanduser("~"), ".cache", "nova")),
                     "packages")
LOCK = "nova.lock"
ALLOW_FETCH = True          # editors turn this off: they shouldn't download while you type
VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


# ---------------------------------------------------------------- versions

def parse_version(text):
    m = VERSION_RE.match(text.strip())
    return tuple(int(x) for x in m.groups()) if m else None


def parse_req(text):
    """'1.2.0' / '1.2' / '1' / '=1.2.0' / '*' -> (kind, version tuple)"""
    t = str(text).strip()
    if t in ("", "*", "latest"):
        return ("any", None)
    exact = t.startswith("=")
    t = t.lstrip("=").lstrip("^").lstrip("v")
    parts = t.split(".")
    if not all(p.isdigit() for p in parts) or not 1 <= len(parts) <= 3:
        raise NovaError(f"'{text}' isn't a version: write it like 1.2.0")
    nums = tuple(int(p) for p in parts) + (0,) * (3 - len(parts))
    return ("exact" if exact else "caret", nums, len(parts))


def satisfies(v, req):
    """Cargo's rules: 1.2.3 -> >=1.2.3 <2.0.0; 0.2.3 -> >=0.2.3 <0.3.0; 0.0.3 -> =0.0.3;
    1.2 -> >=1.2.0 <2.0.0; 0.2 -> <0.3.0; 0 -> <1.0.0."""
    if req[0] == "any":
        return True
    if req[0] == "exact":
        return v == req[1]
    lo, parts = req[1], req[2]
    if v < lo:
        return False
    if lo[0] > 0 or parts == 1:
        return v[0] == lo[0]
    if lo[1] > 0 or parts == 2:
        return v[:2] == lo[:2]
    return v == lo


def vstr(v):
    return ".".join(str(x) for x in v)


# ---------------------------------------------------------------- git

def git_url(source):
    s = source.strip()
    if re.match(r"^(https?|ssh|git|file)://", s) or s.startswith("git@") or os.path.isabs(s):
        return s
    s = s[:-4] if s.endswith(".git") else s
    return "https://" + s + ".git"


def _git(args, cwd=None):
    git = shutil.which("git")
    if git is None:
        raise NovaError("packages are downloaded with git, which isn't installed",
                        hint="install git from https://git-scm.com and try again")
    p = subprocess.run([git] + args, cwd=cwd, capture_output=True, text=True,
                       env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
    if p.returncode != 0:
        raise NovaError(f"git {' '.join(args[:2])} failed: {(p.stderr or p.stdout).strip().splitlines()[-1] if (p.stderr or p.stdout).strip() else 'no message'}")
    return p.stdout


def remote_versions(url):
    """{version tuple: (tag, commit)} for the tags that look like versions."""
    out = {}
    for line in _git(["ls-remote", "--tags", url]).splitlines():
        commit, _, ref = line.partition("\t")
        tag = ref.replace("refs/tags/", "")
        peeled = tag.endswith("^{}")
        tag = tag[:-3] if peeled else tag
        v = parse_version(tag)
        if v is None:
            continue
        if peeled or v not in out:          # an annotated tag's ^{} line names the commit itself
            out[v] = (tag, commit)
    return out


def remote_branch(url, branch):
    for line in _git(["ls-remote", "--heads", url, branch]).splitlines():
        commit, _, ref = line.partition("\t")
        if ref == f"refs/heads/{branch}":
            return commit
    raise NovaError(f"{url} has no branch '{branch}'")


def _remove_tree(path):
    def onerror(func, p, _):
        os.chmod(p, stat.S_IWRITE)
        func(p)
    shutil.rmtree(path, onerror=onerror)


def fetch(url, commit, label):
    """The package's files at that commit, in the cache (downloaded once)."""
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", re.sub(r"^\w+://", "", url))[-80:]
    dest = os.path.join(CACHE, safe, commit[:16])
    if os.path.isfile(os.path.join(dest, ".nova-complete")):
        return dest
    if not ALLOW_FETCH:
        raise NovaError(f"the package {label} isn't downloaded yet; run `nova install`")
    print(f"nova: downloading {label}", file=sys.stderr)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="nova-pkg-", dir=os.path.dirname(dest))
    try:
        _git(["clone", "--quiet", url, tmp])
        _git(["checkout", "--quiet", commit], cwd=tmp)
        _remove_tree(os.path.join(tmp, ".git"))
        with open(os.path.join(tmp, ".nova-complete"), "w") as f:
            f.write(commit + "\n")
        if os.path.exists(dest):
            _remove_tree(dest)
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp):
            _remove_tree(tmp)
    return dest


# ---------------------------------------------------------------- dependencies and the graph

class Dep:
    """One entry of a [dependencies] table."""

    def __init__(self, name, spec, base_dir, where):
        self.name = name
        self.git = self.path = self.branch = None
        self.req = ("any", None)
        if isinstance(spec, str):
            raise NovaError(f"{where}: write the dependency '{name}' as {{ git = \"github.com/...\", version = \"{spec}\" }}")
        if not isinstance(spec, dict):
            raise NovaError(f"{where}: dependency '{name}' needs git = \"...\" or path = \"...\"")
        if "path" in spec:
            self.path = os.path.normpath(os.path.join(base_dir, spec["path"]))
        elif "git" in spec:
            self.git = git_url(spec["git"])
            self.source = spec["git"]
            if "branch" in spec:
                self.branch = spec["branch"]
            elif "version" in spec:
                self.req = parse_req(spec["version"])
        else:
            raise NovaError(f"{where}: dependency '{name}' needs git = \"...\" or path = \"...\"")
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
            raise NovaError(f"{where}: '{name}' can't be an import name; use letters, digits and _")


def dep_key(dep):
    """Packages are shared by source and compatible version: 1.x and 2.x of one repo are two
    packages (as in Cargo), 0.2.x and 0.3.x too."""
    if dep.branch is not None:
        return f"{dep.git}#branch={dep.branch}"
    r = dep.req
    if r[0] == "any":
        return dep.git
    major = r[1][0]
    return f"{dep.git}#{major}" if major > 0 else f"{dep.git}#0.{r[1][1]}"


def key_url(key):
    return key.split("#", 1)[0]


class Pkg:
    def __init__(self, key, root, version, label):
        self.key = key              # git URL or local path
        self.root = root
        self.version = version      # tuple, a branch name, or None
        self.label = label          # "json@1.2.0", for file names in messages
        self.deps = {}              # import name -> Pkg
        self.commit = None


def read_deps(root):
    manifest = os.path.join(root, "nova.toml")
    if not os.path.isfile(manifest):
        return []
    data = read_toml(manifest)
    return [Dep(n, s, root, "nova.toml") for n, s in data.get("dependencies", {}).items()]


def read_lock(root):
    p = os.path.join(root, LOCK)
    if not os.path.isfile(p):
        return {}
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f).get("packages", {})
    except (ValueError, OSError):
        return {}


def write_lock(root, entries):
    data = {"comment": "nova.lock: the exact versions of this project's packages. Written by nova; "
                       "commit it with your code.",
            "packages": dict(sorted(entries.items()))}
    with open(os.path.join(root, LOCK), "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=2)
        f.write("\n")


def resolve(root, update=None, quiet=False):
    """Every package the project at `root` needs, transitively. Uses nova.lock when it still fits;
    `update` (a set of import names, or True for all) asks for the newest allowed versions.
    Writes nova.lock if anything changed. Returns the root Pkg."""
    locked = read_lock(root)
    top = Pkg(root, root, None, os.path.basename(root))
    reqs = {}                     # git url -> [(req, who)]
    chosen = {}                   # git url -> Pkg
    local = {}                    # path -> Pkg
    new_lock = {}
    names_to_update = set()

    def want_update(dep):
        return update is True or (update and dep.name in update)

    # walk the graph until it stops changing (a newer version may bring new requirements)
    for _ in range(20):
        changed = False
        seen = set()
        walked = set()            # packages whose own dependencies are queued in this pass
        stack = [(top, d) for d in read_deps(root)]
        while stack:
            parent, dep = stack.pop(0)
            if (id(parent), dep.name) in seen:
                continue
            seen.add((id(parent), dep.name))
            if dep.path is not None:
                if not os.path.isdir(dep.path):
                    raise NovaError(f"the package '{dep.name}' should be in {dep.path}, but that folder doesn't exist")
                pkg = local.get(dep.path)
                if pkg is None:
                    pkg = local[dep.path] = Pkg(dep.path, dep.path, None, dep.name)
                    try:
                        pkg.version = parse_version(Project(dep.path).version) if os.path.isfile(
                            os.path.join(dep.path, "nova.toml")) else None
                    except NovaError:
                        pass
                if pkg.key not in walked:
                    walked.add(pkg.key)
                    stack += [(pkg, d) for d in read_deps(dep.path)]
                parent.deps[dep.name] = pkg
                continue
            key = dep_key(dep)
            lst = reqs.setdefault(key, [])
            if (dep.req, dep.branch, parent.label) not in [(r, b, w) for r, b, w in lst]:
                lst.append((dep.req, dep.branch, parent.label))
            pkg = chosen.get(key)
            ok = pkg is not None and (
                (dep.branch is not None and pkg.version == dep.branch) or
                (dep.branch is None and isinstance(pkg.version, tuple) and all(
                    satisfies(pkg.version, r) for r, b, _ in lst if b is None)))
            if not ok:
                pkg = _choose(dep, lst, locked.get(key), want_update(dep) or key in names_to_update)
                old = chosen.get(key)
                if old is None or old.commit != pkg.commit:
                    changed = True
                chosen[key] = pkg
                new_lock[key] = {"version": pkg.version if isinstance(pkg.version, str) else vstr(pkg.version),
                                 "commit": pkg.commit}
                pkg.root = fetch(dep.git, pkg.commit, pkg.label)
            if pkg.key not in walked:
                walked.add(pkg.key)
                stack += [(pkg, d) for d in read_deps(pkg.root)]
            parent.deps[dep.name] = pkg
        if not changed:
            break
        for p in list(chosen.values()) + list(local.values()) + [top]:
            p.deps = {}
    if new_lock != {k: v for k, v in locked.items() if k in new_lock} or set(locked) != set(new_lock):
        write_lock(root, new_lock)
    return top


def _choose(dep, reqs, lock_entry, update):
    label_base = re.sub(r"\.git$", "", re.sub(r"^\w+://", "", dep.git)).split("/")[-1] or dep.name
    branch_reqs = {b for _, b, _ in reqs if b is not None}
    if len(branch_reqs) > 1:
        raise NovaError(f"{dep.git} is required on different branches: {', '.join(sorted(branch_reqs))}")
    if branch_reqs:
        branch = branch_reqs.pop()
        if lock_entry and lock_entry.get("version") == branch and not update:
            commit = lock_entry["commit"]
        else:
            if not ALLOW_FETCH:
                raise NovaError(f"the package {dep.name} isn't downloaded yet; run `nova install`")
            commit = remote_branch(dep.git, branch)
        p = Pkg(dep_key(dep), None, branch, f"{label_base}@{branch}")
        p.commit = commit
        return p
    vreqs = [r for r, b, _ in reqs if b is None]
    if lock_entry and not update:
        v = parse_version(lock_entry.get("version", ""))
        if v is not None and all(satisfies(v, r) for r in vreqs):
            p = Pkg(dep_key(dep), None, v, f"{label_base}@{vstr(v)}")
            p.commit = lock_entry["commit"]
            return p
    if not ALLOW_FETCH:
        raise NovaError(f"the package {dep.name} isn't downloaded yet; run `nova install`")
    versions = remote_versions(dep.git)
    if not versions:
        raise NovaError(f"{dep.git} has no version tags (like v1.0.0)",
                        hint="ask its author to tag a release, or use branch = \"main\"")
    fits = [v for v in versions if all(satisfies(v, r) for r in vreqs)]
    if not fits:
        wanted = "; ".join(f"{who} wants {_req_text(r)}" for r, b, who in reqs if b is None)
        raise NovaError(f"no version of {dep.git} fits every requirement ({wanted})",
                        hint=f"its versions: {', '.join(vstr(v) for v in sorted(versions)[-8:])}")
    v = max(fits)
    p = Pkg(dep_key(dep), None, v, f"{label_base}@{vstr(v)}")
    p.commit = versions[v][1]
    return p


def _req_text(r):
    if r[0] == "any":
        return "any version"
    return ("exactly " if r[0] == "exact" else "") + vstr(r[1])


# ---------------------------------------------------------------- for the module loader

_graphs = {}


def graph_for(root):
    """The resolved packages of the project at root (cached for this run), or None without deps."""
    if not read_deps(root):
        return None
    key = os.path.normcase(os.path.abspath(root))
    if key not in _graphs:
        _graphs[key] = resolve(root)
    return _graphs[key]


# ---------------------------------------------------------------- commands

def _edit_dependencies(proj, name, spec_line):
    """Add, replace (spec_line) or remove (spec_line None) one line of [dependencies]."""
    with open(proj.manifest, encoding="utf-8") as f:
        lines = f.read().split("\n")
    start = next((i for i, l in enumerate(lines) if l.strip() == "[dependencies]"), None)
    if start is None:
        if spec_line is None:
            return False
        while lines and lines[-1] == "":
            lines.pop()
        lines += ["", "[dependencies]", spec_line, ""]
    else:
        end = next((i for i in range(start + 1, len(lines)) if lines[i].strip().startswith("[")), len(lines))
        idx = next((i for i in range(start + 1, end) if re.match(rf"\s*\"?{re.escape(name)}\"?\s*=", lines[i])), None)
        if idx is not None:
            if spec_line is None:
                del lines[idx]
            else:
                lines[idx] = spec_line
        elif spec_line is None:
            return False
        else:
            at = end
            while at > start + 1 and lines[at - 1].strip() == "":
                at -= 1
            lines.insert(at, spec_line)
    with open(proj.manifest, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    return True


def _need_project():
    proj = find_project()
    if proj is None:
        raise NovaError("this isn't inside a Nova project (no nova.toml here or above); start one with `nova new`")
    return proj


def cmd_add(argv):
    """nova add github.com/user/repo[@version] [--name n] [--branch b]   |   nova add ../folder --path"""
    proj = _need_project()
    args = [a for a in argv if not a.startswith("--")]
    opts = {}
    for i, a in enumerate(argv):
        if a in ("--name", "--branch") and i + 1 < len(argv):
            opts[a[2:]] = argv[i + 1]
            args = [x for x in args if x != argv[i + 1]]
    if not args:
        raise NovaError("usage: nova add <github.com/user/repo>[@version] [--name NAME] [--branch BRANCH]  |  "
                        "nova add <folder> --path")
    src = args[0]
    if "--path" in argv or (os.path.isdir(src) and not re.match(r"^\w+://", src)):
        folder = os.path.relpath(os.path.abspath(src), proj.root).replace("\\", "/")
        name = opts.get("name") or _import_name(os.path.abspath(src))
        _edit_dependencies(proj, name, f'{name} = {{ path = "{folder}" }}')
        resolve(proj.root)
        print(f"added {name} (the folder {folder})")
        return 0
    version = None
    if "@" in src and not src.startswith("git@"):
        src, version = src.rsplit("@", 1)
    if re.match(r"^[a-z][a-z0-9_]*$", src):
        # a short name: look it up in the package index
        from . import pkgindex
        found = pkgindex.lookup(src)
        if found is None:
            import difflib
            names = [p["name"] for p in pkgindex.load()]
            hits = difflib.get_close_matches(src, names, n=5, cutoff=0.6) or [p["name"] for p in pkgindex.search([src])[:5]]
            raise NovaError(f"there's no package named '{src}' in the index",
                            hint=(f"did you mean: {', '.join(hits)}?" if hits
                                  else "search with `nova search <words>`, or add it by address: nova add github.com/user/repo"))
        opts.setdefault("name", src)
        src = found
    url = git_url(src)
    if "branch" in opts:
        commit = remote_branch(url, opts["branch"])
        spec = f'{{ git = "{src}", branch = "{opts["branch"]}" }}'
        shown = f"branch {opts['branch']} ({commit[:10]})"
    else:
        versions = remote_versions(url)
        if not versions:
            raise NovaError(f"{src} has no version tags (like v1.0.0)",
                            hint="add a branch instead: nova add " + src + " --branch main")
        req = parse_req(version) if version else ("any", None)
        fits = [v for v in versions if satisfies(v, req)]
        if not fits:
            raise NovaError(f"{src} has no version matching {version}",
                            hint=f"its versions: {', '.join(vstr(v) for v in sorted(versions)[-8:])}")
        best = max(fits)
        spec = f'{{ git = "{src}", version = "{version or vstr(best)}" }}'
        shown = vstr(best)
    # the import name: --name, else the package's own name from its nova.toml, else the repo name
    tmp_name = opts.get("name") or re.sub(r"^nova[-_]", "", re.sub(r"\.git$", "", src.rstrip("/").split("/")[-1]))
    tmp_name = re.sub(r"[^A-Za-z0-9_]", "_", tmp_name)
    _edit_dependencies(proj, tmp_name, f"{tmp_name} = {spec}")
    try:
        top = resolve(proj.root, update={tmp_name})
    except NovaError:
        _edit_dependencies(proj, tmp_name, None)
        raise
    pkg = top.deps.get(tmp_name)
    real = None
    if pkg is not None and not opts.get("name") and os.path.isfile(os.path.join(pkg.root, "nova.toml")):
        real = re.sub(r"[^A-Za-z0-9_]", "_", Project(pkg.root).name)
    if real and real != tmp_name:
        _edit_dependencies(proj, tmp_name, None)
        _edit_dependencies(proj, real, f"{real} = {spec}")
        resolve(proj.root)
        tmp_name = real
    print(f"added {tmp_name} {shown} from {src}")
    print(f"  use it with: import {tmp_name}.*")
    return 0


def _import_name(folder):
    if os.path.isfile(os.path.join(folder, "nova.toml")):
        return re.sub(r"[^A-Za-z0-9_]", "_", Project(folder).name)
    return re.sub(r"[^A-Za-z0-9_]", "_", os.path.basename(folder.rstrip("/\\")))


def cmd_remove(argv):
    proj = _need_project()
    names = [a for a in argv if not a.startswith("--")]
    if not names:
        raise NovaError("usage: nova remove <name> ...")
    for n in names:
        if not _edit_dependencies(proj, n, None):
            raise NovaError(f"'{n}' isn't in nova.toml's [dependencies]")
        print(f"removed {n}")
    resolve(proj.root)
    return 0


def cmd_update(argv):
    proj = _need_project()
    names = [a for a in argv if not a.startswith("--")]
    before = read_lock(proj.root)
    resolve(proj.root, update=set(names) if names else True)
    after = read_lock(proj.root)
    changed = False
    for key, e in sorted(after.items()):
        old = before.get(key)
        if old is None or old.get("commit") != e.get("commit"):
            changed = True
            print(f"  {re.sub(r'^https://|[.]git$', '', key_url(key))}: {old.get('version') if old else '(new)'} -> {e.get('version')}")
    for key, e in sorted(before.items()):
        if key not in after:
            changed = True
            print(f"  {re.sub(r'^https://|[.]git$', '', key_url(key))} {e.get('version')}: no longer used")
    print("updated" if changed else "everything is up to date")
    return 0


def cmd_install(argv):
    proj = _need_project()
    top = resolve(proj.root)
    n = len(_all(top))
    print(f"{n} package{'s' if n != 1 else ''} ready" if n else "no packages: add one with `nova add github.com/user/repo`")
    return 0


def _all(top):
    out, stack = {}, [top]
    while stack:
        p = stack.pop()
        for name, d in p.deps.items():
            if d.key not in out:
                out[d.key] = d
                stack.append(d)
    return out


def cmd_deps(argv):
    proj = _need_project()
    top = resolve(proj.root)
    if not top.deps:
        print("no packages: add one with `nova add github.com/user/repo`")
        return 0

    def show(p, indent, seen):
        for name, d in sorted(p.deps.items()):
            v = d.version if isinstance(d.version, str) else (vstr(d.version) if d.version else "local")
            where = os.path.relpath(d.root, proj.root) if d.key == d.root else re.sub(r"^https://|[.]git$", "", key_url(d.key))
            print(f"{'  ' * indent}{name} {v}  ({where})")
            if d.key not in seen:
                show(d, indent + 1, seen | {d.key})
    print(f"{proj.name} {proj.version}")
    show(top, 1, set())
    return 0

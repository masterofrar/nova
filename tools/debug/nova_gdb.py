"""gdb support for Nova programs: `nova debug` loads this file.

It loads Rust's own value printers (from the installed toolchain) and adds printers for
Nova's runtime types, so `print name` shows "Nova" rather than the insides of an Arc<str>,
and maps, sets, lists and string builders print as their contents.
"""
import glob
import os
import sys

import gdb


def _rust_etc():
    """Rust's debugger scripts: $NOVA_RUST_ETC (set by `nova debug`), `rustc --print sysroot`,
    or the newest stable toolchain in rustup's folder. (The debugger's own Python may lack
    the subprocess module, so it is only tried, never needed.)"""
    d = os.environ.get("NOVA_RUST_ETC")
    if d and os.path.isdir(d):
        return d
    try:
        import subprocess
        root = subprocess.run(["rustc", "--print", "sysroot"], capture_output=True, text=True).stdout.strip()
        d = os.path.join(root, "lib", "rustlib", "etc")
        if os.path.isdir(d):
            return d
    except Exception:
        pass
    home = os.environ.get("RUSTUP_HOME") or os.path.join(os.path.expanduser("~"), ".rustup")
    found = sorted(glob.glob(os.path.join(home, "toolchains", "*", "lib", "rustlib", "etc")),
                   key=lambda p: ("stable" in p, os.path.getmtime(p)))
    return found[-1] if found else None


_etc = _rust_etc()
_providers = None
if _etc:
    sys.path.insert(0, _etc)
    try:
        import gdb_lookup
        import gdb_providers as _providers
        try:
            gdb_lookup.register_printers(gdb.current_objfile() or gdb.selected_inferior().progspace)
        except Exception:
            gdb_lookup.register_printers(gdb.selected_inferior().progspace)
    except Exception as ex:          # an older toolchain: Nova's own printers still work
        _providers = None
        print(f"nova: Rust's value printers didn't load ({ex})")


def _usize():
    return gdb.lookup_type("usize").sizeof


class StrPrinter:
    """nova_rt::Str -- an Arc<str>: the text sits after the two reference counts."""
    def __init__(self, val):
        self.val = val

    def to_string(self):
        ptr = self.val["__0"]["ptr"]["pointer"]
        try:
            data, length = ptr["data_ptr"], int(ptr["length"])
        except gdb.error:
            return str(self.val)
        u8 = gdb.lookup_type("u8").pointer()
        start = data.cast(u8) + 2 * _usize()
        return start.lazy_string(encoding="utf-8", length=length)

    def display_hint(self):
        return "string"


class StrBufPrinter:
    def __init__(self, val):
        self.val = val

    def to_string(self):
        return self.val["__0"]

    def display_hint(self):
        return "string"


def _elements(vec):
    p = _providers.StdVecProvider(vec)
    for _, v in p.children():
        yield v


class ListPrinter:
    def __init__(self, val):
        self.val = val
        self.n = int(val["len"])

    def to_string(self):
        return f"List(size={self.n})"

    def children(self):
        for i, v in enumerate(_elements(self.val)):
            yield f"[{i}]", v

    def display_hint(self):
        return "array"


class MapPrinter:
    def __init__(self, val):
        self.val = val
        self.n = int(val["keys"]["len"])

    def to_string(self):
        return f"Map(size={self.n})"

    def children(self):
        for i, (k, v) in enumerate(zip(_elements(self.val["keys"]), _elements(self.val["vals"]))):
            yield f"[k{i}]", k
            yield f"[v{i}]", v

    def display_hint(self):
        return "map"


class SetPrinter:
    def __init__(self, val):
        self.val = val
        self.n = int(val["items"]["len"])

    def to_string(self):
        return f"Set(size={self.n})"

    def children(self):
        for i, v in enumerate(_elements(self.val["items"])):
            yield f"[{i}]", v

    def display_hint(self):
        return "array"


def lookup(val):
    t = val.type.strip_typedefs()
    name = t.tag or t.name or ""
    if name == "nova_rt::Str":
        return StrPrinter(val)
    if name == "nova_rt::NStrBuf":
        return StrBufPrinter(val)
    if _providers is not None:
        if name.startswith("nova_rt::NMap<"):
            return MapPrinter(val)
        if name.startswith("nova_rt::NSet<"):
            return SetPrinter(val)
        if name.startswith("alloc::vec::Vec<"):
            return ListPrinter(val)
    return None


gdb.pretty_printers.insert(0, lookup)
gdb.selected_inferior().progspace.pretty_printers.insert(0, lookup)   # ahead of Rust's own
# Nova programs are mostly in main; stepping into the runtime is rarely wanted
gdb.execute("skip -gfi */rustlib/src/*", to_string=True)
gdb.execute("skip -gfi */.cargo/registry/*", to_string=True)
gdb.execute("set print pretty off", to_string=True)

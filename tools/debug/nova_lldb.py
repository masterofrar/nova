"""lldb support for Nova programs: `nova debug` (and the VS Code set-up) loads this file.

It loads Rust's own formatters from the installed toolchain, then adds Nova's: strings show
as text, and maps, sets and string builders show their contents.
"""
import glob
import os
import sys

import lldb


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


def _str_text(valobj):
    """The text of a nova_rt::Str (an Arc<str>), or None."""
    arc = valobj.GetNonSyntheticValue().GetChildAtIndex(0).GetNonSyntheticValue()
    ptr = arc.GetChildMemberWithName("ptr").GetNonSyntheticValue().GetChildMemberWithName("pointer")
    ptr = ptr.GetNonSyntheticValue()
    data = ptr.GetChildMemberWithName("data_ptr")
    length = ptr.GetChildMemberWithName("length")
    if not data.IsValid() or not length.IsValid():
        return None
    n = length.GetValueAsUnsigned()
    if n == 0:
        return ""
    proc = valobj.GetProcess()
    err = lldb.SBError()
    addr = data.GetValueAsUnsigned() + 2 * valobj.GetTarget().GetAddressByteSize()
    raw = proc.ReadMemory(addr, min(n, 4096), err)
    if not err.Success():
        return None
    return raw.decode("utf-8", "replace") + ("..." if n > 4096 else "")


def str_summary(valobj, _dict):
    t = _str_text(valobj)
    return '"%s"' % t.replace("\\", "\\\\").replace('"', '\\"') if t is not None else ""


def strbuf_summary(valobj, _dict):
    return valobj.GetNonSyntheticValue().GetChildAtIndex(0).GetSummary() or ""


def _synthetic(v):
    """The same value, shown through its formatter (a Vec as its elements)."""
    fresh = v.CreateValueFromAddress(v.GetName() or "v", v.GetLoadAddress(), v.GetType())
    fresh.SetPreferSyntheticValue(True)
    return fresh


def _summary(v):
    return v.GetSummary() or v.GetValue() or "?"


class MapProvider:
    """nova_rt::NMap: one child per entry, named by its key."""
    def __init__(self, valobj, _dict):
        self.valobj = valobj
        self.update()

    def update(self):
        raw = self.valobj.GetNonSyntheticValue()
        self.keys = _synthetic(raw.GetChildMemberWithName("keys"))
        self.vals = _synthetic(raw.GetChildMemberWithName("vals"))
        return False

    def num_children(self):
        return min(self.keys.GetNumChildren(), self.vals.GetNumChildren())

    def get_child_at_index(self, i):
        k, v = self.keys.GetChildAtIndex(i), self.vals.GetChildAtIndex(i)
        return self.valobj.CreateValueFromAddress("[%s]" % _summary(k), v.GetLoadAddress(), v.GetType())

    def get_child_index(self, name):
        return -1

    def has_children(self):
        return True


class SetProvider:
    def __init__(self, valobj, _dict):
        self.valobj = valobj
        self.update()

    def update(self):
        self.items = _synthetic(self.valobj.GetNonSyntheticValue().GetChildMemberWithName("items"))
        return False

    def num_children(self):
        return self.items.GetNumChildren()

    def get_child_at_index(self, i):
        v = self.items.GetChildAtIndex(i)
        return self.valobj.CreateValueFromAddress("[%d]" % i, v.GetLoadAddress(), v.GetType())

    def get_child_index(self, name):
        return -1

    def has_children(self):
        return True


class NoChildren:
    """Strings show as their text only, not the Arc inside."""
    def __init__(self, valobj, _dict):
        pass

    def num_children(self):
        return 0

    def update(self):
        return False

    def has_children(self):
        return False


def size_summary(valobj, _dict):
    return "size=%d" % valobj.GetNumChildren()


def __lldb_init_module(debugger, _dict):
    etc = _rust_etc()
    if etc:
        sys.path.insert(0, etc)
        debugger.HandleCommand(f'command script import "{os.path.join(etc, "lldb_lookup.py")}"')
        debugger.HandleCommand(f'command source -s 1 "{os.path.join(etc, "lldb_commands")}"')
    me = __name__
    for cmd in (
        f'type summary add -F {me}.str_summary -e "nova_rt::Str" --category Nova',
        f'type synthetic add -l {me}.NoChildren "nova_rt::Str" --category Nova',
        f'type summary add -F {me}.strbuf_summary -e "nova_rt::NStrBuf" --category Nova',
        f'type synthetic add -l {me}.NoChildren "nova_rt::NStrBuf" --category Nova',
        f'type synthetic add -l {me}.MapProvider -x "^nova_rt::NMap<.+>$" --category Nova',
        f'type summary add -F {me}.size_summary -e -x "^nova_rt::NMap<.+>$" --category Nova',
        f'type synthetic add -l {me}.SetProvider -x "^nova_rt::NSet<.+>$" --category Nova',
        f'type summary add -F {me}.size_summary -e -x "^nova_rt::NSet<.+>$" --category Nova',
        "type category enable Nova",
        "settings set target.process.thread.step-avoid-regexp ^(core|alloc|std|nova_rt)::",
    ):
        debugger.HandleCommand(cmd)

"""Debug builds: lay the generated Rust out so that debuggers show Nova source.

The code generator puts a marker comment `// @nova:LINE:COL:FILE` before each statement.
For a debug build this module rewrites the single generated main.rs into:

  * one Rust file per Nova source file, named like that source file (`shapes.nv`), in which
    every marked statement sits on the same line number as in the Nova file (statements
    from one Nova line share one Rust line; lines with no statement stay empty), and
  * a main.rs that `include!`s those files and keeps the code that has no Nova source.

Rust doesn't care which line a statement is on, so the program is unchanged. The build then
passes `--remap-path-prefix` so the debug information names the real .nv files: gdb, lldb,
Visual Studio and VS Code open the Nova source and step through it line by line.
"""
import json
import os
import re

MARK = re.compile(r"^\s*// @nova:(\d+):(\d+):(\d+)\s*$")
FILES = re.compile(r"^// @nova-files: (.*)$")
_RAW = re.compile(r'b?r(#*)"')


class LayoutError(Exception):
    pass


def scan(line, depth=0, block=0):
    """Strip comments from one line of Rust and track brace depth.

    Returns (code, depth, block): the line without comments, the `{}` depth after it, and the
    nesting of an unfinished /* */ comment. Raises LayoutError if a string or char literal
    runs past the end of the line (then lines can't be joined safely).
    """
    out = []
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if block:
            if line.startswith("*/", i):
                block -= 1
                i += 2
            elif line.startswith("/*", i):
                block += 1
                i += 2
            else:
                i += 1
            continue
        if line.startswith("//", i):
            break
        if line.startswith("/*", i):
            block += 1
            i += 2
            continue
        prev = line[i - 1] if i else " "
        if c in "rb" and not (prev.isalnum() or prev == "_"):
            m = _RAW.match(line, i)
            if m:
                end = line.find('"' + m.group(1), m.end())
                if end < 0:
                    raise LayoutError("raw string over several lines")
                out.append(line[i:end + 1 + len(m.group(1))])
                i = end + 1 + len(m.group(1))
                continue
        if c == '"':
            j = i + 1
            while j < n and line[j] != '"':
                j += 2 if line[j] == "\\" else 1
            if j >= n:
                raise LayoutError("string over several lines")
            out.append(line[i:j + 1])
            i = j + 1
            continue
        if c == "'":
            # a char literal ('x', '\n', '\u{1F600}') or a lifetime/label ('a)
            if i + 1 < n and line[i + 1] == "\\":
                j = line.find("'", i + 2)
                if j < 0:
                    raise LayoutError("char literal over several lines")
                out.append(line[i:j + 1])
                i = j + 1
                continue
            if i + 2 < n and line[i + 2] == "'":
                out.append(line[i:i + 3])
                i += 3
                continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        out.append(c)
        i += 1
    return "".join(out).rstrip(), depth, block


def split_items(lines):
    """Top-level items, each a list of (code, mark) where mark is (line, file) or None.

    A mark applies to the line after its marker comment. Attributes stay with their item.
    """
    items, cur = [], []
    depth = block = 0
    mark = None
    for raw in lines:
        m = MARK.match(raw)
        if m:
            mark = (int(m.group(1)), int(m.group(3)))
            continue
        if FILES.match(raw):
            continue
        code, depth, block = scan(raw, depth, block)
        if not code.strip():
            continue
        cur.append((code, mark))
        mark = None
        if depth == 0 and block == 0 and not code.lstrip().startswith("#[") and code.rstrip()[-1:] in ("}", ";", "]"):
            items.append(cur)
            cur = []
    if cur:
        items.append(cur)
    return items


def item_file(item):
    for _, mark in item:
        if mark:
            return mark[1]
    return None


def layout_file(items, fid):
    """Place an item list so each marked statement of file `fid` starts on its own line number."""
    def first_line(item):
        for _, mark in item:
            if mark and mark[1] == fid:
                return mark[0]
        return 0
    phys = []                         # physical lines, index 0 = line 1
    closing = []                      # `}` lines waiting for a line of their own

    def join(code):
        if phys:
            phys[-1] = (phys[-1] + " " + code) if phys[-1] else code
        else:
            phys.append(code)

    def flush(next_want):
        # Closing braces go on the line after the last statement when it is free, as in
        # the Nova source: then the end of a function (where its locals go out of scope)
        # isn't on the same line as its last statement.
        if closing:
            text = " ".join(closing)
            closing.clear()
            if next_want is None or len(phys) + 1 < next_want:
                phys.append(text)
            else:
                join(text)

    for item in sorted(items, key=first_line):
        for code, mark in item:
            code = code.strip()
            want = mark[0] if mark and mark[1] == fid else None
            if want is None and re.fullmatch(r"[});\s]+", code) and phys:
                closing.append(code)
                continue
            if want is not None and len(phys) < want:
                flush(want)
                while len(phys) < want - 1:
                    phys.append("")
                phys.append(code)
            else:
                if closing:
                    join(" ".join(closing))
                    closing.clear()
                join(code)
    flush(None)
    return "\n".join(phys) + "\n"


def make(rust):
    """Generated Rust -> (main.rs text, [(source path, rust text)]).

    Raises LayoutError when the code can't be laid out; the caller then builds normally.
    """
    lines = rust.split("\n")
    table = None
    for raw in reversed(lines):
        m = FILES.match(raw)
        if m:
            table = json.loads(m.group(1))
            break
    if table is None:
        raise LayoutError("no file table")
    head, body = [], []
    for raw in lines:
        if raw.startswith("#![") or raw.startswith("use nova_rt::"):
            head.append(raw)
        else:
            body.append(raw)
    items = split_items(body)
    groups, rest = {}, []
    for it in items:
        fid = item_file(it)
        if fid is not None and fid < len(table) and table[fid]:
            groups.setdefault(fid, []).append(it)
        else:
            rest.append(it)
    files = []
    main = head[:]
    for fid in sorted(groups):
        files.append((table[fid], layout_file(groups[fid], fid)))
    for it in rest:
        main.extend(code for code, _ in it)
    return main, files


def write(src_dir, rust):
    """Writes the debug layout into the crate's src folder.

    Returns (main.rs text, remaps) where remaps are (generated folder, real folder) pairs
    for `--remap-path-prefix`.
    """
    main, files = make(rust)
    dbg = os.path.join(src_dir, "nova")
    folders = {}
    includes = []
    wanted = set()
    for path, text in files:
        real_dir = os.path.dirname(os.path.abspath(path))
        idx = folders.setdefault(real_dir, len(folders))
        gen_dir = os.path.join(dbg, str(idx))
        os.makedirs(gen_dir, exist_ok=True)
        target = os.path.join(gen_dir, os.path.basename(path))
        wanted.add(os.path.abspath(target))
        if not os.path.exists(target) or open(target, encoding="utf-8").read() != text:
            with open(target, "w", encoding="utf-8") as f:
                f.write(text)
        # the path with this system's separator, so it matches the --remap-path-prefix folders
        inc = os.path.join("nova", str(idx), os.path.basename(path))
        includes.append(f'include!(r"{inc}");')
    # remove files left over from an earlier build of a different program shape
    if os.path.isdir(dbg):
        for root, _, names in os.walk(dbg):
            for nm in names:
                p = os.path.abspath(os.path.join(root, nm))
                if p not in wanted:
                    os.remove(p)
    remaps = [(os.path.join(dbg, str(i)), d) for d, i in folders.items()]
    return "\n".join(main + includes) + "\n", remaps

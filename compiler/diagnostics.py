"""Error reporting in Nova terms."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Loc:
    file: str
    line: int
    col: int

    def __str__(self):
        return f"{self.file}:{self.line}:{self.col}"


class NovaError(Exception):
    def __init__(self, message, loc=None, hint=None, notes=None):
        super().__init__(message)
        self.message = message
        self.loc = loc
        self.hint = hint
        self.notes = notes or []  # list of (Loc, str)


class NovaErrors(Exception):
    """Several errors reported together."""

    def __init__(self, errors):
        super().__init__(f"{len(errors)} error(s)")
        self.errors = errors


_sources = {}


def register_source(file, text):
    _sources[file] = text.split("\n")


def format_error(err: NovaError, color=False):
    out = [f"error: {err.message}"]
    if err.loc:
        out.append(f"  --> {err.loc}")
        lines = _sources.get(err.loc.file)
        if lines and 0 < err.loc.line <= len(lines):
            text = lines[err.loc.line - 1]
            num = str(err.loc.line)
            pad = " " * len(num)
            out.append(f" {pad} |")
            out.append(f" {num} | {text}")
            out.append(f" {pad} | {' ' * (err.loc.col - 1)}^")
    for loc, note in err.notes:
        out.append(f"note: {note}" + (f" ({loc})" if loc else ""))
    if err.hint:
        out.append(f"hint: {err.hint}")
    return "\n".join(out)

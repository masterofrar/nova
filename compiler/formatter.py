"""`nova fmt`: one standard layout for Nova code.

The formatter works on tokens, not on the syntax tree, so comments, blank lines (up to one in a
row), string contents and the line structure all stay as written. It changes:

  * indentation: 4 spaces per open bracket level, plus 4 for a continued line
    (`.call()` / `?.` / `?:` / `&&` / `||` at the start, or `=` / an operator at the end before)
  * spacing inside a line: around operators, after commas and keywords, inside `{ }`
  * trailing spaces, tabs, runs of blank lines, the final newline

Whitespace means something to the parser before `(`, `[`, `<`, `?`, `@` and strings
(`f (x)` vs `f(x)`, `List<Int>` vs `a < b`), so the formatter keeps the space before those
tokens exactly as it was. As a last check it tokenizes its own output: if the parser would see
anything different, the file is left alone and the problem reported.
"""
import os

from .diagnostics import NovaError
from .lexer import Lexer, Token, tokenize

INDENT = "    "
OPENERS = {"(": ")", "[": "]", "{": "}"}
CLOSERS = {")", "]", "}"}
# tokens whose leading space changes how the parser reads them
SPACE_SENSITIVE_SYMS = {"(", "[", "<", "?", "@"}
KEYWORDS_BEFORE_PAREN = {"if", "while", "for", "when"}
BINARY = {"=", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "->", "?:", "|"}
ARITH = {"+", "-", "*", "/", "%"}
WORD_OPERATORS = {"in", "is", "as", "until", "downTo", "step"}
VALUE_KEYWORDS = {"this", "super", "null", "true", "false"}
NO_SPACE_BEFORE = {",", ";", ")", "]", ".", "?.", "!!"}
NO_SPACE_AFTER = {"(", "[", ".", "?.", "::", "@"}
CONTINUE_START = {".", "?.", "?:", "&&", "||", "|"}
CONTINUE_END = {"=", "&&", "||", "?:", "+", "-", "*", "/", "%", "->", "|", "+=", "-=", "*=", "/=", "%="}


class _RawLexer(Lexer):
    """The normal lexer, also keeping comments and each token's exact source text."""

    def run(self):
        space = False
        out = []
        gap = 0
        while self.i < len(self.src):
            ch = self.peek()
            if ch in " \t\r":
                self.advance()
                space = True
                gap += 4 if ch == "\t" else (1 if ch == " " else 0)
                continue
            start = self.i
            if ch == "\n":
                t = Token("NEWLINE", "\n", self.loc(), space)
                self.advance()
            elif ch == "/" and self.peek(1) in "/*":
                loc = self.loc()
                if self.peek(1) == "/":
                    while self.i < len(self.src) and self.peek() != "\n":
                        self.advance()
                else:
                    depth = 0
                    while True:
                        if self.i >= len(self.src):
                            self.error("unclosed block comment", loc)
                        if self.peek() == "/" and self.peek(1) == "*":
                            depth += 1
                            self.advance(2)
                        elif self.peek() == "*" and self.peek(1) == "/":
                            depth -= 1
                            self.advance(2)
                            if depth == 0:
                                break
                        else:
                            self.advance()
                t = Token("COMMENT", None, loc, space)
            else:
                t = self.next_token()
                t.space_before = space
            t.raw = self.src[start:self.i]
            t.gap = gap
            gap = 0
            out.append(t)
            space = t.kind in ("NEWLINE", "COMMENT")
        return out


def _paren_space_matters(prev):
    """`f (x)` vs `f(x)`: the space before ( or [ only matters after something that could be called
    or indexed (a name, a literal, a keyword, `)`, `]`, `>`, `?`, `!!`, `}`)."""
    if prev is None:
        return False
    if prev.kind in ("IDENT", "INT", "FLOAT", "STRING", "TEMPLATE", "CHAR", "LABEL", "KEYWORD", "COMMENT"):
        return True
    return prev.kind == "SYM" and prev.value in (")", "]", ">", "?", "!!", "}")


def _looks_like_type_args(toks, i):
    """The parser's test for `name<Type, ...>(`, run on toks[i] == '<' (same rules as
    Parser.looks_like_type_args)."""
    depth = 0
    j = i
    while j < len(toks):
        t = toks[j]
        if t.kind in ("NEWLINE", "COMMENT"):
            j += 1
            continue
        if t.is_sym("<"):
            depth += 1
        elif t.is_sym(">"):
            depth -= 1
            if depth == 0:
                k = j + 1
                while k < len(toks) and toks[k].kind in ("NEWLINE", "COMMENT"):
                    k += 1
                return k < len(toks) and toks[k].is_sym("(")
        elif t.kind == "IDENT" or t.is_sym(",") or t.is_sym("?"):
            pass
        elif depth > 0 and t.kind == "INT":
            pass
        elif depth > 0 and t.is_sym("."):
            pass
        elif depth > 0 and (t.is_sym("(") or t.is_sym(")") or t.is_sym("->")):
            pass
        else:
            return False
        j += 1
    return False


LITERALS = ("INT", "FLOAT", "CHAR", "STRING", "TEMPLATE")


def _is_comparison_lt(toks, i, prev):
    """Is the `<` at toks[i] certainly a less-than (so its spacing doesn't matter)?"""
    if prev is not None and prev.kind == "IDENT" and prev.value[:1].isupper():
        return False                        # Foo<...: could be a type
    nxt = next((t for t in toks[i + 1:] if t.kind not in ("NEWLINE", "COMMENT")), None)
    if nxt is None or nxt.kind not in LITERALS:
        return False
    return not _looks_like_type_args(toks, i)


def _is_value_end(t):
    """Does this token end an operand (so a following `-` is binary)?"""
    if t is None:
        return False
    if t.kind in ("IDENT", "INT", "FLOAT", "STRING", "TEMPLATE", "CHAR", "LABEL"):
        return True
    if t.kind == "KEYWORD":
        return t.value in VALUE_KEYWORDS
    return t.kind == "SYM" and t.value in (")", "]", "!!", "++", "--")


def _sym(t, *vals):
    return t is not None and t.kind == "SYM" and (not vals or t.value in vals)


def _sep(p, c, unary_before, toks=None, i=0):
    """The space to put between tokens p and c (p is None at the start of a line)."""
    if p is None:
        return ""
    orig = " " if c.space_before else ""
    if c.kind == "COMMENT":
        return " " * max(1, getattr(c, "gap", 1))      # keeps aligned comments aligned
    if p.kind == "COMMENT":
        return orig
    if _sym(c, "(") and p.kind == "KEYWORD" and p.value in KEYWORDS_BEFORE_PAREN:
        return " "
    if _sym(c, "?", "@"):
        return orig
    if _sym(c, "<"):
        return " " if toks is not None and _is_comparison_lt(toks, i, p) else orig
    if _sym(c, "(", "[") and _paren_space_matters(p):
        return orig
    if c.kind in ("STRING", "TEMPLATE") and p.kind == "IDENT":
        return orig                                    # sql"..." is a tagged template
    if _sym(c, ">") and toks is not None and i + 1 < len(toks) and toks[i + 1].kind in LITERALS:
        return " "                                     # x>0
    if _sym(c) and c.value in NO_SPACE_BEFORE:
        return ""
    if _sym(p) and p.value in NO_SPACE_AFTER:
        return ""
    if unary_before:
        return ""
    if _sym(c, ".."):
        return "" if _is_value_end(p) else orig      # 0..10, but [first, .., last]
    if _sym(p, ".."):
        return ""
    if _sym(c, "::") or _sym(c, "...") or _sym(p, "..."):
        return orig
    if _sym(p, "<") and toks is not None and _is_comparison_lt(toks, i - 1, toks[i - 2] if i >= 2 else None):
        return " "
    if _sym(p, ">") and c.kind in LITERALS:
        return " "
    if _sym(c, ":"):
        return orig
    if _sym(p, ":"):
        return " "
    if _sym(c, "{"):
        return " "
    if _sym(p, "{"):
        return orig if _sym(c, "}") else " "
    if _sym(c, "}"):
        return " "
    if (_sym(c) and c.value in BINARY) or (_sym(p) and p.value in BINARY):
        return " "
    if _sym(c, "++", "--"):
        return "" if _is_value_end(p) else orig
    if _sym(c) and c.value in ARITH:
        return " " if _is_value_end(p) else orig
    if _sym(p) and p.value in ARITH:
        return " "          # p was binary (a unary p sets unary_before)
    if c.kind == "KEYWORD" and c.value in WORD_OPERATORS:
        return " " if _is_value_end(p) else orig      # x in xs, but <in T>
    if p.kind == "KEYWORD" and p.value not in VALUE_KEYWORDS:
        return " "
    if _sym(p, ",", ";"):
        return " "
    if _sym(p, ")") and (c.kind in ("IDENT", "KEYWORD") or c.kind in LITERALS):
        return " "                                     # if (x) y
    if _sym(p, "}") and c.kind in ("IDENT", "KEYWORD"):
        return " "
    if _sym(p, "!"):
        return ""
    return orig


def _accessor_line(line):
    k = 0
    while k < len(line) and line[k].kind == "KEYWORD" and line[k].value in ("private", "protected", "internal", "public"):
        k += 1
    if k >= len(line) or line[k].kind != "IDENT" or line[k].value not in ("get", "set"):
        return False
    return k + 1 >= len(line) or _sym(line[k + 1], "(", "=") or line[k + 1].kind == "COMMENT"


def _is_accessor(line, prev_line):
    """`get() = ...` / `private set(value) { ... }` under a property: indented one level."""
    if not _accessor_line(line):
        return False
    words = [t.value for t in prev_line if t.kind == "KEYWORD"]
    return "val" in words or "var" in words or _accessor_line(prev_line)


def _format_line(toks):
    out = []
    prev = None
    unary = False
    parens = []          # for each open (, whether it holds an if/while/for/when condition
    for i, t in enumerate(toks):
        if _sym(t, "(", "[", "{"):
            parens.append(_sym(t, "(") and prev is not None and prev.kind == "KEYWORD"
                          and prev.value in KEYWORDS_BEFORE_PAREN)
        elif _sym(t, ")", "]", "}") and parens:
            t.closes_condition = parens.pop()
        if _sym(t, "-", "+") and _sym(prev, ")") and getattr(prev, "closes_condition", False):
            out.append(" ")                    # if (x) -1: a new expression starts after the condition
            out.append(t.raw)
            unary = True
            prev = t
            continue
        out.append(_sep(prev, t, unary, toks, i))
        out.append(t.raw)
        # a prefix operator sticks to what follows: !x, -1, ++i, *args, ::name
        unary = _sym(t, "!") or (_sym(t, "-", "+", "*", "++", "--", "::") and not _is_value_end(prev))
        prev = t
    return "".join(out)


def format_source(src, file="<input>"):
    """Return the formatted text. Raises NovaError if the code can't be tokenized, or if the
    result would read differently (which would be a formatter bug)."""
    toks = _RawLexer(src.replace("\r\n", "\n"), file).run()
    lines = [[]]
    for t in toks:
        if t.kind == "NEWLINE":
            lines.append([])
        else:
            lines[-1].append(t)

    out = []
    stack = []            # (closer, indent level of the line that opened it)
    blank = 0
    prev_line = None      # tokens of the last non-blank line
    prev_opened = False   # did the last non-blank line leave a bracket open?
    for line in lines:
        if not line:
            blank += 1
            continue
        first = line[0]
        # a blank line after a top-level declaration's closing brace
        if (out and not blank and not stack and prev_line is not None and len(prev_line) == 1
                and _sym(prev_line[0], "}") and not (_sym(first) and first.value in CLOSERS)
                and not (first.kind == "KEYWORD" and first.value == "else")):
            blank = 1
        if out and blank:
            out.append("")
        blank = 0
        # where this line sits: closers at its start go back to their opener's level
        level = stack[-1][2] if stack else 0
        j = 0
        tmp = list(stack)
        while j < len(line) and _sym(line[j]) and line[j].value in CLOSERS and tmp:
            level = tmp[-1][1]
            tmp.pop()
            j += 1
        if j == 0 and prev_line is not None and not prev_opened:
            last = prev_line[-1] if prev_line[-1].kind != "COMMENT" else (prev_line[-2] if len(prev_line) > 1 else None)
            ends_op = _sym(last) and last.value in CONTINUE_END and not (
                last.value == "*" and len(prev_line) > 1 and _sym(prev_line[prev_line.index(last) - 1], "."))
            if (_sym(first) and first.value in CONTINUE_START) or ends_op or _is_accessor(line, prev_line):
                level += 1
        text = _format_line(line)
        out.append(INDENT * level + text)
        # brackets left open by this line all indent the next line by one level
        opened_here = False
        for t in line:
            if _sym(t) and t.value in OPENERS:
                stack.append((OPENERS[t.value], level, level + 1))
                opened_here = True
            elif _sym(t) and t.value in CLOSERS and stack:
                stack.pop()
        # an open bracket from this line keeps its +1; a line that only closed brackets doesn't
        prev_opened = bool(stack) and stack[-1][1] == level and opened_here
        prev_line = line
    text = "\n".join(out).rstrip("\n") + "\n" if out else ""
    _verify(src, text, file)
    return text


def _norm(value):
    if isinstance(value, list):
        return tuple(_norm(p) if isinstance(p, list) else
                     ((p.kind, _norm(p.value)) if isinstance(p, Token) else p) for p in value)
    return value


def _significant(src, file):
    """What the parser sees: tokens, the spaces it cares about, and line breaks (runs of blank
    lines count once)."""
    out = []
    prev = None
    toks = tokenize(src, file)
    for i, t in enumerate(toks):
        if t.kind == "NEWLINE":
            if not out or out[-1] == "NL":
                continue
            out.append("NL")
            prev = t
            continue
        sb = None
        if t.is_sym("?") or t.is_sym("@"):
            sb = t.space_before
        elif t.is_sym("<"):
            sb = None if _is_comparison_lt(toks, i, prev) else t.space_before
        elif t.is_sym("(") or t.is_sym("["):
            if _paren_space_matters(prev) and not (t.is_sym("(") and prev.kind == "KEYWORD"
                                                   and prev.value in KEYWORDS_BEFORE_PAREN):
                sb = t.space_before
        elif t.kind in ("STRING", "TEMPLATE") and prev is not None and prev.kind == "IDENT":
            sb = t.space_before
        out.append((t.kind, _norm(t.value), sb))
        prev = t
    while out and out[-1] == "NL":
        out.pop()
    return out


def _verify(before, after, file):
    if _significant(before, file) != _significant(after, file):
        raise NovaError("nova fmt could not format this file safely (the result would read "
                        "differently); it was left as it is. Please report this as a bug.")


def nv_files(paths):
    """The .nv files named, or found under the folders named."""
    for p in paths:
        if os.path.isdir(p):
            for d, subdirs, files in os.walk(p):
                subdirs[:] = sorted(s for s in subdirs if not s.startswith(".") and s not in ("build", "target", ".nova"))
                for f in sorted(files):
                    if f.endswith(".nv"):
                        yield os.path.join(d, f)
        else:
            yield p

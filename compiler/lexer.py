"""Nova lexer: source text -> list of tokens.

Newlines are emitted as NEWLINE tokens; the parser decides when they end a
statement. String templates ("hi $name, ${a.b}") become a single TEMPLATE token
whose value is a list of parts: plain str, or a list of tokens for an expression.
"""
from dataclasses import dataclass, field
from .diagnostics import NovaError, Loc

KEYWORDS = {
    "fun", "val", "var", "class", "interface", "enum", "union", "data", "open",
    "abstract", "override", "sealed", "if", "else", "when", "while", "for", "in",
    "return", "break", "continue", "true", "false", "null", "is", "as", "this",
    "super", "init", "import", "private", "protected", "internal", "public",
    "ref", "mut", "do", "object", "companion", "until", "downTo", "step",
}

# longest first
SYMBOLS = [
    "...", "?.", "?:", "!!", "..", "->", "==", "!=", "<=", ">=", "&&", "||",
    "+=", "-=", "*=", "/=", "%=", "++", "--", "::",
    "+", "-", "*", "/", "%", "=", "<", ">", "!", "(", ")", "{", "}", "[", "]",
    ",", ".", ":", ";", "?", "@", "|", "&",
]


@dataclass
class Token:
    kind: str          # IDENT, KEYWORD, INT, FLOAT, STRING, TEMPLATE, CHAR, SYM, NEWLINE, EOF, LABEL
    value: object
    loc: Loc
    space_before: bool = False

    def is_sym(self, s):
        return self.kind == "SYM" and self.value == s

    def is_kw(self, s):
        return self.kind == "KEYWORD" and self.value == s

    def __repr__(self):
        return f"{self.kind}({self.value!r})@{self.loc.line}:{self.loc.col}"


class Lexer:
    def __init__(self, src: str, file: str):
        self.src = src
        self.file = file
        self.i = 0
        self.line = 1
        self.col = 1
        self.tokens = []

    def loc(self):
        return Loc(self.file, self.line, self.col)

    def peek(self, k=0):
        j = self.i + k
        return self.src[j] if j < len(self.src) else ""

    def advance(self, n=1):
        for _ in range(n):
            ch = self.src[self.i]
            self.i += 1
            if ch == "\n":
                self.line += 1
                self.col = 1
            else:
                self.col += 1

    def error(self, msg, loc=None):
        raise NovaError(msg, loc or self.loc())

    def run(self):
        space = False
        while self.i < len(self.src):
            ch = self.peek()
            if ch in " \t\r":
                self.advance()
                space = True
                continue
            if ch == "\n":
                self.tokens.append(Token("NEWLINE", "\n", self.loc(), space))
                self.advance()
                space = True
                continue
            if ch == "/" and self.peek(1) == "/":
                while self.i < len(self.src) and self.peek() != "\n":
                    self.advance()
                continue
            if ch == "/" and self.peek(1) == "*":
                start = self.loc()
                depth = 0
                while True:
                    if self.i >= len(self.src):
                        self.error("unclosed block comment", start)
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
                space = True
                continue
            tok = self.next_token()
            tok.space_before = space
            self.tokens.append(tok)
            space = False
        self.tokens.append(Token("EOF", None, self.loc(), True))
        return self.tokens

    def next_token(self):
        start = self.loc()
        ch = self.peek()
        if ch.isdigit():
            return self.number(start)
        if ch.isalpha() or ch == "_":
            j = self.i
            while j < len(self.src) and (self.src[j].isalnum() or self.src[j] == "_"):
                j += 1
            word = self.src[self.i:j]
            self.advance(j - self.i)
            # label: name@  (e.g. outer@ for ...)
            if self.peek() == "@" and (self.peek(1) in " \t" or self.peek(1) == ""):
                self.advance()
                return Token("LABEL", word, start)
            if word in KEYWORDS:
                return Token("KEYWORD", word, start)
            return Token("IDENT", word, start)
        if ch == "`":
            j = self.src.find("`", self.i + 1)
            if j < 0:
                self.error("unclosed backtick name")
            word = self.src[self.i + 1:j]
            self.advance(j - self.i + 1)
            return Token("IDENT", word, start)
        if ch == '"':
            if self.src.startswith('"""', self.i):
                return self.raw_string(start)
            return self.string(start)
        if ch == "'":
            return self.char(start)
        for s in SYMBOLS:
            if self.src.startswith(s, self.i):
                self.advance(len(s))
                return Token("SYM", s, start)
        self.error(f"unexpected character {ch!r}")

    def number(self, start):
        j = self.i
        src = self.src
        if src.startswith(("0x", "0X"), j):
            j += 2
            while j < len(src) and (src[j] in "0123456789abcdefABCDEF_"):
                j += 1
            text = src[self.i:j]
            self.advance(j - self.i)
            return Token("INT", int(text.replace("_", ""), 16), start)
        if src.startswith(("0b", "0B"), j):
            j += 2
            while j < len(src) and src[j] in "01_":
                j += 1
            text = src[self.i:j]
            self.advance(j - self.i)
            return Token("INT", int(text[2:].replace("_", ""), 2), start)
        while j < len(src) and (src[j].isdigit() or src[j] == "_"):
            j += 1
        is_float = False
        if j < len(src) - 1 and src[j] == "." and src[j + 1].isdigit():
            is_float = True
            j += 1
            while j < len(src) and (src[j].isdigit() or src[j] == "_"):
                j += 1
        if j < len(src) and src[j] in "eE" and (j + 1 < len(src)) and (src[j + 1].isdigit() or src[j + 1] in "+-"):
            is_float = True
            j += 1
            if src[j] in "+-":
                j += 1
            while j < len(src) and src[j].isdigit():
                j += 1
        text = src[self.i:j].replace("_", "")
        self.advance(j - self.i)
        if is_float:
            return Token("FLOAT", float(text), start)
        return Token("INT", int(text), start)

    def escape(self):
        # at backslash
        self.advance()
        c = self.peek()
        mapping = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'", "$": "$", "0": "\0"}
        if c in mapping:
            self.advance()
            return mapping[c]
        if c == "u":
            hexs = self.src[self.i + 1:self.i + 5]
            self.advance(5)
            return chr(int(hexs, 16))
        self.error(f"unknown escape \\{c}")

    def string(self, start):
        self.advance()  # opening quote
        parts = []
        buf = []
        has_template = False
        while True:
            if self.i >= len(self.src) or self.peek() == "\n":
                self.error("unclosed string", start)
            c = self.peek()
            if c == '"':
                self.advance()
                break
            if c == "\\":
                buf.append(self.escape())
                continue
            if c == "$" and (self.peek(1) == "{" or self.peek(1).isalpha() or self.peek(1) == "_"):
                has_template = True
                if buf:
                    parts.append("".join(buf))
                    buf = []
                parts.append(self.template_expr())
                continue
            buf.append(c)
            self.advance()
        if buf or not parts:
            parts.append("".join(buf))
        if not has_template:
            return Token("STRING", "".join(p for p in parts), start)
        return Token("TEMPLATE", parts, start)

    def raw_string(self, start):
        self.advance(3)
        j = self.src.find('"""', self.i)
        if j < 0:
            self.error("unclosed raw string", start)
        text = self.src[self.i:j]
        self.advance(j - self.i + 3)
        # trimIndent-like: drop first/last blank lines and common indentation
        lines = text.split("\n")
        if lines and lines[0].strip() == "":
            lines = lines[1:]
        if lines and lines[-1].strip() == "":
            lines = lines[:-1]
        indents = [len(l) - len(l.lstrip()) for l in lines if l.strip()]
        cut = min(indents) if indents else 0
        return Token("STRING", "\n".join(l[cut:] for l in lines), start)

    def template_expr(self):
        # at '$'
        loc = self.loc()
        self.advance()
        if self.peek() == "{":
            self.advance()
            depth = 1
            j = self.i
            in_str = False
            while j < len(self.src):
                c = self.src[j]
                if c == "\n":
                    break
                if c == '"':
                    in_str = not in_str
                elif not in_str:
                    if c == "{":
                        depth += 1
                    elif c == "}":
                        depth -= 1
                        if depth == 0:
                            break
                j += 1
            if j >= len(self.src) or self.src[j] != "}":
                self.error("unclosed ${ in string", loc)
            inner = self.src[self.i:j]
            sub = Lexer(inner, self.file)
            sub.line, sub.col = self.line, self.col
            toks = [t for t in sub.run() if t.kind != "NEWLINE"]
            self.advance(j - self.i + 1)
            return toks
        j = self.i
        while j < len(self.src) and (self.src[j].isalnum() or self.src[j] == "_"):
            j += 1
        name = self.src[self.i:j]
        tok_loc = self.loc()
        self.advance(j - self.i)
        kind = "KEYWORD" if name in KEYWORDS else "IDENT"
        return [Token(kind, name, tok_loc), Token("EOF", None, tok_loc)]

    def char(self, start):
        self.advance()
        if self.peek() == "\\":
            c = self.escape()
        else:
            c = self.peek()
            self.advance()
        if self.peek() != "'":
            self.error("character literal must hold exactly one character", start)
        self.advance()
        return Token("CHAR", c, start)


def tokenize(src: str, file: str = "<input>"):
    return Lexer(src, file).run()

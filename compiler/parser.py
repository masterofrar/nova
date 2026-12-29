"""Nova parser: tokens -> syntax tree (recursive descent + precedence climbing).

Newlines end statements. Inside (...) and [...] they are ignored, and a line that
starts with `.`, `?.`, `?:`, `&&` or `||` continues the previous expression.
"""
from .lexer import Token, tokenize
from .diagnostics import NovaError
from . import ast as A

ASSIGN_OPS = {"=", "+=", "-=", "*=", "/=", "%="}
CONTINUATION = {".", "?.", "?:", "&&", "||"}
MODIFIERS = {"open", "abstract", "override", "data", "sealed", "private", "protected",
             "internal", "public", "mut"}


class Parser:
    def __init__(self, tokens):
        self.toks = tokens
        self.i = 0
        self.nl_depth = [0]   # >0 => newlines are insignificant
        self.anon = []        # anonymous object classes, hoisted to the top level

    # ------------------------------------------------------------ token helpers
    @property
    def ignoring_nl(self):
        return self.nl_depth[-1] > 0

    def raw(self, k=0):
        j = min(self.i + k, len(self.toks) - 1)
        return self.toks[j]

    def peek(self, k=0):
        """k-th significant token (skipping newlines when they're insignificant)."""
        j = self.i
        n = -1
        while True:
            t = self.toks[min(j, len(self.toks) - 1)]
            if t.kind == "NEWLINE" and self.ignoring_nl:
                j += 1
                continue
            n += 1
            if n == k or t.kind == "EOF":
                return t
            j += 1

    def peek_any(self, k=0):
        """k-th token skipping ALL newlines."""
        j = self.i
        n = -1
        while True:
            t = self.toks[min(j, len(self.toks) - 1)]
            if t.kind == "NEWLINE":
                j += 1
                continue
            n += 1
            if n == k or t.kind == "EOF":
                return t
            j += 1

    def next(self):
        if self.ignoring_nl:
            self.skip_nl()
        t = self.toks[self.i]
        if t.kind != "EOF":
            self.i += 1
        return t

    def skip_nl(self):
        while self.toks[self.i].kind in ("NEWLINE",) or self.toks[self.i].is_sym(";"):
            self.i += 1

    def at_sym(self, s):
        return self.peek().is_sym(s)

    def at_kw(self, s):
        return self.peek().is_kw(s)

    def accept_sym(self, s):
        if self.at_sym(s):
            return self.next()
        return None

    def accept_kw(self, s):
        if self.at_kw(s):
            return self.next()
        return None

    def error(self, msg, tok=None):
        tok = tok or self.peek()
        raise NovaError(msg, tok.loc)

    def describe(self, t):
        if t.kind == "EOF":
            return "end of file"
        if t.kind == "NEWLINE":
            return "end of line"
        return f"'{t.value}'"

    def expect_sym(self, s):
        t = self.peek()
        if not t.is_sym(s):
            self.error(f"expected '{s}' but found {self.describe(t)}")
        return self.next()

    def expect_kw(self, s):
        t = self.peek()
        if not t.is_kw(s):
            self.error(f"expected '{s}' but found {self.describe(t)}")
        return self.next()

    SOFT_KEYWORDS = {"step", "until", "downTo", "union", "open"}

    def expect_ident(self, what="a name"):
        t = self.peek()
        if t.kind == "KEYWORD" and t.value in self.SOFT_KEYWORDS:
            return self.next()     # soft keywords work as ordinary names
        if t.kind != "IDENT":
            self.error(f"expected {what} but found {self.describe(t)}")
        return self.next()

    def push_nl(self, ignore):
        self.nl_depth.append(self.nl_depth[-1] + 1 if ignore else 0)

    def pop_nl(self):
        self.nl_depth.pop()

    def end_stmt(self):
        t = self.raw()
        if t.kind in ("NEWLINE", "EOF") or t.is_sym(";") or t.is_sym("}"):
            self.skip_nl()
            return
        self.error(f"expected end of line but found {self.describe(t)}")

    # ------------------------------------------------------------ program
    def parse_program(self):
        loc = self.raw().loc
        decls, imports = [], []
        self.skip_nl()
        while self.raw().kind != "EOF":
            if self.raw().kind == "IDENT" and self.raw().value == "extend" and self.peek(1).kind == "IDENT" \
                    and self.peek(2).is_sym("{"):
                # extend User { ... }: more members for a class (made by @macro code generators)
                kw = self.next()
                name_tok = self.expect_ident("a class name")
                cd = self.parse_class_rest(kw, "class", name_tok, set())
                cd.extend = True
                decls.append(cd)
                self.skip_nl()
                continue
            if self.at_kw("import"):
                iloc = self.next().loc
                parts = [self.expect_ident().value]
                while self.accept_sym("."):
                    if self.accept_sym("*"):
                        parts.append("*")
                        break
                    parts.append(self.expect_ident().value)
                alias = None
                if self.accept_kw("as"):
                    if parts[-1] == "*":
                        self.error("`import a.b.*` can't be renamed with `as`", self.raw())
                    alias = self.expect_ident().value
                imports.append(A.Import(iloc, parts, alias))
                self.end_stmt()
                continue
            decls.append(self.parse_decl(top=True))
            self.skip_nl()
        return A.Program(loc, hoist_nested(decls) + self.anon, imports)

    def parse_annotations(self):
        anns = []
        while self.at_sym("@") and self.peek(1).kind == "IDENT":
            self.next()
            name = self.next().value
            args = []
            if self.at_sym("(") and not self.raw().space_before:
                args = self.parse_call_args()
            anns.append((name, args))
            self.skip_nl()
        return anns

    def parse_modifiers(self):
        mods = set()
        while True:
            t = self.peek()
            if t.kind == "IDENT" and t.value == "value" and self.peek(1).is_kw("class"):
                self.next()
                mods.add("value")
                continue
            if (t.is_kw("ref") or (t.kind == "IDENT" and t.value == "shared")) and self.peek(1).is_kw("class"):
                self.next()
                mods.add("ref" if t.is_kw("ref") else "shared")     # `ref class` / `shared class`: objects with identity
                continue
            if t.kind == "IDENT" and t.value == "weak" and (self.peek(1).is_kw("var") or self.peek(1).is_kw("val")):
                self.next()
                mods.add("weak")
                continue
            if t.kind == "IDENT" and t.value in ("expect", "actual") and self.peek(1).is_kw("fun"):
                self.next()
                mods.add(t.value)
                continue
            if t.kind == "IDENT" and t.value in ("const", "lateinit") and self.peek(1).kind == "KEYWORD" \
                    and self.peek(1).value in ("val", "var", "fun"):
                self.next()
                mods.add(t.value)
                continue
            if t.kind == "IDENT" and t.value == "extern" and self.peek(1).kind == "STRING":
                self.next()
                abi = self.next()
                if abi.value not in ("C", "system"):
                    self.error('only extern "C" and extern "system" are supported', abi)
                mods.add("extern")
                mods.add("abi:" + abi.value)
                continue
            if t.kind == "IDENT" and t.value == "unsafe" and (self.peek(1).is_kw("fun") or self.peek(1).kind in ("KEYWORD", "IDENT")) \
                    and not self.peek(1).is_sym("{"):
                self.next()
                mods.add("unsafe")
                continue
            if t.kind == "IDENT" and t.value in ("lateinit", "inner"):
                nxt = self.peek(1)
                if (t.value == "lateinit" and nxt.is_kw("var")) or \
                        (t.value == "inner" and (nxt.is_kw("class") or (nxt.kind == "KEYWORD" and nxt.value in MODIFIERS))):
                    self.next()
                    mods.add(t.value)
                    continue
            if t.kind == "IDENT" and t.value in ("async", "operator", "infix", "consume"):
                nxt = self.peek(1)
                if nxt.is_kw("fun") or (nxt.kind == "KEYWORD" and nxt.value in MODIFIERS) or \
                        (nxt.kind == "IDENT" and nxt.value in ("async", "operator", "infix", "consume")):
                    self.next()
                    mods.add(t.value)
                    continue
            if t.kind == "KEYWORD" and t.value in MODIFIERS:
                # `data class`, `open class`, `mut fun` ... (only when followed by a declaration word)
                nxt = self.peek(1)
                if nxt.kind == "KEYWORD" and (nxt.value in MODIFIERS or nxt.value in ("fun", "class", "val", "var", "interface", "enum")):
                    mods.add(self.next().value)
                    continue
                if nxt.is_kw("ref") and self.peek(2).is_kw("class"):
                    mods.add(self.next().value)       # `private ref class`
                    continue
                if nxt.kind == "IDENT" and nxt.value in ("async", "operator", "infix", "consume", "inner", "unsafe",
                                                          "const", "lateinit", "value", "shared", "weak"):
                    mods.add(self.next().value)       # `open async fun`, `override operator fun`
                    continue
            break
        return mods

    def parse_decl(self, top=False, in_class=False):
        anns = self.parse_annotations()
        ctxp = None
        if self.peek().kind == "IDENT" and self.peek().value == "context" and self.peek(1).is_sym("("):
            # context(log: Logger) fun process() { ... }
            self.next()
            ctxp = self.parse_params()
            self.skip_nl()
        start = self.peek()
        mods = self.parse_modifiers()
        if ctxp is not None:
            if not self.peek().is_kw("fun"):
                self.error("context(...) goes in front of a function: context(log: Logger) fun name() { }", self.peek())
            f = self.parse_fun(mods)
            f.annotations = anns
            f.context_params = ctxp
            return f
        t = self.peek()
        if t.is_kw("fun"):
            f = self.parse_fun(mods)
            f.annotations = anns
            return f
        if in_class and t.kind == "IDENT" and t.value == "type" and self.peek(1).kind == "IDENT":
            # associated type:  `type Item` / `type Key : Comparable` (interface), `type Item = Int` (class)
            self.next()
            name_tok = self.expect_ident("a type name")
            bound = target = None
            if self.accept_sym(":"):
                bound = self.parse_type(allow_ref=False)
            if self.accept_sym("="):
                target = self.parse_type(allow_ref=False)
            return A.AssocType(t.loc, name_tok.value, bound, target)
        if t.is_kw("class") or t.is_kw("interface"):
            c = self.parse_class(mods)
            c.annotations = anns
            return c
        if t.is_kw("enum"):
            en = self.parse_enum()
            en.annotations = anns
            return en
        if t.is_kw("object") and (top or in_class):
            # object Name { ... }  ==  a class whose members are all static
            self.next()
            name_tok = self.expect_ident("an object name")
            if self.at_sym(":"):
                # object Empty : Shape()  ==  a stateless singleton value of a class
                return self.parse_class_rest(t, "class", name_tok, mods | {"object_value"})
            self.expect_sym("{")
            self.push_nl(False)
            self.skip_nl()
            members = []
            while not self.at_sym("}"):
                if self.peek().kind == "EOF":
                    self.error("missing '}' at end of object", name_tok)
                members.append(self.parse_decl(in_class=True))
                self.skip_nl()
            self.pop_nl()
            self.expect_sym("}")
            od = A.ClassDecl(t.loc, name_tok.value, "class", [], None, [], [],
                             [A.Companion(t.loc, members)], {"object"} | mods)
            od.annotations = anns
            return od
        if t.is_kw("union"):
            un = self.parse_union()
            un.annotations = anns
            return un
        if t.kind == "IDENT" and t.value == "typealias" and top:
            self.next()
            name_tok = self.expect_ident("an alias name")
            self.expect_sym("=")
            return A.TypeAlias(t.loc, name_tok.value, self.parse_type(allow_ref=False))
        if t.is_kw("val") or t.is_kw("var"):
            v = self.parse_var_decl()
            if isinstance(v, A.FunDecl):
                if not top:
                    self.error("extension properties must be declared at the top level", t)
                return v
            if in_class:
                pd = A.PropDecl(v.loc, v.name, v.type, v.init, v.mutable, mods)
                pd.annotations = anns
                pd.delegate = getattr(v, "delegate", None)
                v.const = "const" in mods
                self.parse_accessors(pd)
                return pd
            v.const = "const" in mods
            tv = A.TopVal(v.loc, v, const="const" in mods)
            tv.modifiers = set(mods)
            return tv
        if in_class and t.is_kw("companion"):
            self.next()
            self.accept_kw("object")
            self.expect_sym("{")
            self.push_nl(False)
            self.skip_nl()
            members = []
            while not self.at_sym("}"):
                if self.peek().kind == "EOF":
                    self.error("missing '}' at end of companion", t)
                members.append(self.parse_decl(in_class=True))
                self.skip_nl()
            self.pop_nl()
            self.expect_sym("}")
            return A.Companion(t.loc, members)
        if in_class and t.is_kw("init"):
            self.next()
            return A.InitBlock(t.loc, self.parse_block())
        if in_class and t.kind == "IDENT" and t.value == "deinit" and self.peek(1).is_sym("{"):
            self.next()
            f = A.FunDecl(t.loc, "deinit", [], None, self.parse_block(), modifiers={"mut"})
            f.is_deinit = True
            return f
        self.error(f"expected a declaration (fun, class, val, ...) but found {self.describe(t)}", start)

    def parse_accessors(self, pd):
        """Optional `get() = expr`, `get() { }`, `set(value) { }` after a property."""
        for _ in range(2):
            j = self.i
            while self.toks[j].kind == "NEWLINE":
                j += 1
            t = self.toks[j]
            if not (t.kind == "IDENT" and t.value in ("get", "set") and self.toks[j + 1].is_sym("(")):
                return
            self.i = j
            self.next()
            self.expect_sym("(")
            if t.value == "get":
                self.expect_sym(")")
                if pd.getter is not None:
                    self.error("this property already has a getter", t)
                if self.accept_sym("="):
                    self.skip_nl_if_ignoring()
                    pd.getter = self.parse_expr()
                else:
                    pd.getter = self.parse_block()
            else:
                pname = self.expect_ident("the setter's parameter name").value
                self.expect_sym(")")
                if not pd.mutable:
                    self.error("a `val` can't have a setter; declare it with `var`", t)
                if self.accept_sym("="):
                    e = self.parse_expr()
                    body = A.Block(e.loc, [A.ExprStmt(e.loc, e)])
                else:
                    body = self.parse_block()
                pd.setter = (pname, body)

    def parse_type_params(self):
        params = []
        self.last_variance = {}
        if self.accept_sym("<"):
            self.push_nl(True)
            while True:
                t = self.peek()
                var = None
                if (t.kind == "IDENT" and t.value == "out") or t.is_kw("in"):
                    if self.peek(1).kind == "IDENT":
                        var = self.next().value      # `out T`: produced only; `in T`: consumed only
                const_tok = None
                if t.is_kw("const") or (t.kind == "IDENT" and t.value == "const" and self.peek(1).kind == "IDENT"):
                    const_tok = self.next()           # `const N: Int`: a number known at compile time
                name = self.expect_ident("a type parameter").value
                if var:
                    self.last_variance[name] = var
                bound = None
                if const_tok is not None:
                    self.expect_sym(":")
                    it = self.parse_type()
                    if it.name != "Int":
                        self.error("a const type parameter is an Int: <const N: Int>", const_tok)
                    bound = A.TypeRef(const_tok.loc, "#const")
                elif self.accept_sym(":"):
                    bound = self.parse_type()
                params.append((name, bound))
                if not self.accept_sym(","):
                    break
            self.expect_sym(">")
            self.pop_nl()
        return params

    def parse_fun(self, mods):
        loc = self.expect_kw("fun").loc
        tparams = self.parse_type_params()
        receiver = None
        # extension? Type '.' name
        save = self.i
        if self.peek().kind == "IDENT":
            try:
                rt = self.parse_type(allow_ref=False)
                if self.at_sym(".") and self.peek(1).kind == "IDENT":
                    self.next()
                    receiver = rt
                else:
                    self.i = save
            except NovaError:
                self.i = save
        name = self.expect_ident("a function name").value
        params = self.parse_params()
        ret = None
        if self.accept_sym(":"):
            ret = self.parse_type()
        body = None
        if self.at_sym("="):
            self.next()
            self.skip_nl()
            body = self.parse_expr()
        elif self.at_sym("{"):
            body = self.parse_block()
        return A.FunDecl(loc, name, params, ret, body, tparams, receiver, mods)

    def parse_params(self, ctor=False):
        self.expect_sym("(")
        self.push_nl(True)
        params = []
        while not self.at_sym(")"):
            anns = self.parse_annotations()
            vis = "public"
            t = self.peek()
            if t.kind == "KEYWORD" and t.value in ("private", "protected", "internal", "public"):
                vis = self.next().value
            pmods = set()
            while ctor and self.peek().kind == "KEYWORD" and self.peek().value in ("override", "open"):
                pmods.add(self.next().value)
            prop = None
            if ctor and (self.at_kw("val") or self.at_kw("var")):
                prop = self.next().value
            vararg = False
            if self.peek().kind == "IDENT" and self.peek().value == "vararg":
                self.next()
                vararg = True
            nt = self.expect_ident("a parameter name")
            ty = None
            if self.accept_sym(":"):
                ty = self.parse_type()
            elif not ctor or True:
                self.error(f"parameter '{nt.value}' needs a type, e.g. {nt.value}: Int", nt)
            default = None
            if self.accept_sym("="):
                default = self.parse_expr()
            prm = A.Param(nt.value, ty, default, nt.loc, prop, vararg, vis, pmods)
            prm.annotations = anns
            params.append(prm)
            if not self.accept_sym(","):
                break
        self.expect_sym(")")
        self.pop_nl()
        return params

    def parse_secondary_ctor(self, cls_name, n, members):
        """constructor(p) : this(args) { body }  ==>
           companion fun __ctorN(p): C { var __o = C(args); __o.__secN(p); return __o }"""
        loc = self.next().loc
        params = self.parse_params()
        dargs = []
        if self.accept_sym(":"):
            t = self.peek()
            if not t.is_kw("this"):
                self.error("a secondary constructor must call the primary one: constructor(...) : this(...)", t)
            self.next()
            dargs = self.parse_call_args()
        body = None
        if self.at_sym("{"):
            body = self.parse_block()
        ret = A.TypeRef(loc, cls_name)
        stmts = [A.VarDecl(loc, "__o", None, A.Call(loc, A.Name(loc, cls_name), dargs), True)]
        if body is not None and body.stmts:
            sec = A.FunDecl(loc, f"__sec{n}", [A.Param(p.name, p.type, None, p.loc) for p in params], None, body,
                            modifiers={"mut", "private"})
            members.append(sec)
            stmts.append(A.ExprStmt(loc, A.Call(loc, A.Member(loc, A.Name(loc, "__o"), f"__sec{n}"),
                                                [A.Arg(A.Name(loc, p.name)) for p in params])))
        stmts.append(A.Return(loc, A.Name(loc, "__o")))
        f = A.FunDecl(loc, f"__ctor{n}", params, ret, A.Block(loc, stmts))
        f.secondary_ctor = True
        return f

    def parse_class(self, mods):
        kw = self.next()
        kind = kw.value
        name_tok = self.expect_ident("a class name")
        return self.parse_class_rest(kw, kind, name_tok, mods)

    def parse_class_rest(self, kw, kind, name_tok, mods):
        tparams = self.parse_type_params()
        variance = dict(self.last_variance)
        params = []
        if kind == "class" and self.at_sym("(") :
            params = self.parse_params(ctor=True)
        base, base_args, ifaces = None, [], []
        if self.accept_sym(":"):
            while True:
                tr = self.parse_type(allow_ref=False)
                if self.at_sym("(") and kind == "class":
                    if base is not None:
                        self.error("a class can extend only one base class", self.peek())
                    base = tr
                    base_args = self.parse_call_args()
                else:
                    ifaces.append(tr)
                    if self.peek().kind == "IDENT" and self.peek().value == "by":
                        self.next()           # `: Printer by impl`: forward the interface to impl
                        nt = self.expect_ident("the name of the property to delegate to")
                        tr.delegate = A.Name(nt.loc, nt.value)
                if not self.accept_sym(","):
                    break
        members = []
        secondary = []
        if self.raw().is_sym("{") or (self.peek().is_sym("{")):
            self.expect_sym("{")
            self.push_nl(False)
            self.skip_nl()
            while not self.at_sym("}"):
                if self.peek().kind == "EOF":
                    self.error("missing '}' at end of class", kw)
                if self.peek().kind == "IDENT" and self.peek().value == "constructor" and self.peek(1).is_sym("("):
                    secondary.append(self.parse_secondary_ctor(name_tok.value, len(secondary) + 1, members))
                else:
                    members.append(self.parse_decl(in_class=True))
                self.skip_nl()
            if secondary:
                comp = next((m for m in members if isinstance(m, A.Companion)), None)
                if comp is None:
                    comp = A.Companion(kw.loc, [])
                    members.append(comp)
                comp.members.extend(secondary)
            self.pop_nl()
            self.expect_sym("}")
        if kind == "interface":
            mods = mods | {"abstract"}
        cd = A.ClassDecl(kw.loc, name_tok.value, kind, params, base, base_args, ifaces, members, mods, tparams)
        cd.variance = variance
        return cd

    def parse_enum(self):
        loc = self.expect_kw("enum").loc
        self.expect_kw("class")
        name = self.expect_ident("an enum name").value
        params = self.parse_params(ctor=True) if self.at_sym("(") else []
        ifaces = []
        if self.accept_sym(":"):
            while True:
                ifaces.append(self.parse_type(allow_ref=False))
                if not self.accept_sym(","):
                    break
        self.expect_sym("{")
        self.push_nl(True)
        cases, case_args, case_bodies = [], {}, {}
        while self.peek().kind == "IDENT":
            cname = self.next().value
            cases.append(cname)
            if self.at_sym("("):
                case_args[cname] = self.parse_call_args()
            if self.at_sym("{"):
                # PLUS { override fun apply(a: Int, b: Int) = a + b }
                self.next()
                self.push_nl(False)
                self.skip_nl()
                body = []
                while not self.at_sym("}"):
                    if self.peek().kind == "EOF":
                        self.error(f"missing '}}' at end of {cname}", self.peek())
                    body.append(self.parse_decl(in_class=True))
                    self.skip_nl()
                self.pop_nl()
                self.expect_sym("}")
                case_bodies[cname] = body
            if not self.accept_sym(","):
                break
        members = []
        self.pop_nl()
        while self.toks[self.i].kind == "NEWLINE":
            self.i += 1
        if self.toks[self.i].is_sym(";"):
            self.i += 1
            self.push_nl(False)
            self.skip_nl()
            while not self.at_sym("}"):
                if self.peek().kind == "EOF":
                    self.error("missing '}' at end of enum", self.peek())
                members.append(self.parse_decl(in_class=True))
                self.skip_nl()
            self.pop_nl()
        self.push_nl(True)
        self.expect_sym("}")
        self.pop_nl()
        en = A.EnumDecl(loc, name, cases, params, case_args, members, ifaces)
        en.case_bodies = case_bodies
        return en

    def parse_union(self):
        loc = self.expect_kw("union").loc
        name = self.expect_ident("a union name").value
        self.expect_sym("=")
        members = [self.parse_type(allow_ref=False)]
        while self.accept_sym("|"):
            members.append(self.parse_type(allow_ref=False))
        return A.UnionDecl(loc, name, members)

    # ------------------------------------------------------------ types
    def parse_type(self, allow_ref=True):
        t = self.peek()
        ref = None
        if allow_ref and t.is_kw("ref"):
            self.next()
            ref = "ref"
        elif allow_ref and t.is_kw("mut") and self.peek(1).is_kw("ref"):
            self.next()
            self.next()
            ref = "mut"
        t = self.peek()
        if t.is_sym("("):
            # function type (A, B) -> C
            self.next()
            self.push_nl(True)
            ps = []
            while not self.at_sym(")"):
                ps.append(self.parse_type())
                if not self.accept_sym(","):
                    break
            self.expect_sym(")")
            self.pop_nl()
            if not self.at_sym("->") and len(ps) == 1:
                # (Type) or (Type)?  -- grouping, e.g. ((Int) -> Int)?
                tr = ps[0]
                if self.raw().is_sym("?") and not self.raw().space_before:
                    self.next()
                    tr.nullable = True
                return tr
            self.expect_sym("->")
            ret = self.parse_type()
            tr = A.TypeRef(t.loc, "(fn)", [], False, ref, ps, ret)
            return tr
        if t.kind == "INT":
            self.next()                     # Array<Int, 16>: a size in a type
            return A.TypeRef(t.loc, f"#{t.value}")
        name_tok = self.expect_ident("a type")
        name = name_tok.value
        # Outer.Inner (nested types start with a capital letter; `fun String.foo` stays an extension)
        while self.raw().is_sym(".") and self.toks[self.i + 1].kind == "IDENT" \
                and self.toks[self.i + 1].value[:1].isupper() and not self.toks[self.i + 2].is_sym("("):
            self.next()
            name += "." + self.next().value
        args = []
        if self.at_sym("<") and not self.raw().space_before:
            self.next()
            self.push_nl(True)
            while True:
                if self.peek().kind == "IDENT" and self.peek(1).is_sym("="):
                    # Container<Item = Int>: an associated type by name
                    an = self.next().value
                    self.next()
                    at = self.parse_type()
                    at.assoc_name = an
                    args.append(at)
                else:
                    args.append(self.parse_type())
                if not self.accept_sym(","):
                    break
            self.expect_sym(">")
            self.pop_nl()
        nullable = False
        if self.raw().is_sym("?") and not self.raw().space_before:
            self.next()
            nullable = True
        return A.TypeRef(name_tok.loc, name, args, nullable, ref)

    # ------------------------------------------------------------ statements
    def parse_block(self):
        lb = self.expect_sym("{")
        self.push_nl(False)
        self.skip_nl()
        stmts = []
        while not self.at_sym("}"):
            if self.peek().kind == "EOF":
                self.error("missing '}' to close this block", lb)
            stmts.append(self.parse_stmt())
            self.end_stmt()
        self.pop_nl()
        self.expect_sym("}")
        return A.Block(lb.loc, stmts)

    def parse_body(self):
        """Block, or a single statement wrapped in a block."""
        if self.at_sym("{"):
            return self.parse_block()
        self.push_nl(False)
        s = self.parse_stmt()
        self.pop_nl()
        return A.Block(s.loc, [s])

    def parse_var_decl(self):
        kw = self.next()
        if self.peek().kind == "IDENT" and kw.value == "val":
            # extension property:  val Type.name: T get() = ...
            save = self.i
            try:
                rt = self.parse_type(allow_ref=False)
                is_ext = self.at_sym(".") and self.peek(1).kind == "IDENT"
            except NovaError:
                is_ext = False
            if is_ext:
                self.next()
                name = self.expect_ident("a property name")
                self.expect_sym(":")
                ty = self.parse_type(allow_ref=False)
                self.skip_nl_if_ignoring()
                g = self.peek()
                if not (g.kind == "IDENT" and g.value == "get"):
                    while self.raw().kind == "NEWLINE":
                        self.i += 1
                    g = self.peek()
                if not (g.kind == "IDENT" and g.value == "get"):
                    self.error("an extension property needs a getter: val Type.name: T get() = ...", g)
                self.next()
                self.expect_sym("(")
                self.expect_sym(")")
                if self.accept_sym("="):
                    self.skip_nl_if_ignoring()
                    body = self.parse_expr()
                else:
                    body = self.parse_block()
                f = A.FunDecl(kw.loc, name.value, [], ty, body, receiver=rt)
                f.ext_prop = True
                return f
            self.i = save
        if self.at_sym("("):
            # val (a, b) = expr
            self.next()
            names = []
            while True:
                names.append(self.expect_ident("a name (or _)").value)
                if not self.accept_sym(","):
                    break
            self.expect_sym(")")
            self.expect_sym("=")
            self.skip_nl_if_ignoring()
            return A.Destructure(kw.loc, names, self.parse_expr(), kw.value == "var")
        name = self.expect_ident("a variable name")
        ty = None
        if self.accept_sym(":"):
            ty = self.parse_type(allow_ref=False)
        init = None
        delegate = None
        if self.accept_sym("="):
            self.skip_nl_if_ignoring()
            init = self.parse_expr()
        elif self.peek().kind == "IDENT" and self.peek().value == "by":
            self.next()                       # `val x by lazy { ... }`
            self.skip_nl_if_ignoring()
            delegate = self.parse_expr()
        v = A.VarDecl(kw.loc, name.value, ty, init, kw.value == "var")
        v.delegate = delegate
        return v

    def skip_nl_if_ignoring(self):
        if self.raw().kind == "NEWLINE":
            self.skip_nl()

    def parse_stmt(self):
        t = self.peek()
        label = None
        if t.kind == "LABEL":
            label = self.next().value
            t = self.peek()
            if not (t.is_kw("for") or t.is_kw("while") or t.is_kw("do")):
                self.error("a label can only be placed on a loop", t)
        if t.is_kw("val") or t.is_kw("var"):
            return self.parse_var_decl()
        if t.is_kw("fun"):
            return A.LocalFun(t.loc, self.parse_fun(set()))
        if t.kind == "IDENT" and t.value in ("yield", "yieldAll"):
            nt = self.peek(1)
            if not (nt.kind in ("NEWLINE", "EOF") or nt.is_sym("=") or nt.is_sym(".") or nt.is_sym("}")
                    or nt.is_sym("+=") or nt.is_sym("-=")):
                self.next()
                return A.Yield(t.loc, self.parse_expr(), t.value == "yieldAll")
        if t.kind == "IDENT" and t.value == "defer" and (self.peek(1).is_sym("{")):
            self.next()
            return A.Defer(t.loc, self.parse_block())
        if t.is_kw("return"):
            self.next()
            label = None
            if self.raw().is_sym("@"):
                # return@name value  -- leave the lambda that was passed to `name`
                self.next()
                label = self.expect_ident("a label after 'return@'").value
            val = None
            nt = self.raw()
            if not (nt.kind in ("NEWLINE", "EOF") or nt.is_sym("}") or nt.is_sym(";")):
                val = self.parse_expr()
            r = A.Return(t.loc, val)
            r.label = label
            return r
        if t.is_kw("break") or t.is_kw("continue"):
            self.next()
            lbl = None
            if self.raw().is_sym("@") and not self.raw().space_before:
                self.next()
                lbl = self.expect_ident("a loop label").value
            return (A.Break if t.value == "break" else A.Continue)(t.loc, lbl)
        if t.is_kw("while"):
            self.next()
            self.expect_sym("(")
            self.push_nl(True)
            cond = self.parse_expr()
            self.expect_sym(")")
            self.pop_nl()
            body = self.parse_body()
            return A.While(t.loc, cond, body, label)
        if t.is_kw("do"):
            self.next()
            body = self.parse_block()
            self.expect_kw("while")
            self.expect_sym("(")
            self.push_nl(True)
            cond = self.parse_expr()
            self.expect_sym(")")
            self.pop_nl()
            return A.While(t.loc, cond, body, label, do_while=True)
        if t.is_kw("for"):
            self.next()
            self.expect_sym("(")
            self.push_nl(True)
            idx = None
            names = None
            if self.at_sym("("):
                self.next()
                names = [self.expect_ident("a name (or _)").value]
                while self.accept_sym(","):
                    names.append(self.expect_ident("a name (or _)").value)
                self.expect_sym(")")
                if len(names) < 2:
                    self.error("destructuring needs at least two names, e.g. for ((k, v) in map)", t)
                idx, var = names[0], names[1]
            else:
                var = self.expect_ident("a loop variable").value
            self.expect_kw("in")
            it = self.parse_expr()
            self.expect_sym(")")
            self.pop_nl()
            body = self.parse_body()
            f = A.For(t.loc, var, it, body, label, idx)
            f.names = names
            return f
        e = self.parse_expr()
        nt = self.peek()
        if nt.kind == "SYM" and nt.value in ASSIGN_OPS:
            self.next()
            self.skip_nl_if_ignoring()
            v = self.parse_expr()
            return A.Assign(nt.loc, e, nt.value, v)
        if nt.kind == "SYM" and nt.value in ("++", "--"):
            self.next()
            return A.Assign(nt.loc, e, "+=" if nt.value == "++" else "-=", A.IntLit(nt.loc, 1))
        return A.ExprStmt(e.loc, e)

    # ------------------------------------------------------------ expressions
    def parse_expr(self):
        return self.parse_or()

    def infix_peek(self):
        """Next token for an infix operator; a newline followed by a continuation op is skipped."""
        t = self.raw()
        if t.kind == "NEWLINE":
            if self.ignoring_nl:
                return self.peek()
            nxt = self.peek_any()
            if nxt.kind == "SYM" and nxt.value in CONTINUATION:
                return nxt
            return t
        return t

    def take_infix(self):
        if self.raw().kind == "NEWLINE":
            self.skip_nl()
        return self.next()

    def parse_or(self):
        left = self.parse_and()
        while self.infix_peek().is_sym("||"):
            op = self.take_infix()
            self.skip_nl()
            left = A.Binary(op.loc, "||", left, self.parse_and())
        return left

    def parse_and(self):
        left = self.parse_equality()
        while self.infix_peek().is_sym("&&"):
            op = self.take_infix()
            self.skip_nl()
            left = A.Binary(op.loc, "&&", left, self.parse_equality())
        return left

    def parse_equality(self):
        left = self.parse_comparison()
        while self.infix_peek().kind == "SYM" and self.infix_peek().value in ("==", "!="):
            op = self.take_infix()
            left = A.Binary(op.loc, op.value, left, self.parse_comparison())
        return left

    def parse_comparison(self):
        left = self.parse_named_check()
        while self.infix_peek().kind == "SYM" and self.infix_peek().value in ("<", ">", "<=", ">="):
            op = self.take_infix()
            left = A.Binary(op.loc, op.value, left, self.parse_named_check())
        return left

    def parse_named_check(self):
        left = self.parse_elvis()
        while True:
            t = self.infix_peek()
            if t.is_kw("is"):
                self.take_infix()
                tr = self.parse_type(allow_ref=False)
                left = A.IsExpr(t.loc, left, tr)
                if self.at_sym("(") and not tr.nullable:
                    left.pattern = self.parse_class_pattern(tr, t.loc)   # x is Point(a, b)
            elif t.is_sym("!") and self.peek(1).is_kw("is") and t.kind != "NEWLINE":
                self.next()
                self.next()
                left = A.IsExpr(t.loc, left, self.parse_type(allow_ref=False), negated=True)
            elif t.is_kw("in"):
                self.take_infix()
                left = A.Binary(t.loc, "in", left, self.parse_elvis())
            elif t.is_sym("!") and self.peek(1).is_kw("in") and t.kind != "NEWLINE":
                self.next()
                self.next()
                left = A.Unary(t.loc, "!", A.Binary(t.loc, "in", left, self.parse_elvis()))
            else:
                return left

    def parse_elvis(self):
        left = self.parse_infix_fn()
        while self.infix_peek().is_sym("?:"):
            op = self.take_infix()
            self.skip_nl()
            left = A.Elvis(op.loc, left, self.parse_infix_fn())
        return left

    def parse_infix_fn(self):
        left = self.parse_range()
        while True:
            t = self.infix_peek()
            if t.is_kw("until") or t.is_kw("downTo"):
                self.take_infix()
                right = self.parse_range()
                left = A.RangeExpr(t.loc, left, right, t.value)
            elif t.is_kw("step") and isinstance(left, A.RangeExpr):
                self.take_infix()
                left.step = self.parse_range()
            elif t.kind == "IDENT" and self.raw() is t:
                # infix call: `a to b`, `x shl 2`, `v dot w`  ==  a.to(b)
                self.next()
                self.skip_nl_if_ignoring()
                right = self.parse_range()
                if t.value == "to":
                    left = A.Call(t.loc, A.Name(t.loc, "Pair"), [A.Arg(left), A.Arg(right)])
                else:
                    call = A.Call(t.loc, A.Member(t.loc, left, t.value), [A.Arg(right)])
                    call.infix = True
                    left = call
            else:
                return left

    def parse_range(self):
        left = self.parse_additive()
        t = self.infix_peek()
        if t.is_sym(".."):
            self.take_infix()
            left = A.RangeExpr(t.loc, left, self.parse_additive(), "..")
        return left

    def parse_additive(self):
        left = self.parse_mult()
        while self.infix_peek().kind == "SYM" and self.infix_peek().value in ("+", "-"):
            op = self.take_infix()
            self.skip_nl()          # `a +` at the end of a line continues on the next
            left = A.Binary(op.loc, op.value, left, self.parse_mult())
        return left

    def parse_mult(self):
        left = self.parse_as()
        while self.infix_peek().kind == "SYM" and self.infix_peek().value in ("*", "/", "%"):
            op = self.take_infix()
            self.skip_nl()
            left = A.Binary(op.loc, op.value, left, self.parse_as())
        return left

    def parse_as(self):
        left = self.parse_prefix()
        while self.infix_peek().is_kw("as"):
            t = self.take_infix()
            safe = False
            if self.raw().is_sym("?") and not self.raw().space_before:
                self.next()
                safe = True
            left = A.AsExpr(t.loc, left, self.parse_type(allow_ref=False), safe)
        return left

    def parse_prefix(self):
        t = self.peek()
        if t.kind == "SYM" and t.value in ("-", "!", "+"):
            self.next()
            operand = self.parse_prefix()
            if t.value == "-" and isinstance(operand, A.IntLit):
                operand.value = -operand.value
                return operand
            if t.value == "-" and isinstance(operand, A.FloatLit):
                operand.value = -operand.value
                return operand
            if t.value == "+":
                return operand
            return A.Unary(t.loc, t.value, operand)
        return self.parse_postfix()

    def parse_call_args(self):
        self.expect_sym("(")
        self.push_nl(True)
        args = []
        while not self.at_sym(")"):
            name = None
            ref = None
            if self.peek().kind == "IDENT" and self.peek(1).is_sym("="):
                name = self.next().value
                self.next()
            if self.at_kw("ref"):
                self.next()
                ref = "ref"
            elif self.at_kw("mut") and self.peek(1).is_kw("ref"):
                self.next()
                self.next()
                ref = "mut"
            args.append(A.Arg(self.parse_expr(), name, ref))
            if not self.accept_sym(","):
                break
        self.expect_sym(")")
        self.pop_nl()
        return args

    def parse_postfix(self):
        e = self.parse_primary()
        while True:
            t = self.infix_peek()
            if t.kind == "NEWLINE":
                return e
            if t.is_sym(".") or t.is_sym("?."):
                self.take_infix()
                self.skip_nl()
                nt = self.peek()
                if nt.kind in ("IDENT", "KEYWORD"):
                    name = self.next()
                else:
                    self.error(f"expected a member name after '{t.value}'")
                e = A.Member(name.loc, e, name.value, safe=(t.value == "?."))
                continue
            if t.is_sym("(") and not self.raw().space_before and self.raw() is t:
                args = self.parse_call_args()
                e = A.Call(t.loc, e, args)
                if self.raw().is_sym("{") and self.trailing_lambda_ok(e):
                    e.args.append(A.Arg(self.parse_lambda()))
                continue
            if t.is_sym("{") and self.raw() is t and self.trailing_lambda_ok(e):
                lam = self.parse_lambda()
                if isinstance(e, A.Call):
                    e.args.append(A.Arg(lam))
                else:
                    e = A.Call(t.loc, e, [A.Arg(lam)])
                continue
            if t.is_sym("[") and self.raw() is t and not t.space_before:
                self.next()
                self.push_nl(True)
                idx = self.parse_expr()
                self.expect_sym("]")
                self.pop_nl()
                e = A.Index(t.loc, e, idx)
                continue
            if t.is_sym("!!") and self.raw() is t:
                self.next()
                e = A.NotNull(t.loc, e)
                continue
            if t.is_sym("?") and self.raw() is t and not t.space_before:
                self.next()
                e = A.Try(t.loc, e)
                continue
            if t.is_sym("<") and self.raw() is t and not t.space_before and isinstance(e, (A.Name, A.Member)) and self.looks_like_type_args():
                # explicit type args: foo<Int>(...)
                self.next()
                targs = []
                while True:
                    targs.append(self.parse_type(allow_ref=False))
                    if not self.accept_sym(","):
                        break
                self.expect_sym(">")
                args = self.parse_call_args()
                e = A.Call(t.loc, e, args, targs)
                continue
            return e

    def looks_like_type_args(self):
        # name<Type, Type>(  -- scan for matching '>' followed by '('
        depth = 0
        j = self.i
        while j < len(self.toks):
            t = self.toks[j]
            if t.is_sym("<"):
                depth += 1
            elif t.is_sym(">"):
                depth -= 1
                if depth == 0:
                    return j + 1 < len(self.toks) and self.toks[j + 1].is_sym("(")
            elif t.kind in ("IDENT",) or t.is_sym(",") or t.is_sym("?"):
                pass
            elif depth > 0 and t.kind == "INT":
                pass                      # squares<5>(): a const type argument
            elif depth > 0 and t.is_sym(".") and j + 1 < len(self.toks) and self.toks[j + 1].kind == "IDENT" \
                    and self.toks[j + 1].value[:1].isupper():
                pass                      # C.Item, Outer.Inner
            elif depth > 0 and (t.is_sym("(") or t.is_sym(")") or t.is_sym("->")):
                pass
            else:
                return False
            j += 1
        return False

    def trailing_lambda_ok(self, e):
        return isinstance(e, (A.Name, A.Member, A.Call))

    def parse_lambda(self):
        lb = self.expect_sym("{")
        params = []
        # detect "a, b ->" or "a: Int ->" or "(a, b) ->"
        j = self.i
        toks = self.toks
        while toks[j].kind == "NEWLINE":
            j += 1
        k = j
        has_arrow = False
        depth = 0
        while k < len(toks):
            t = toks[k]
            if t.is_sym("->") and depth == 0:
                has_arrow = True
                break
            if t.is_sym("<") or t.is_sym("("):
                depth += 1
            elif t.is_sym(">") or t.is_sym(")"):
                depth -= 1
            elif not (t.kind == "IDENT" or t.is_sym(",") or t.is_sym(":") or t.is_sym("?") or t.kind == "NEWLINE"):
                break
            k += 1
        if has_arrow:
            self.push_nl(True)
            while not self.at_sym("->"):
                nt = self.expect_ident("a lambda parameter")
                ty = None
                if self.accept_sym(":"):
                    ty = self.parse_type()
                params.append(A.Param(nt.value, ty, None, nt.loc))
                if not self.accept_sym(","):
                    break
            self.expect_sym("->")
            self.pop_nl()
        self.push_nl(False)
        self.skip_nl()
        stmts = []
        while not self.at_sym("}"):
            if self.peek().kind == "EOF":
                self.error("missing '}' to close this lambda", lb)
            stmts.append(self.parse_stmt())
            self.end_stmt()
        self.pop_nl()
        self.expect_sym("}")
        lam = A.Lambda(lb.loc, params, A.Block(lb.loc, stmts), implicit_it=not has_arrow)
        return lam

    def parse_primary(self):
        t = self.peek()
        k = t.kind
        if k == "IDENT" and t.value == "unsafe" and self.peek(1).is_sym("{"):
            self.next()
            return A.UnsafeBlock(t.loc, self.parse_block())
        if t.is_sym("::"):
            self.next()
            return A.FunRef(t.loc, self.expect_ident("a function name after ::").value)
        if k == "INT":
            self.next()
            return A.IntLit(t.loc, t.value)
        if k == "FLOAT":
            self.next()
            return A.FloatLit(t.loc, t.value)
        if k == "STRING":
            self.next()
            return A.StrLit(t.loc, t.value)
        if k == "CHAR":
            self.next()
            return A.CharLit(t.loc, t.value)
        if k == "TEMPLATE":
            self.next()
            parts = []
            for p in t.value:
                if isinstance(p, str):
                    parts.append(p)
                else:
                    sub = Parser(p if p[-1].kind == "EOF" else p + [Token("EOF", None, t.loc)])
                    sub.nl_depth = [1]
                    e = sub.parse_expr()
                    if sub.peek().kind != "EOF":
                        sub.error("unexpected text inside ${...}")
                    parts.append(e)
            return A.Template(t.loc, parts)
        if k == "KEYWORD" and t.value in self.SOFT_KEYWORDS and t.value != "union":
            self.next()
            return A.Name(t.loc, t.value)
        if k == "IDENT":
            nt = self.peek(1)
            if nt.kind in ("STRING", "TEMPLATE") and not nt.space_before:
                # tagged template: sql"select ... where id = $id"  ==  sql(Template(...))
                self.next()
                lit = self.parse_primary()
                parts = [lit.value] if isinstance(lit, A.StrLit) else lit.parts
                return A.Call(t.loc, A.Name(t.loc, t.value), [A.Arg(A.TemplateValue(lit.loc, parts))])
            if self.peek(1).is_sym("::") and self.peek(2).is_kw("class"):
                # Point::class, T::class
                self.next(); self.next(); self.next()
                return A.ClassLit(t.loc, A.TypeRef(t.loc, t.value, []))
            self.next()
            return A.Name(t.loc, t.value)
        if k == "KEYWORD":
            v = t.value
            if v in ("true", "false"):
                self.next()
                return A.BoolLit(t.loc, v == "true")
            if v == "null":
                self.next()
                return A.NullLit(t.loc)
            if v == "this":
                self.next()
                return A.This(t.loc)
            if v in ("return", "break", "continue"):
                # `x ?: return`, `?: break`: a jump used as a value
                saved_depth = self.nl_depth
                self.nl_depth = saved_depth + [0]
                st = self.parse_stmt()
                self.nl_depth = saved_depth
                return A.JumpExpr(t.loc, st)
            if v == "object" and self.peek(1).is_sym(":"):
                # anonymous object:  object : Greeter { override fun greet() = ... }
                self.next()
                name_tok = Token("IDENT", f"__Anon{len(self.anon) + 1}", t.loc)
                saved_depth = self.nl_depth
                self.nl_depth = [0]
                cd = self.parse_class_rest(t, "class", name_tok, {"anon"})
                self.nl_depth = saved_depth
                cd.display = "<anonymous object>"
                cd.short = "object"
                self.anon.append(cd)
                return A.ObjectExpr(t.loc, cd)
            if v == "super":
                self.next()
                sup = A.Super(t.loc)
                if self.raw().is_sym("<"):
                    self.next()
                    sup.qual = self.expect_ident("an interface name").value
                    self.expect_sym(">")
                return sup
            if v == "if":
                return self.parse_if()
            if v == "when":
                return self.parse_when()
        if t.is_sym("("):
            self.next()
            self.push_nl(True)
            e = self.parse_expr()
            self.expect_sym(")")
            self.pop_nl()
            return e
        if t.is_sym("["):
            self.next()
            self.push_nl(True)
            items = []
            while not self.at_sym("]"):
                items.append(self.parse_expr())
                if not self.accept_sym(","):
                    break
            self.expect_sym("]")
            self.pop_nl()
            return A.ListLit(t.loc, items)
        if t.is_sym("{"):
            return self.parse_lambda()
        self.error(f"expected an expression but found {self.describe(t)}")

    def parse_if(self):
        t = self.expect_kw("if")
        self.expect_sym("(")
        self.push_nl(True)
        cond = self.parse_expr()
        self.expect_sym(")")
        self.pop_nl()
        then = self.parse_body()
        els = None
        # `else` may be on the next line
        j = self.i
        while self.toks[j].kind == "NEWLINE":
            j += 1
        if self.toks[j].is_kw("else"):
            self.i = j
            self.next()
            if self.at_kw("if"):
                els = self.parse_if()
            else:
                els = self.parse_body()
        return A.IfExpr(t.loc, cond, then, els)

    def parse_when(self):
        t = self.expect_kw("when")
        subject = None
        if self.at_sym("("):
            self.next()
            self.push_nl(True)
            subject = self.parse_expr()
            self.expect_sym(")")
            self.pop_nl()
        self.expect_sym("{")
        self.push_nl(False)
        self.skip_nl()
        branches = []
        while not self.at_sym("}"):
            bt = self.peek()
            conds = []
            if self.accept_kw("else"):
                pass
            else:
                while True:
                    ct = self.peek()
                    if ct.is_kw("is"):
                        self.next()
                        tr = self.parse_type(allow_ref=False)
                        if self.at_sym("(") and not tr.nullable:
                            conds.append(self.parse_class_pattern(tr, ct.loc))
                        else:
                            conds.append(A.IsPattern(tr, False, ct.loc))
                    elif ct.is_sym("["):
                        conds.append(self.parse_pattern())
                    elif ct.is_sym("!") and self.peek(1).is_kw("is"):
                        self.next()
                        self.next()
                        conds.append(A.IsPattern(self.parse_type(allow_ref=False), True, ct.loc))
                    elif ct.is_kw("in"):
                        self.next()
                        conds.append(A.Binary(ct.loc, "in", None, self.parse_expr()))
                    else:
                        conds.append(self.parse_expr())
                    if not self.accept_sym(","):
                        break
                    self.skip_nl()
            guard = None
            if self.accept_kw("if"):           # `cond if guard ->`, and Kotlin's `else if guard ->`
                guard = self.parse_expr()
            self.expect_sym("->")
            self.skip_nl_if_ignoring()
            body = self.parse_body()
            br = A.WhenBranch(conds, body, bt.loc)
            br.guard = guard
            branches.append(br)
            self.end_stmt()
        self.pop_nl()
        self.expect_sym("}")
        return A.WhenExpr(t.loc, subject, branches)


def _pattern_methods():
    def parse_class_pattern(self, tr, loc):
        """`Type(p1, p2, ...)` after the type has been read."""
        self.expect_sym("(")
        self.push_nl(True)
        subs = []
        while not self.at_sym(")"):
            subs.append(self.parse_pattern())
            if not self.accept_sym(","):
                break
        self.expect_sym(")")
        self.pop_nl()
        return A.Pattern(loc, "class", type=tr, subs=subs)

    def parse_pattern(self):
        t = self.peek()
        loc = t.loc
        if t.kind == "IDENT" and t.value == "_":
            self.next()
            return A.Pattern(loc, "wild")
        if t.is_kw("is"):
            self.next()
            tr = self.parse_type(allow_ref=False)
            if self.at_sym("(") and not tr.nullable:
                return self.parse_class_pattern(tr, loc)
            return A.Pattern(loc, "is", type=tr)
        if t.is_kw("in"):
            self.next()
            return A.Pattern(loc, "range", expr=self.parse_expr())
        if t.is_sym("["):
            self.next()
            self.push_nl(True)
            subs, rest, rest_at = [], None, -1
            while not self.at_sym("]"):
                if self.at_sym(".."):
                    self.next()
                    if rest is not None:
                        self.error("a list pattern can have only one `..`")
                    rest_at = len(subs)
                    nt = self.peek()
                    if nt.kind == "IDENT":
                        self.next()
                        rest = nt.value
                    else:
                        rest = "_"
                else:
                    subs.append(self.parse_pattern())
                if not self.accept_sym(","):
                    break
            self.expect_sym("]")
            self.pop_nl()
            return A.Pattern(loc, "list", subs=subs, rest=rest, rest_at=rest_at)
        if t.kind == "IDENT":
            # Name(...) / a.b.Name(...): a class pattern; a lone lowercase name binds
            j = 0
            while self.peek(j + 1).is_sym(".") and self.peek(j + 2).kind == "IDENT":
                j += 2
            nxt = self.peek(j + 1)
            if nxt.is_sym("(") or (nxt.is_sym("<")):
                tr = self.parse_type(allow_ref=False)
                if self.at_sym("("):
                    return self.parse_class_pattern(tr, loc)
                self.error("expected `(` after the type in a pattern")
            if j == 0 and not (nxt.is_sym(".") or nxt.is_sym("..") or nxt.is_sym("..<")):
                self.next()
                return A.Pattern(loc, "bind", name=t.value)
        return A.Pattern(loc, "value", expr=self.parse_expr())
    return parse_class_pattern, parse_pattern


Parser.parse_class_pattern, Parser.parse_pattern = _pattern_methods()


def hoist_nested(decls):
    """Classes and enums declared inside a class become top-level types named Outer__Inner."""
    out = []

    def visit(d, prefix, outer=None):
        if isinstance(d, (A.ClassDecl, A.EnumDecl)) and prefix:
            d.outer_decl = outer
            d.short = d.name
            d.display = prefix.replace("__", ".") + "." + d.name
            d.name = prefix + "__" + d.name
        out.append(d)
        if isinstance(d, A.ClassDecl):
            kept = []
            for m in d.members:
                if isinstance(m, (A.ClassDecl, A.EnumDecl)):
                    visit(m, d.name, d)
                else:
                    kept.append(m)
            d.members = kept

    for d in decls:
        visit(d, "")
    return out


PRELUDE = """
data class Pair<A, B>(val first: A, val second: B) {
    override fun toString(): String = "($first, $second)"
}
data class Triple<A, B, C>(val first: A, val second: B, val third: C) {
    override fun toString(): String = "($first, $second, $third)"
}
data class MapEntry<K, V>(val key: K, val value: V) {
    override fun toString(): String = "$key=$value"
}
"""

_prelude_blob = None      # the parsed prelude and standard library, pickled (a fresh copy per use)


def _load_prelude():
    """Parse the prelude and stdlib/*.nv once; later runs load the result from a disk cache.

    The cache key covers the library sources and the lexer, parser and AST code, so any change
    to them makes a new cache. Each use unpickles a fresh copy, which is faster than deepcopy.
    """
    global _prelude_blob
    if _prelude_blob is not None:
        return
    import hashlib
    import os
    import pickle
    from .diagnostics import register_source
    here = os.path.dirname(os.path.abspath(__file__))
    std = os.path.join(os.path.dirname(here), "stdlib")
    sources = []
    if os.path.isdir(std):
        for fn in sorted(os.listdir(std)):
            if fn.endswith(".nv"):
                with open(os.path.join(std, fn), encoding="utf-8") as fh:
                    sources.append((fn, fh.read()))
    h = hashlib.sha256(PRELUDE.encode())
    for fn, text in sources:
        register_source(f"<std/{fn}>", text)
        h.update(fn.encode() + b"\0" + text.encode() + b"\0")
    for mod in ("lexer.py", "parser.py", "ast.py"):
        with open(os.path.join(here, mod), "rb") as fh:
            h.update(fh.read())
    root = os.environ.get("NOVA_BUILD_DIR") or os.path.join(os.path.expanduser("~"), ".cache", "nova")
    cache = os.path.join(root, "prelude", h.hexdigest()[:24] + ".pickle")
    try:
        with open(cache, "rb") as fh:
            _prelude_blob = fh.read()
        return
    except OSError:
        pass
    decls = Parser(tokenize(PRELUDE, "<prelude>")).parse_program().decls
    for fn, text in sources:
        decls += Parser(tokenize(text, f"<std/{fn}>")).parse_program().decls
    _prelude_blob = pickle.dumps(decls, protocol=pickle.HIGHEST_PROTOCOL)
    try:
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        tmp = f"{cache}.{os.getpid()}.tmp"
        with open(tmp, "wb") as fh:
            fh.write(_prelude_blob)
        os.replace(tmp, cache)       # atomic: two builds at once never see half a file
    except OSError:
        pass


def prelude_decls():
    """A fresh copy of the prelude and standard-library declarations."""
    import pickle
    _load_prelude()
    return pickle.loads(_prelude_blob)


def parse(src: str, file: str = "<input>", prelude=True):
    p = Parser(tokenize(src, file))
    prog = p.parse_program()
    if prelude:
        mine = {getattr(d, "name", None) for d in prog.decls}
        prog.decls = [d for d in prelude_decls() if d.name not in mine] + prog.decls
    return prog

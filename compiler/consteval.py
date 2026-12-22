"""Compile-time evaluation for `const fun` and `const val`.

A const fun is an ordinary function that the compiler can also run: when every argument of a call is a
constant, the call is replaced by its result. It may use Int, Float, Bool, String and Char values,
arithmetic, string templates, if/when, val/var, while and for loops over ranges and strings, and calls
to other const funs. Lists of those values work too (`listOf`, indexing, `size`, `add`, `+`, loops,
`sum`, `joinToString` and similar); at compile time a list is a Python tuple, so it is a value
that can't be changed behind a variable's back. Errors while running (division by zero, Int
overflow, an index outside a list, too many steps) are compile errors at the call.
"""
import decimal

from . import ast as A
from .types import INT, FLOAT, BOOL, STRING, CHAR, ListTy, strip_ref

I64_MIN, I64_MAX = -(1 << 63), (1 << 63) - 1
BUDGET = 5_000_000
CONST_TYPES = (INT, FLOAT, BOOL, STRING, CHAR)


def const_type(t):
    """Can values of this type be computed at compile time? The five basic types, and Lists of them."""
    t = strip_ref(t)
    if t in CONST_TYPES:
        return True
    return type(t) is ListTy and const_type(t.elem)


class NotConst(Exception):
    def __init__(self, msg, loc=None):
        super().__init__(msg)
        self.msg, self.loc = msg, loc


class ConstFail(Exception):
    def __init__(self, msg, loc=None):
        super().__init__(msg)
        self.msg, self.loc = msg, loc


class Ch:
    """A Char value (kept apart from one-letter Strings)."""
    __slots__ = ("c",)

    def __init__(self, c):
        self.c = c

    def __eq__(self, o):
        return isinstance(o, Ch) and o.c == self.c

    def __hash__(self):
        return hash(("ch", self.c))

    def __lt__(self, o):
        return self.c < o.c


class _Ret(Exception):
    def __init__(self, v):
        self.v = v


class _Jump(Exception):
    def __init__(self, kind, label):
        self.kind, self.label = kind, label


def show(v):
    """Text of a value exactly as the Nova runtime prints it."""
    if isinstance(v, tuple):
        return "[" + ", ".join(show(x) for x in v) + "]"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if v != v:
            return "NaN"
        if v in (float("inf"), float("-inf")):
            return "Infinity" if v > 0 else "-Infinity"
        a = abs(v)
        if a != 0.0 and (a >= 1e7 or a < 1e-3):
            sign, digits, exp = decimal.Decimal(repr(v)).normalize().as_tuple()
            ds = "".join(map(str, digits))
            e10 = len(ds) - 1 + exp
            mant = ds[0] + "." + (ds[1:] or "0")
            return ("-" if sign else "") + f"{mant}E{e10}"
        if v == int(v):
            return f"{v:.1f}"
        return repr(v)
    if isinstance(v, Ch):
        return v.c
    return v


def is_const_fun(f):
    return f is not None and "const" in getattr(f, "modifiers", ())


class Interp:
    def __init__(self, checker):
        self.c = checker
        self.steps = 0
        self.depth = 0

    def tick(self, loc):
        self.steps += 1
        if self.steps > BUDGET:
            raise ConstFail(f"didn't finish within {BUDGET:,} steps (an endless loop?)", loc)

    # ---------------------------------------------------------------- values
    def check_int(self, v, loc, what):
        if not I64_MIN <= v <= I64_MAX:
            raise ConstFail(f"Int overflow in {what}", loc)
        return v

    def as_ty(self, v, t):
        t = strip_ref(t)
        if t is FLOAT and isinstance(v, int) and not isinstance(v, bool):
            return float(v)
        if isinstance(v, tuple) and type(t) is ListTy:
            return tuple(self.as_ty(x, t.elem) for x in v)
        return v

    # ---------------------------------------------------------------- functions
    def call(self, f, args, loc):
        # const funs have no side effects, so a result can be reused for the same arguments
        cache = self.c.__dict__.setdefault("const_cache", {})
        key = (id(f), tuple((type(a).__name__, a.c if isinstance(a, Ch) else a) for a in args))
        if key in cache:
            return cache[key]
        r = self.call_uncached(f, args, loc)
        cache[key] = r
        return r

    def call_uncached(self, f, args, loc):
        self.depth += 1
        if self.depth > 400:
            raise ConstFail(f"'{f.name}' calls itself too deeply", loc)
        try:
            env = [{p.name: self.as_ty(a, p.ty) for p, a in zip(f.params, args)}]
            body = f.decl.body
            try:
                if isinstance(body, A.Block):
                    self.block(body, env)
                    return None
                return self.as_ty(self.expr(body, env), f.ret)
            except _Ret as r:
                return self.as_ty(r.v, f.ret)
        finally:
            self.depth -= 1

    # ---------------------------------------------------------------- statements
    def block(self, b, env, want_value=False):
        env.append({})
        try:
            last = None
            for i, s in enumerate(b.stmts):
                last = self.stmt(s, env, want_value and i == len(b.stmts) - 1)
            return last
        finally:
            env.pop()

    def lookup(self, env, name, loc):
        for scope in reversed(env):
            if name in scope:
                return scope
        return None

    def stmt(self, s, env, want_value=False):
        self.tick(s.loc)
        if isinstance(s, A.ExprStmt):
            v = self.expr(s.expr, env)
            return v if want_value else None
        if isinstance(s, A.VarDecl):
            v = self.expr(s.init, env) if s.init is not None else None
            env[-1][s.name] = self.as_ty(v, getattr(s, "decl_ty", None) or getattr(s.init, "ty", None))
            return None
        if isinstance(s, A.Assign) and isinstance(s.target, A.Index) and isinstance(s.target.obj, A.Name):
            scope = self.lookup(env, s.target.obj.name, s.loc)
            if scope is None or not isinstance(scope[s.target.obj.name], tuple):
                raise NotConst("a const fun can only change its own local lists", s.loc)
            lst, i = scope[s.target.obj.name], self.expr(s.target.index, env)
            if not 0 <= i < len(lst):
                raise ConstFail(f"index {i} is outside the list (size {len(lst)})", s.loc)
            v = self.expr(s.value, env)
            if s.op != "=":
                v = self.binop(s.op[:-1], lst[i], v, s.loc, getattr(s.target, "ty", None))
            scope[s.target.obj.name] = lst[:i] + (v,) + lst[i + 1:]
            return None
        if isinstance(s, A.Assign):
            if not isinstance(s.target, A.Name):
                raise NotConst("a const fun can only assign to its own local variables", s.loc)
            scope = self.lookup(env, s.target.name, s.loc)
            if scope is None:
                raise NotConst(f"'{s.target.name}' isn't a local variable of the const fun", s.loc)
            v = self.expr(s.value, env)
            if s.op != "=":
                v = self.binop(s.op[:-1], scope[s.target.name], v, s.loc, getattr(s.target, "ty", None))
            scope[s.target.name] = self.as_ty(v, getattr(s.target, "ty", None))
            return None
        if isinstance(s, A.Return):
            raise _Ret(self.expr(s.value, env) if s.value is not None else None)
        if isinstance(s, A.Break):
            raise _Jump("break", getattr(s, "label", None))
        if isinstance(s, A.Continue):
            raise _Jump("continue", getattr(s, "label", None))
        if isinstance(s, A.While):
            first = True
            while True:
                if not (s.do_while and first) and not self.expr(s.cond, env):
                    break
                first = False
                try:
                    self.block(s.body, env)
                except _Jump as j:
                    if j.label not in (None, s.label):
                        raise
                    if j.kind == "break":
                        break
                if s.do_while and not self.expr(s.cond, env):
                    break
            return None
        if isinstance(s, A.For):
            for item in self.iterate(s.iterable, env):
                env.append({s.var: item})
                try:
                    self.block(s.body, env)
                except _Jump as j:
                    if j.label not in (None, s.label):
                        raise
                    if j.kind == "break":
                        break
                finally:
                    env.pop()
            return None
        if isinstance(s, A.Block):
            self.block(s, env)
            return None
        raise NotConst(f"a const fun can't use {type(s).__name__} statements", s.loc)

    def iterate(self, it, env):
        if isinstance(it, A.RangeExpr):
            a, b = self.expr(it.start, env), self.expr(it.end, env)
            step = self.expr(it.step, env) if it.step is not None else 1
            if isinstance(a, Ch) or isinstance(b, Ch):
                raise NotConst("a const fun can loop over Int ranges and strings", it.loc)
            if step <= 0:
                raise ConstFail(f"step must be positive, was {step}", it.loc)
            if it.kind == "downTo":
                return range(a, b - 1, -step)
            if it.kind == "until":
                return range(a, b, step)
            return range(a, b + 1, step)
        v = self.expr(it, env)
        if isinstance(v, str):
            return [Ch(c) for c in v]
        if isinstance(v, tuple):
            return list(v)
        raise NotConst("a const fun can loop over Int ranges, strings and lists", it.loc)

    # ---------------------------------------------------------------- expressions
    def expr(self, e, env):
        self.tick(e.loc)
        v = self.expr_inner(e, env)
        return self.as_ty(v, getattr(e, "ty", None))

    def expr_inner(self, e, env):
        if isinstance(e, A.IntLit):
            return e.value
        if isinstance(e, A.FloatLit):
            return float(e.value)
        if isinstance(e, A.BoolLit):
            return bool(e.value)
        if isinstance(e, A.StrLit):
            return e.value
        if isinstance(e, A.CharLit):
            return Ch(e.value)
        if isinstance(e, A.ListLit):
            return tuple(self.expr(x, env) for x in e.items)
        if isinstance(e, A.Template):
            return "".join(p if isinstance(p, str) else show(self.expr(p, env)) for p in e.parts)
        if isinstance(e, A.Name):
            scope = self.lookup(env, e.name, e.loc)
            if scope is not None:
                return scope[e.name]
            cv = self.c.const_values.get(e.name)
            if cv is not None:
                return cv
            raise NotConst(f"'{e.name}' isn't a constant", e.loc)
        if isinstance(e, A.Unary):
            v = self.expr(e.operand, env)
            if e.op == "-":
                return self.check_int(-v, e.loc, "negation") if isinstance(v, int) and not isinstance(v, bool) else -v
            if e.op == "+":
                return v
            if e.op == "!":
                return not v
            raise NotConst(f"a const fun can't use the {e.op} operator", e.loc)
        if isinstance(e, A.Binary):
            if e.op == "&&":
                return bool(self.expr(e.left, env)) and bool(self.expr(e.right, env))
            if e.op == "||":
                return bool(self.expr(e.left, env)) or bool(self.expr(e.right, env))
            return self.binop(e.op, self.expr(e.left, env), self.expr(e.right, env), e.loc, getattr(e, "ty", None))
        if isinstance(e, A.IfExpr):
            if self.expr(e.cond, env):
                return self.branch(e.then, env)
            if e.els is None:
                return None
            return self.branch(e.els, env)
        if isinstance(e, A.WhenExpr):
            subj = self.expr(e.subject, env) if e.subject is not None else None
            for br in e.branches:
                if not br.conds:
                    return self.branch(br.body, env)
                for cnd in br.conds:
                    if isinstance(cnd, A.IsPattern):
                        raise NotConst("a const fun can't use `is` checks", e.loc)
                    if e.subject is None:
                        hit = bool(self.expr(cnd, env))
                    elif isinstance(cnd, A.RangeExpr):
                        hit = subj in self.iterate(cnd, env)
                    else:
                        hit = subj == self.expr(cnd, env)
                    if hit:
                        return self.branch(br.body, env)
            return None
        if isinstance(e, A.Call):
            return self.call_expr(e, env)
        if isinstance(e, A.Member):
            return self.member(self.expr(e.obj, env), e.name, [], e.loc)
        if isinstance(e, A.Index):
            v, i = self.expr(e.obj, env), self.expr(e.index, env)
            if isinstance(v, str):
                if not 0 <= i < len(v):
                    raise ConstFail(f"index {i} is outside the string (length {len(v)})", e.loc)
                return Ch(v[i])
            if isinstance(v, tuple):
                if not 0 <= i < len(v):
                    raise ConstFail(f"index {i} is outside the list (size {len(v)})", e.loc)
                return v[i]
            raise NotConst("a const fun can index strings and lists", e.loc)
        if isinstance(e, A.BlockExpr):
            return self.block(e.block, env, want_value=True)
        raise NotConst(f"a const fun can't use {describe(e)}", e.loc)

    def branch(self, b, env):
        if isinstance(b, A.Block):
            return self.block(b, env, want_value=True)
        return self.expr(b, env)

    def binop(self, op, a, b, loc, ty):
        if op == "+" and isinstance(a, tuple):
            return a + (b if isinstance(b, tuple) else (b,))
        if op == "-" and isinstance(a, tuple):
            drop = b if isinstance(b, tuple) else (b,)
            return tuple(x for x in a if x not in drop)
        if op == "+" and (isinstance(a, str) or isinstance(b, str)):
            return show(a) + show(b)
        if op in ("==", "!="):
            r = a == b
            return r if op == "==" else not r
        if op in ("<", "<=", ">", ">="):
            return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]
        ints = isinstance(a, int) and isinstance(b, int) and not isinstance(a, bool) and not isinstance(b, bool) \
            and strip_ref(ty) is not FLOAT
        if ints:
            if op == "+":
                return self.check_int(a + b, loc, "addition")
            if op == "-":
                return self.check_int(a - b, loc, "subtraction")
            if op == "*":
                return self.check_int(a * b, loc, "multiplication")
            if op in ("/", "%"):
                if b == 0:
                    raise ConstFail("division by zero", loc)
                q = abs(a) // abs(b)
                if (a < 0) != (b < 0):
                    q = -q
                return self.check_int(q, loc, "division") if op == "/" else a - b * q
        else:
            a, b = float(a), float(b)
            if op == "+":
                return a + b
            if op == "-":
                return a - b
            if op == "*":
                return a * b
            if op == "/":
                if b == 0.0:
                    return float("nan") if a == 0.0 or a != a else (float("inf") if a > 0 else float("-inf"))
                return a / b
            if op == "%":
                if b == 0.0:
                    return float("nan")
                import math
                return math.fmod(a, b)
        raise NotConst(f"a const fun can't use the {op} operator here", loc)

    def call_expr(self, e, env):
        c = e.callee
        if isinstance(c, A.Name):
            f = getattr(e, "fun", None) or self.c.funs.get(c.name)
            args = [self.expr(a.value, env) for a in e.args]
            if is_const_fun(f):
                return self.call(f, args, e.loc)
            if c.name in ("listOf", "mutableListOf", "emptyList"):
                return tuple(args)
            if c.name in ("minOf", "maxOf") and args:
                return min(args) if c.name == "minOf" else max(args)
            if c.name == "abs" and len(args) == 1:
                return self.check_int(abs(args[0]), e.loc, "abs") if isinstance(args[0], int) else abs(args[0])
            raise NotConst(f"'{c.name}' isn't a const fun, so it can't run at compile time", e.loc)
        if isinstance(c, A.Member):
            recv = self.expr(c.obj, env)
            args = [self.expr(a.value, env) for a in e.args]
            if isinstance(recv, tuple) and c.name in ("add", "addAll", "removeAt", "removeLast", "clear", "sort", "reverse"):
                # changing a list: only a local variable, which gets the changed copy
                if not isinstance(c.obj, A.Name) or self.lookup(env, c.obj.name, e.loc) is None:
                    raise NotConst("a const fun can only change its own local lists", e.loc)
                scope = self.lookup(env, c.obj.name, e.loc)
                lst = recv
                if c.name == "add":
                    lst = lst + (args[0],) if len(args) == 1 else lst[:args[0]] + (args[1],) + lst[args[0]:]
                elif c.name == "addAll":
                    lst = lst + tuple(args[0])
                elif c.name in ("removeAt", "removeLast"):
                    i = args[0] if args else len(lst) - 1
                    if not 0 <= i < len(lst):
                        raise ConstFail(f"index {i} is outside the list (size {len(lst)})", e.loc)
                    scope[c.obj.name] = lst[:i] + lst[i + 1:]
                    return lst[i]
                elif c.name == "clear":
                    lst = ()
                elif c.name == "sort":
                    lst = tuple(sorted(lst))
                else:
                    lst = lst[::-1]
                scope[c.obj.name] = lst
                return None if c.name != "add" else True
            return self.member(recv, c.name, args, e.loc, call=True)
        raise NotConst("a const fun can only call other const funs", e.loc)

    def member(self, v, name, args, loc, call=False):
        if isinstance(v, str):
            if name == "length":
                return len(v)
            fns = {
                "uppercase": lambda: v.upper(), "lowercase": lambda: v.lower(), "trim": lambda: v.strip(),
                "reversed": lambda: v[::-1], "isEmpty": lambda: v == "", "isNotEmpty": lambda: v != "",
                "contains": lambda: show(args[0]) in v, "startsWith": lambda: v.startswith(show(args[0])),
                "endsWith": lambda: v.endswith(show(args[0])), "repeat": lambda: v * max(args[0], 0),
                "indexOf": lambda: v.find(show(args[0])), "toString": lambda: v,
                "substring": lambda: self.substring(v, args, loc),
                "toInt": lambda: self.to_int(v, loc), "toIntOrNull": lambda: self.to_int(v, loc, quiet=True),
            }
            if name in fns:
                return fns[name]()
        elif isinstance(v, tuple):
            def need(n):
                if not v:
                    raise ConstFail(f"{n}() of an empty list", loc)
            if name in ("size", "count") and not args:
                return len(v)
            def join():
                sep = args[0] if args else ", "
                return sep.join(show(x) for x in v)
            def first():
                need("first")
                return v[0]
            def last():
                need("last")
                return v[-1]
            def total():
                if all(isinstance(x, int) and not isinstance(x, bool) for x in v):
                    return self.check_int(sum(v), loc, "sum")
                return float(sum(v))
            def sub():
                a, b = args[0], args[1]
                if not 0 <= a <= b <= len(v):
                    raise ConstFail(f"subList({a}, {b}) is outside the list (size {len(v)})", loc)
                return v[a:b]
            fns = {"isEmpty": lambda: not v, "isNotEmpty": lambda: bool(v), "contains": lambda: args[0] in v,
                   "indexOf": lambda: v.index(args[0]) if args[0] in v else -1, "first": first, "last": last,
                   "sum": total, "max": lambda: (need("max"), max(v))[1], "min": lambda: (need("min"), min(v))[1],
                   "maxOrNull": lambda: max(v) if v else None, "minOrNull": lambda: min(v) if v else None,
                   "reversed": lambda: v[::-1], "sorted": lambda: tuple(sorted(v)),
                   "sortedDescending": lambda: tuple(sorted(v, reverse=True)), "distinct": lambda: tuple(dict.fromkeys(v)),
                   "joinToString": join, "toList": lambda: v, "toMutableList": lambda: v, "subList": sub,
                   "take": lambda: v[:max(args[0], 0)], "drop": lambda: v[max(args[0], 0):], "toString": lambda: show(v),
                   "getOrNull": lambda: v[args[0]] if 0 <= args[0] < len(v) else None, "lastIndex": lambda: len(v) - 1}
            if name in ("size", "lastIndex", "indices") and not call:
                return len(v) if name == "size" else (len(v) - 1 if name == "lastIndex" else range(len(v)))
            if name in fns:
                return fns[name]()
        elif isinstance(v, Ch):
            fns = {"code": lambda: ord(v.c), "isDigit": lambda: v.c.isdigit(), "isLetter": lambda: v.c.isalpha(),
                   "isUpperCase": lambda: v.c.isupper(), "isLowerCase": lambda: v.c.islower(),
                   "isWhitespace": lambda: v.c.isspace(), "uppercase": lambda: v.c.upper(),
                   "lowercase": lambda: v.c.lower(), "toString": lambda: v.c,
                   "uppercaseChar": lambda: Ch(v.c.upper()), "lowercaseChar": lambda: Ch(v.c.lower()),
                   "digitToInt": lambda: int(v.c)}
            if name in fns:
                return fns[name]()
        elif isinstance(v, bool):
            if name == "toString":
                return show(v)
        elif isinstance(v, int):
            fns = {"toFloat": lambda: float(v), "toDouble": lambda: float(v), "toInt": lambda: v,
                   "toString": lambda: str(v), "toChar": lambda: Ch(chr(v)),
                   "coerceAtLeast": lambda: max(v, args[0]), "coerceAtMost": lambda: min(v, args[0])}
            if name in fns:
                return fns[name]()
        elif isinstance(v, float):
            fns = {"toInt": lambda: self.check_int(int(v), loc, "toInt") if v == v else 0, "toFloat": lambda: v,
                   "toString": lambda: show(v)}
            if name in fns:
                return fns[name]()
        raise NotConst(f"'{name}' can't run at compile time", loc)

    def substring(self, v, args, loc):
        a = args[0]
        b = args[1] if len(args) > 1 else len(v)
        if not 0 <= a <= b <= len(v):
            raise ConstFail(f"substring({a}, {b}) is outside the string (length {len(v)})", loc)
        return v[a:b]

    def to_int(self, v, loc, quiet=False):
        try:
            return self.check_int(int(v.strip()), loc, "toInt")
        except ValueError:
            if quiet:
                return None
            raise ConstFail(f"\"{v}\" isn't a whole number", loc)


def describe(e):
    names = {"Lambda": "lambdas", "ListLit": "lists", "ObjectExpr": "objects", "Try": "try", "Elvis": "?:",
             "NotNull": "!!", "AsExpr": "casts", "IsExpr": "is checks", "This": "this", "NullLit": "null"}
    return names.get(type(e).__name__, type(e).__name__)


# ---------------------------------------------------------------- validation of const fun bodies

def validate(checker, f):
    """Report what a const fun uses that can't run at compile time."""
    for p in f.params:
        if not const_type(p.ty):
            checker.err(f"a const fun's parameters must be Int, Float, Bool, String, Char or Lists of them "
                        f"('{p.name}' is {p.ty})", f.decl.loc)
    if not const_type(f.ret):
        checker.err(f"a const fun must return Int, Float, Bool, String, Char or a List of them (not {f.ret})", f.decl.loc)
    if f.owner is not None or f.receiver is not None or f.type_params:
        checker.err("const fun must be a plain top-level function (no class, receiver or type parameters)", f.decl.loc)
    bad = []

    def walk(n):
        if n is None or isinstance(n, (str, int, float, bool)):
            return
        if isinstance(n, list):
            for x in n:
                walk(x)
            return
        if isinstance(n, (A.Lambda, A.ObjectExpr, A.Try, A.This, A.LocalFun, A.Destructure, A.Defer,
                          A.UnsafeBlock, A.Index)) and not isinstance(n, A.Index):
            bad.append((n, describe(n)))
            return
        if isinstance(n, A.Call):
            c = n.callee
            if isinstance(c, A.Name):
                g = getattr(n, "fun", None) or checker.funs.get(c.name)
                if not is_const_fun(g) and c.name not in ("minOf", "maxOf", "abs", "listOf", "mutableListOf", "emptyList"):
                    bad.append((n, f"a call to '{c.name}', which isn't a const fun"))
        if isinstance(n, A.Node) or hasattr(n, "__dataclass_fields__"):
            for k in getattr(n, "__dataclass_fields__", {}):
                if k in ("loc",):
                    continue
                walk(getattr(n, k))

    walk(f.decl.body)
    for n, what in bad[:3]:
        checker.err(f"a const fun can't use {what}", n.loc,
                    hint="const funs use Int, Float, Bool, String and Char values and lists of them, if/when, loops "
                         "and other const funs")


def literal(v, cg_helpers):
    """Rust code for a folded constant."""
    fmt_float, rust_str, rust_char = cg_helpers
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return f"({v}i64)" if v < 0 else f"{v}i64"
    if isinstance(v, float):
        if v != v:
            return "f64::NAN"
        if v in (float("inf"), float("-inf")):
            return "f64::INFINITY" if v > 0 else "f64::NEG_INFINITY"
        code = fmt_float(v)
        return f"({code})" if v < 0 else code
    if isinstance(v, Ch):
        return rust_char(v.c)
    if isinstance(v, str):
        return f"Str::new({rust_str(v)})"
    if isinstance(v, tuple):
        if not v:
            return "Vec::new()"
        items = [literal(x, cg_helpers) for x in v]
        if any(i is None for i in items):
            return None
        return "vec![" + ", ".join(items) + "]"
    return None


# ---------------------------------------------------------------- macros: code generators run while compiling

class MObj:
    """An object at compile time (a TypeDecl, a FieldDecl, a data class made by the macro)."""

    def __init__(self, cls, fields):
        self.cls = cls
        self.fields = fields

    def __eq__(self, o):
        return isinstance(o, MObj) and o.cls == self.cls and o.fields == self.fields

    def __repr__(self):
        return f"{self.cls}({', '.join(f'{k}={mshow(v)}' for k, v in self.fields.items())})"


class MLambda:
    def __init__(self, lam, env):
        self.lam = lam
        self.env = env


def mshow(v):
    if v is None:
        return "null"
    if isinstance(v, list):
        return "[" + ", ".join(mshow(x) for x in v) + "]"
    if isinstance(v, MObj):
        return repr(v)
    return show(v)


class MacroInterp(Interp):
    """Runs `@macro` functions: like a const fun, plus lists, objects, null and lambdas, and calls to
    any function of the macro's own program."""

    def call_fun_value(self, fv, args, loc):
        if isinstance(fv, MLambda):
            lam = fv.lam
            names = [p.name for p in lam.params] or ["it"]
            scope = dict(zip(names, args))
            env = list(fv.env) + [scope]
            try:
                return self.block(lam.body, env, want_value=True)
            except _Ret as r:
                return r.v
        raise NotConst("only lambdas can be called here", loc)

    def iterate(self, it, env):
        if not isinstance(it, A.RangeExpr):
            v = self.expr(it, env)
            if isinstance(v, list):
                return list(v)
            if isinstance(v, str):
                return [Ch(c) for c in v]
        return Interp.iterate(self, it, env)

    def expr_inner(self, e, env):
        if isinstance(e, A.NullLit):
            return None
        if isinstance(e, A.Template):
            return "".join(p if isinstance(p, str) else mshow(self.expr(p, env)) for p in e.parts)
        if isinstance(e, A.Lambda):
            return MLambda(e, list(env))
        if isinstance(e, A.ListLit):
            return [self.expr(x, env) for x in e.items]
        if isinstance(e, A.Elvis):
            v = self.expr(e.left, env)
            return v if v is not None else self.expr(e.right, env)
        if isinstance(e, A.NotNull):
            v = self.expr(e.expr, env)
            if v is None:
                raise ConstFail("`!!` on a null value", e.loc)
            return v
        if isinstance(e, A.Index):
            v, i = self.expr(e.obj, env), self.expr(e.index, env)
            if isinstance(v, list):
                if not 0 <= i < len(v):
                    raise ConstFail(f"index {i} is outside the list (size {len(v)})", e.loc)
                return v[i]
        if isinstance(e, A.Member) and getattr(e, "safe", False):
            v = self.expr(e.obj, env)
            return None if v is None else self.member(v, e.name, [], e.loc)
        if isinstance(e, A.Binary) and e.op == "+" and not isinstance(getattr(e, "ty", None), type(None)):
            a, b = self.expr(e.left, env), self.expr(e.right, env)
            if isinstance(a, list):
                return a + (b if isinstance(b, list) else [b])
            if isinstance(a, str) or isinstance(b, str):
                return mshow(a) + mshow(b)
            return self.binop(e.op, a, b, e.loc, getattr(e, "ty", None))
        if isinstance(e, A.Binary) and e.op in ("==", "!=") :
            a, b = self.expr(e.left, env), self.expr(e.right, env)
            return (a == b) if e.op == "==" else (a != b)
        if isinstance(e, A.Binary) and e.op == "in":
            a, b = self.expr(e.left, env), self.expr(e.right, env)
            return a in b if isinstance(b, (list, str)) else False
        return Interp.expr_inner(self, e, env)

    def stmt(self, s, env, want_value=False):
        if isinstance(s, A.Assign) and s.op == "+=" and isinstance(s.target, A.Name):
            scope = self.lookup(env, s.target.name, s.loc)
            if scope is not None and isinstance(scope[s.target.name], list):
                v = self.expr(s.value, env)
                scope[s.target.name] = scope[s.target.name] + (v if isinstance(v, list) else [v])
                return None
        if isinstance(s, A.Assign) and s.op == "+=" and isinstance(s.target, A.Name):
            scope = self.lookup(env, s.target.name, s.loc)
            if scope is not None and isinstance(scope[s.target.name], str):
                scope[s.target.name] = scope[s.target.name] + mshow(self.expr(s.value, env))
                return None
        return Interp.stmt(self, s, env, want_value)

    def call_expr(self, e, env):
        c = e.callee
        if isinstance(c, A.Name):
            scope = self.lookup(env, c.name, e.loc)
            if scope is not None:
                return self.call_fun_value(scope[c.name], [self.expr(a.value, env) for a in e.args], e.loc)
            args = [self.expr(a.value, env) for a in e.args]
            if c.name in ("listOf", "mutableListOf", "emptyList"):
                return list(args)
            if c.name in ("println", "print"):
                return None
            f = getattr(e, "fun", None) or self.c.funs.get(c.name)
            if f is not None and f.decl is not None and f.decl.body is not None:
                return self.call(f, args, e.loc)
            info = self.c.classes.get(c.name)
            if info is not None and info.decl is not None:
                names = [p.name for p in info.decl.params]
                return MObj(info.name, dict(zip(names, args)))
            if c.name in ("minOf", "maxOf") and args:
                return min(args) if c.name == "minOf" else max(args)
            raise NotConst(f"'{c.name}' can't run while compiling", e.loc)
        if isinstance(c, A.Member):
            recv = self.expr(c.obj, env)
            if recv is None and getattr(c, "safe", False):
                return None
            args = [self.expr(a.value, env) for a in e.args]
            return self.member(recv, c.name, args, e.loc, call=True)
        raise NotConst("this call can't run while compiling", e.loc)

    def call(self, f, args, loc):
        return self.call_uncached(f, args, loc)

    def member(self, v, name, args, loc, call=False):
        if isinstance(v, MObj):
            if name in v.fields:
                return v.fields[name]
            raise NotConst(f"{v.cls} has no '{name}'", loc)
        if isinstance(v, list):
            f = (lambda i: self.call_fun_value(args[i], [], loc)) if args else None

            def fn(x, i=0):
                return self.call_fun_value(args[i], [x], loc)
            if name == "size":
                return len(v)
            if name == "isEmpty":
                return not v
            if name == "isNotEmpty":
                return bool(v)
            if name == "indices":
                return list(range(len(v)))
            if name in ("first", "last"):
                if not v:
                    raise ConstFail(f"{name}() of an empty list", loc)
                return v[0] if name == "first" else v[-1]
            if name in ("firstOrNull", "lastOrNull"):
                return (v[0] if name == "firstOrNull" else v[-1]) if v else None
            if name == "contains":
                return args[0] in v
            if name == "map":
                return [fn(x) for x in v]
            if name == "filter":
                return [x for x in v if fn(x)]
            if name == "forEach":
                for x in v:
                    fn(x)
                return None
            if name == "any":
                return any(fn(x) for x in v)
            if name == "all":
                return all(fn(x) for x in v)
            if name == "count":
                return sum(1 for x in v if fn(x)) if args else len(v)
            if name == "add":
                v.append(args[0])
                return True
            if name == "joinToString":
                sep = args[0] if args and isinstance(args[0], str) else ", "
                tr = next((a for a in args if isinstance(a, MLambda)), None)
                return sep.join(mshow(self.call_fun_value(tr, [x], loc)) if tr else mshow(x) for x in v)
            if name == "reversed":
                return list(reversed(v))
            if name == "withIndex":
                return [MObj("IndexedValue", {"index": i, "value": x}) for i, x in enumerate(v)]
        if isinstance(v, str):
            if name == "replace" and len(args) == 2:
                return v.replace(mshow(args[0]), mshow(args[1]))
            if name == "split":
                return v.split(mshow(args[0]))
            if name == "lines":
                return v.split("\n")
            if name in ("capitalize", "replaceFirstChar") and v:
                if args and isinstance(args[0], MLambda):
                    return mshow(self.call_fun_value(args[0], [Ch(v[0])], loc)) + v[1:]
                return v[0].upper() + v[1:]
            if name == "decapitalize" and v:
                return v[0].lower() + v[1:]
            if name in ("padStart", "padEnd"):
                n, ch = args[0], (args[1].c if len(args) > 1 and isinstance(args[1], Ch) else " ")
                return v.rjust(n, ch) if name == "padStart" else v.ljust(n, ch)
        if v is None:
            raise ConstFail(f"'{name}' used on null", loc)
        return Interp.member(self, v, name, args, loc, call)

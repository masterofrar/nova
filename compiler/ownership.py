"""Ownership checker: reports use-after-move in Nova terms, before Rust sees the code.

Values of non-cheap types (class instances, lists, maps, ...) have one owner. Passing
them to an owned parameter, storing them, or returning them *moves* them; the old
name can't be used afterwards. Borrowing (`ref x`, method calls, field reads,
printing, comparing) never moves.
"""
from . import ast as A
from .types import *
from .diagnostics import NovaError


class State:
    def __init__(self, moved=None):
        self.moved = dict(moved or {})   # VarInfo -> loc of the move

    def copy(self):
        return State(self.moved)

    def merge(self, other):
        for k, v in other.moved.items():
            self.moved.setdefault(k, v)


class Ownership:
    def __init__(self, checker):
        self.c = checker
        self.errors = []
        self.loop_vars = []    # stack of sets: vars declared inside the current loop body
        self.in_lambda = 0
        self.lambda_vars = []

    def err(self, msg, loc, hint=None, note=None):
        e = NovaError(msg, loc, hint)
        if note:
            e.notes.append(note)
        self.errors.append(e)

    def run(self):
        for f in list(self.c.funs.values()) + list(self.c.exts.values()):
            self.fun(f)
        for info in self.c.classes.values():
            for m in info.methods.values():
                self.fun(m)
            for sm in info.statics.values():
                if isinstance(sm, FunInfo):
                    self.fun(sm)
        for en in self.c.enums.values():
            for m in en.methods.values():
                self.fun(m)
        return self.errors

    def fun(self, f):
        d = f.decl
        if d is None or d.body is None:
            return
        st = State()
        if isinstance(d.body, A.Block):
            self.block(d.body, st)
        else:
            self.expr(d.body, st, move=True)

    # ------------------------------------------------------------ statements
    def block(self, b, st):
        for s in b.stmts:
            self.stmt(s, st)

    def stmt(self, s, st):
        if isinstance(s, A.VarDecl):
            if s.init is not None:
                self.expr(s.init, st, move=True)
            v = getattr(s, "var", None)
            if v is not None:
                st.moved.pop(v, None)
                if self.loop_vars:
                    self.loop_vars[-1].add(v)
                if self.in_lambda:
                    self.lambda_vars[-1].add(v)
        elif isinstance(s, A.Destructure):
            for part in getattr(s, "parts", []):
                self.stmt(part, st)
        elif isinstance(s, A.ExprStmt):
            self.expr(s.expr, st, move=False)
        elif isinstance(s, A.Assign):
            self.expr(s.value, st, move=True)
            t = s.target
            if isinstance(t, A.Name) and getattr(t, "kind", None) == "var":
                if s.op == "=":
                    st.moved.pop(t.var, None)   # reassignment gives it a new value
                else:
                    self.expr(t, st, move=False)
            else:
                self.expr(t, st, move=False)
        elif isinstance(s, A.Return):
            if s.value is not None:
                self.expr(s.value, st, move=True)
        elif isinstance(s, A.While):
            self.loop(s.body, st, cond=s.cond)
        elif isinstance(s, A.For):
            self.expr(s.iterable, st, move=False)
            self.loop(s.body, st, own=getattr(s, "var_info", None))

    def loop(self, body, st, cond=None, own=None):
        if cond is not None:
            self.expr(cond, st, move=False)
        self.loop_vars.append({own} if own is not None else set())
        before = set(st.moved)
        inner = st.copy()
        self.block(body, inner)
        # a value moved inside a loop body would be used again on the next iteration
        for v, loc in inner.moved.items():
            if v not in before and v not in self.loop_vars[-1]:
                self.err(f"'{v.name}' is moved inside a loop, so the next iteration can't use it", loc,
                         hint=f"lend it with `ref {v.name}`, or make a copy with `{v.name}.copy()`")
        self.loop_vars.pop()
        st.merge(inner)

    # ------------------------------------------------------------ expressions
    def use(self, v, e, st, move):
        if v.kind == "global":
            return      # constants are copied when read
        if v in st.moved:
            self.err(f"'{v.name}' was moved and can't be used again", e.loc,
                     hint=f"pass it with `ref {v.name}` to lend it instead, or make a copy with `.copy()`",
                     note=(st.moved[v], f"'{v.name}' was moved at line {st.moved[v].line}"))
            return
        if not move or is_cheap(v.ty) or isinstance(v.ty, (RefTy, FnTy)):
            return
        if self.in_lambda and v not in self.lambda_vars[-1]:
            self.err(f"a lambda can't take ownership of '{v.name}'; borrow it or use `.copy()`", e.loc)
            return
        st.moved[v] = e.loc

    def expr(self, e, st, move):
        if e is None:
            return
        if isinstance(e, A.Name):
            if getattr(e, "kind", None) == "var":
                self.use(e.var, e, st, move)
            return
        if isinstance(e, (A.IntLit, A.FloatLit, A.BoolLit, A.CharLit, A.StrLit, A.NullLit, A.This, A.Super)):
            return
        if isinstance(e, A.JumpExpr):
            self.stmt(e.stmt, st.copy())     # control leaves here: its moves don't flow on
            return
        if isinstance(e, A.Template):
            for p in e.parts:
                if not isinstance(p, str):
                    self.expr(p, st, False)
            return
        if isinstance(e, A.ListLit):
            for i in e.items:
                self.expr(i, st, True)
            return
        if isinstance(e, A.Unary):
            self.expr(e.operand, st, False)
            return
        if isinstance(e, A.Binary):
            if e.left is not None:
                self.expr(e.left, st, False)
            self.expr(e.right, st, False)
            return
        if isinstance(e, A.Member):
            self.expr(e.obj, st, getattr(e, "kind", None) == "await")
            return
        if isinstance(e, A.Index):
            self.expr(e.obj, st, False)
            self.expr(e.index, st, False)
            return
        if isinstance(e, (A.NotNull, A.Try)):
            self.expr(e.expr, st, move)
            return
        if isinstance(e, A.Elvis):
            self.expr(e.left, st, move)
            self.expr(e.right, st, move)
            return
        if isinstance(e, (A.IsExpr, A.AsExpr)):
            self.expr(e.expr, st, isinstance(e, A.AsExpr) and getattr(e, "kind", "") == "upcast" and move)
            return
        if isinstance(e, A.RangeExpr):
            self.expr(e.start, st, False)
            self.expr(e.end, st, False)
            if e.step:
                self.expr(e.step, st, False)
            return
        if isinstance(e, A.IfExpr):
            self.expr(e.cond, st, False)
            a = st.copy()
            self.block(e.then, a)
            b = st.copy()
            if isinstance(e.els, A.Block):
                self.block(e.els, b)
            elif e.els is not None:
                self.expr(e.els, b, move)
            st.merge(a)
            st.merge(b)
            return
        if isinstance(e, A.WhenExpr):
            if e.subject is not None:
                self.expr(e.subject, st, False)
            outs = []
            for br in e.branches:
                bs = st.copy()
                for c in br.conds:
                    if isinstance(c, A.IsPattern):
                        continue
                    self.expr(c, bs, False)
                self.block(br.body, bs)
                outs.append(bs)
            for o in outs:
                st.merge(o)
            return
        if isinstance(e, A.Lambda) and getattr(e, "thread_lambda", False):
            # spawn { } / async { }: captured objects move into the new thread
            for v in getattr(e, "captures", []):
                self.use(v, e, st, move=not is_cheap(v.ty))
            saved = self.in_lambda, self.lambda_vars
            self.in_lambda, self.lambda_vars = 0, []
            saved_loops = self.loop_vars
            self.loop_vars = []
            self.block(e.body, State())
            self.loop_vars = saved_loops
            self.in_lambda, self.lambda_vars = saved
            return
        if isinstance(e, A.Lambda) and getattr(e, "inline_lambda", False):
            self.block(e.body, st)   # taskScope { }: runs right here, once
            return
        if isinstance(e, A.Lambda):
            self.in_lambda += 1
            self.lambda_vars.append(set())
            inner = st.copy()
            self.block(e.body, inner)
            self.lambda_vars.pop()
            self.in_lambda -= 1
            return
        if isinstance(e, A.BlockExpr):
            self.block(e.block, st)
            return
        if isinstance(e, A.Call):
            self.call(e, st)
            return

    def call(self, e, st):
        k = getattr(e, "kind", None)
        recv = getattr(e, "recv", None)
        consuming = k == "builtin_method" and getattr(e, "builtin", "") in ("join", "await", "awaitAll", "joinAll")
        if recv is not None:
            self.expr(recv, st, consuming)
        elif isinstance(e.callee, A.Member):
            self.expr(e.callee.obj, st, False)
        resolved = getattr(e, "resolved", None)
        if resolved is not None:
            for kind, a, pt in resolved:
                if kind == "vararg":
                    for x in a:
                        self.expr(x, st, True)
                elif kind == "arg":
                    self.expr(a.value, st, not isinstance(pt, RefTy))
            return
        if k == "builtin" and getattr(e, "builtin", "") == "select":
            for kind, ch, lam in getattr(e, "select_cases", []):
                self.expr(ch, st, False)
                self.expr(lam, st, False)
            return
        moving = k == "builtin" and getattr(e, "builtin", "") in ("Ok", "Err", "listOf", "mutableListOf", "Shared")
        moving_methods = ("add", "insert", "put", "set", "addAll", "send")
        for i, a in enumerate(e.args):
            mv = moving or (k == "builtin_method" and getattr(e, "builtin", "") in moving_methods) or k in ("lambda", "data_copy")
            self.expr(a.value, st, mv)


def check_ownership(checker):
    return Ownership(checker).run()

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
    def __init__(self, moved=None, partial=None):
        self.moved = dict(moved or {})       # VarInfo -> loc of the move
        self.partial = dict(partial or {})   # (VarInfo, field path) -> loc: a field moved out
        self.dead = False                    # control returned: nothing here flows on

    def copy(self):
        st = State(self.moved, self.partial)
        st.dead = self.dead
        return st

    def merge(self, other):
        if other.dead:
            return                           # that branch returned, so its moves don't reach here
        for k, v in other.moved.items():
            self.moved.setdefault(k, v)
        for k, v in other.partial.items():
            self.partial.setdefault(k, v)


def field_path(e):
    """(VarInfo, ('a', 'b')) for x.a.b where x is a local, else None."""
    path = []
    while isinstance(e, A.Member) and getattr(e, "kind", None) == "field":
        path.append(e.name)
        e = e.obj
    if isinstance(e, A.Name) and getattr(e, "kind", None) == "var" and path:
        return e.var, tuple(reversed(path))
    return None


class Ownership:
    def __init__(self, checker):
        self.c = checker
        self.errors = []
        self.loop_vars = []    # stack of sets: vars declared inside the current loop body
        self.in_lambda = 0
        self.lambda_vars = []
        self.defer_stack = []  # the defer blocks seen so far in each enclosing block (they run on return)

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
        self.defer_stack = []
        if isinstance(d.body, A.Block):
            self.block(d.body, st)
        else:
            self.expr(d.body, st, move=True)

    # ------------------------------------------------------------ statements
    def block(self, b, st):
        defers = []
        self.defer_stack.append(defers)
        try:
            for s in b.stmts:
                if isinstance(s, A.Defer):
                    defers.append(s)
                    continue
                self.stmt(s, st)
        finally:
            self.defer_stack.pop()
        for d in reversed(defers):
            # a defer block runs when the block is left, after everything else in it
            self.block(d.body, st)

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
        elif isinstance(s, A.Yield):
            self.expr(s.value, st, move=not s.all)
        elif isinstance(s, A.Assign):
            self.expr(s.value, st, move=True)
            t = s.target
            if isinstance(t, A.Name) and getattr(t, "kind", None) == "var":
                if s.op == "=":
                    st.moved.pop(t.var, None)   # reassignment gives it a new value
                    for k in [k for k in st.partial if k[0] is t.var]:
                        del st.partial[k]
                else:
                    self.expr(t, st, move=False)
            else:
                fp = field_path(t) if s.op == "=" else None
                if fp is not None:
                    v, path = fp
                    for k in [k for k in st.partial if k[0] is v and k[1][:len(path)] == path]:
                        del st.partial[k]          # the field gets a new value
                    self.expr(t.obj, st, move=False)
                else:
                    self.expr(t, st, move=False)
        elif isinstance(s, A.Return):
            if s.value is not None:
                self.expr(s.value, st, move=True)
            # the defer blocks registered so far run on the way out, after the moves above
            for defers in reversed(self.defer_stack):
                for d in reversed(defers):
                    self.block(d.body, st.copy())
            st.dead = True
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
        for (v, path), loc in inner.partial.items():
            if (v, path) not in st.partial and v not in self.loop_vars[-1]:
                self.err(f"'{v.name}.{'.'.join(path)}' is moved out inside a loop, so the next iteration can't use it",
                         loc, hint=f"use `{v.name}.{'.'.join(path)}.copy()`")
        self.loop_vars.pop()
        st.merge(inner)

    # ------------------------------------------------------------ expressions
    def use(self, v, e, st, move):
        if v.kind == "global" or getattr(v, "cell", False):
            return      # constants, and variables shared with closures, are copied when read
        if v in st.moved:
            self.err(f"'{v.name}' was moved and can't be used again", e.loc,
                     hint=f"pass it with `ref {v.name}` to lend it instead, or make a copy with `.copy()`",
                     note=(st.moved[v], f"'{v.name}' was moved at line {st.moved[v].line}"))
            return
        for (pv, path), loc in st.partial.items():
            if pv is v:
                self.err(f"'{v.name}' can't be used as a whole: its '{'.'.join(path)}' was moved out at line {loc.line}",
                         e.loc, hint=f"use `{v.name}.{'.'.join(path)}.copy()` where it was taken, "
                                     f"or give '{v.name}.{'.'.join(path)}' a new value first")
                return
        if not move or is_cheap(v.ty) or isinstance(v.ty, (RefTy, FnTy)):
            return
        if self.in_lambda and v not in self.lambda_vars[-1]:
            self.err(f"a lambda can't take ownership of '{v.name}'; borrow it or use `.copy()`", e.loc)
            return
        st.moved[v] = e.loc
        if isinstance(e, A.Name):
            e.moved_node = True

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
            fp = field_path(e)
            if fp is not None:
                v, path = fp
                if v in st.moved:
                    self.use(v, e, st, False)
                    return
                for (pv, pp), loc in st.partial.items():
                    n = min(len(pp), len(path))
                    if pv is v and pp[:n] == path[:n]:
                        self.err(f"'{v.name}.{'.'.join(pp)}' was moved out and can't be used again", e.loc,
                                 hint=f"use `.copy()` where it was taken", note=(loc, f"moved out at line {loc.line}"))
                        return
                if move and not is_cheap(getattr(e, "ty", None) or UNIT) and not isinstance(e.ty, (RefTy, FnTy)) \
                        and v.kind != "global" and not isinstance(v.ty, RefTy):
                    t = strip_ref(v.ty)
                    if isinstance(t, ClassTy) and getattr(t.info, "has_deinit", False):
                        self.err(f"can't move '{'.'.join(path)}' out of '{v.name}': {t.info.name} has a deinit, "
                                 f"so its fields stay together", e.loc, hint=f"use `{v.name}.{'.'.join(path)}.copy()`")
                        return
                    if self.in_lambda and v not in self.lambda_vars[-1]:
                        self.err(f"a lambda can't take '{v.name}.{'.'.join(path)}' out; use `.copy()`", e.loc)
                        return
                    st.partial[(v, path)] = e.loc
                    e.moved_node = True
                return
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
            if a.dead and b.dead:
                st.dead = True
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
            saved_defers, self.defer_stack = self.defer_stack, []
            self.block(e.body, State())
            self.defer_stack = saved_defers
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
            saved_defers, self.defer_stack = self.defer_stack, []     # a return in a lambda leaves only the lambda
            try:
                self.block(e.body, inner)
            finally:
                self.defer_stack = saved_defers
            self.lambda_vars.pop()
            self.in_lambda -= 1
            return
        if isinstance(e, A.BlockExpr):
            self.block(e.block, st)
            return
        if isinstance(e, A.UnsafeBlock):
            self.block(e.block, st)
            return
        if isinstance(e, A.Call):
            self.call(e, st)
            return

    def call(self, e, st):
        k = getattr(e, "kind", None)
        recv = getattr(e, "recv", None)
        consuming = (k == "builtin_method" and getattr(e, "builtin", "") in ("join", "await", "awaitAll", "joinAll")) \
            or getattr(recv, "consumed", False)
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

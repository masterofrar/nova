"""Borrow checker: finds the borrow conflicts Rust would reject, and reports them in Nova terms.

A *borrow* is alive from where it is made to its last use. While it is alive, the value it
borrows from can't be changed or moved. Borrows come from:

  * locals that hold a borrowed value     val a = list[0]      (a borrows from list)
  * loops over a collection               for (x in list) ...  (the loop borrows list)
  * smart casts of objects                if (s is Circle) ... (s is borrowed as a Circle)
  * lambdas that change local variables   val inc = { n += 1 } (inc borrows n until its last call)
  * the arguments of a single call        f(ref x, mut ref x)  (both borrows overlap)

Liveness is decided on the program's structure: a use is "after" a write when it comes later,
is not in another branch of the same if/when, isn't cut off by a `return`, or when both sit in
a loop that started after the borrow was made.
"""
from . import ast as A
from .types import *
from .diagnostics import NovaError


class Holder:
    def __init__(self, kind, var, roots, decl_pos, node, name):
        self.kind = kind            # "local" | "loop" | "smart" | "closure"
        self.var = var              # VarInfo (None for loops)
        self.roots = roots          # list of (root_var, path tuple)
        self.decl_pos = decl_pos
        self.node = node
        self.name = name
        self.uses = []              # positions
        self.end = None             # loops: last position of the body
        self.span = None            # closures: (start, end) of the lambda body
        self.writes_caps = set()    # closures: captured vars the lambda changes
        self.reads_caps = set()     # closures: captured vars it only reads


class Loop:
    def __init__(self, start):
        self.start = start
        self.end = None


class This:
    name = "this"
    kind = "this"
    ty = None


def _names(n, out):
    """All Name nodes below n."""
    if isinstance(n, list):
        for x in n:
            _names(x, out)
        return
    if isinstance(n, A.Name):
        out.append(n)
    if isinstance(n, (A.Node, A.Arg, A.WhenBranch, A.IsPattern)):
        for k, v in vars(n).items():
            if k in ("loc", "ty") or k.startswith("_"):
                continue
            if isinstance(v, (list, A.Node, A.Arg, A.WhenBranch, A.IsPattern)):
                _names(v, out)


class Borrows:
    def __init__(self, checker):
        self.c = checker
        self.errors = []
        self.reported = set()

    def err(self, msg, loc, hint=None, note=None):
        key = (loc.line, loc.col) if loc else None
        if key in self.reported:
            return
        self.reported.add(key)
        e = NovaError(msg, loc, hint)
        if note:
            e.notes.append(note)
        self.errors.append(e)

    # ------------------------------------------------------------ driver
    def run(self):
        for f in self.c.all_functions():
            self.fun(f.decl.body, f)
        for info in self.c.classes.values():
            d = info.decl
            if d is None:
                continue
            for m in d.members:
                if isinstance(m, A.InitBlock):
                    self.fun(m.body, None, info)
        return self.errors

    def fun(self, body, f, cls=None):
        if body is None:
            return
        self.this = This()
        self.pos = 0
        self.pos_branch = {}      # pos -> tuple of (branch node id, branch index)
        self.pos_loops = {}       # pos -> tuple of Loop
        self.pos_dead = {}        # pos -> list of (start, end) of blocks that end in `return`
        self.branch = []
        self.loops = []
        self.dead = []
        self.holders = []
        self.by_var = {}          # VarInfo -> Holder
        self.uses = {}            # VarInfo -> [pos]
        self.writes = []          # (pos, roots, node, kind)
        self.reads = []           # (pos, var, node)
        self.lambda_stack = []    # spans of lambdas being walked (start positions)
        self.cur_fun = f
        if isinstance(body, A.Block):
            self.block(body)
        else:
            self.expr(body)
        self.check()

    # ------------------------------------------------------------ positions
    def tick(self):
        self.pos += 1
        p = self.pos
        self.pos_branch[p] = tuple(self.branch)
        self.pos_loops[p] = tuple(self.loops)
        self.pos_dead[p] = list(self.dead)
        return p

    # ------------------------------------------------------------ roots of a borrowed value
    def field_path_ok(self, obj_ty, field):
        t = strip_ref(obj_ty) if obj_ty is not None else None
        if isinstance(t, NullableTy):
            return False
        if not isinstance(t, ClassTy) or t.info.polymorphic or t.info.is_interface:
            return False
        f = field
        return f is not None and f.stored and f.getter is None and f.setter is None

    def check_returned_borrow(self, value):
        """A function can't hand back a borrow of its own locals: they end when it returns."""
        f = getattr(self, "cur_fun", None)
        if value is None or f is None or self.lambda_stack or not borrowish(getattr(f, "ret", None)):
            return
        for root, _ in self.value_roots(value):
            if isinstance(root, This) or getattr(root, "kind", None) in ("param", "global", "this"):
                continue
            if isinstance(getattr(root, "ty", None), RefTy):
                continue                  # a local that itself borrows from a parameter
            self.err(f"'{f.decl.name}' returns a borrow of its local '{root.name}', which ends when the function returns",
                     value.loc, hint="borrow from a parameter instead, or return an owned copy")
            return

    def place_roots(self, e):
        """[(root, path)] for a place expression (what is written or borrowed)."""
        if isinstance(e, A.Name):
            k = getattr(e, "kind", None)
            if k == "var":
                h = self.by_var.get(e.var)
                vt = strip_ref(getattr(e.var, "ty", None))
                if h is not None and isinstance(vt, ClassTy) and getattr(vt.info, "view", False):
                    # changing a Cursor(ref text) changes the cursor, not the text; one holding a
                    # `mut ref` changes what it borrows, which is its own right while it holds the borrow
                    return [(e.var, ())]
                if h is not None and h.kind != "closure":
                    return list(h.roots)
                return [(e.var, ())]
            if k in ("field", "this_prop"):
                f = getattr(e, "field", None)
                cls_t = getattr(e, "this_ty", None)
                if f is not None and self.field_path_ok(cls_t, f):
                    return [(self.this, (e.name,))]
                return [(self.this, ())]
            return []
        if isinstance(e, A.This):
            return [(self.this, ())]
        if isinstance(e, A.Member):
            base = self.place_roots(e.obj)
            if getattr(e, "kind", None) == "field" and self.field_path_ok(getattr(e.obj, "ty", None), getattr(e, "field", None)):
                return [(r, p + (e.name,)) for r, p in base]
            return [(r, p) for r, p in base]
        if isinstance(e, A.Index):
            return self.place_roots(e.obj)
        if isinstance(e, (A.NotNull, A.AsExpr)):
            return self.place_roots(e.expr)
        return []

    def value_roots(self, e):
        """Where a borrowed value comes from (empty for owned values)."""
        if e is None:
            return []
        if isinstance(e, (A.Name, A.Member, A.Index, A.This)):
            return self.place_roots(e)
        if isinstance(e, (A.NotNull, A.AsExpr)):
            return self.value_roots(e.expr)
        if isinstance(e, A.Elvis):
            return self.value_roots(e.left) + self.value_roots(e.right)
        if isinstance(e, A.IfExpr):
            out = self.block_value_roots(e.then)
            if isinstance(e.els, A.Block):
                out += self.block_value_roots(e.els)
            elif e.els is not None:
                out += self.value_roots(e.els)
            return out
        if isinstance(e, A.WhenExpr):
            out = []
            for br in e.branches:
                out += self.block_value_roots(br.body)
            return out
        if isinstance(e, (A.BlockExpr, A.UnsafeBlock)):
            return self.block_value_roots(e.block)
        if isinstance(e, A.Call):
            recv = getattr(e, "recv", None)
            if borrowish(getattr(e, "ty", None)):
                out = self.value_roots(recv) if recv is not None else []
                # f(ref x) / Parser(ref text): the result borrows from what was lent to it
                for a in e.args:
                    if a.ref is not None or borrowish(getattr(a.value, "ty", None)):
                        out += self.value_roots(a.value)
                return out
        if isinstance(e, A.ListLit):
            out = []
            for x in e.items if hasattr(e, "items") else []:
                out += self.value_roots(x)
            return out
        return []

    def block_value_roots(self, b):
        if isinstance(b, A.Block) and b.stmts and isinstance(b.stmts[-1], A.ExprStmt):
            return self.value_roots(b.stmts[-1].expr)
        if isinstance(b, A.Expr):
            return self.value_roots(b)
        return []

    # ------------------------------------------------------------ statements
    def block(self, b):
        start = self.pos + 1
        defers = []
        for s in b.stmts:
            if isinstance(s, A.Defer):
                defers.append(s)
                continue
            self.stmt(s)
        for d in reversed(defers):
            self.block(d.body)
        if b.stmts and self.ends_in_return(b.stmts[-1]):
            # nothing after this block is reached from inside it
            end = self.pos
            for p in range(start, end + 1):
                if p in self.pos_dead:
                    self.pos_dead[p] = self.pos_dead[p] + [(start, end)]

    def ends_in_return(self, s):
        if isinstance(s, A.Return):
            return True
        if isinstance(s, A.ExprStmt):
            e = s.expr
            if isinstance(e, A.JumpExpr) and isinstance(e.stmt, A.Return):
                return True
            if isinstance(e, A.Call) and isinstance(e.callee, A.Name) and e.callee.name in ("panic", "TODO") \
                    and getattr(e, "kind", None) == "builtin":
                return True
        return False

    def stmt(self, s):
        if isinstance(s, A.VarDecl):
            self.expr(s.init)
            p = self.tick()
            v = getattr(s, "var", None)
            if v is None:
                return
            init = s.init
            if isinstance(init, A.Lambda) and getattr(init, "as_closure", False):
                h = Holder("closure", v, [], p, s, v.name)
                h.span = getattr(init, "_span", None)
                h.writes_caps, h.reads_caps = getattr(init, "_caps", (set(), set()))
                self.add_holder(h)
            elif borrowish(v.ty) and init is not None:
                roots = self.value_roots(init)
                if roots:
                    self.add_holder(Holder("local", v, roots, p, s, v.name))
        elif isinstance(s, A.Destructure):
            for part in getattr(s, "parts", []):
                self.stmt(part)
        elif isinstance(s, A.ExprStmt):
            self.expr(s.expr)
        elif isinstance(s, A.Yield):
            self.expr(s.value)
        elif isinstance(s, A.Assign):
            self.expr(s.value)
            t = s.target
            if s.op != "=":
                self.expr(t)
            elif isinstance(t, A.Name) and getattr(t, "kind", None) == "var":
                self.tick()           # the old value isn't read
            else:
                self.expr_place(t)
            p = self.tick()
            if isinstance(t, A.Name) and getattr(t, "kind", None) == "var":
                h = self.by_var.get(t.var)
                if h is not None:
                    return          # re-pointing a local borrow, not writing through it
                if isinstance(t.var.ty, RefTy):
                    return          # writes through a `mut ref` parameter
            self.writes.append((p, self.place_roots(t), s, "write"))
        elif isinstance(s, A.Return):
            self.expr(s.value)
            self.tick()
            self.check_returned_borrow(s.value)
        elif isinstance(s, A.While):
            loop = Loop(self.pos + 1)
            self.loops.append(loop)
            if s.do_while:
                self.block(s.body)
                self.expr(s.cond)
            else:
                self.expr(s.cond)
                self.block(s.body)
            self.loops.pop()
            loop.end = self.pos
        elif isinstance(s, A.For):
            self.expr_place(s.iterable)
            it_t = strip_ref(getattr(s.iterable, "ty", None))
            roots = []
            if getattr(s, "iter_kind", None) in ("list", "map") and isinstance(it_t, (ListTy, MapTy)):
                roots = self.place_roots(s.iterable)
            loop = Loop(self.pos + 1)
            self.loops.append(loop)
            p = self.tick()
            h = None
            if roots:
                h = Holder("loop", None, roots, p, s, None)
                h.iter_text = short(s.iterable)
                h.exclusive = getattr(s, "mut_iter", False)
                self.holders.append(h)
            for vi in (getattr(s, "var_info", None), getattr(s, "key_info", None), getattr(s, "val_info", None),
                       getattr(s, "index_info", None)):
                if getattr(s, "mut_iter", False):
                    break       # the loop itself holds the collection; writes go through the element
                if vi is not None and roots and borrowish(vi.ty):
                    self.add_holder(Holder("local", vi, roots, p, s, vi.name))
            self.block(s.body)
            self.loops.pop()
            loop.end = self.pos
            if h is not None:
                h.end = self.pos
        elif isinstance(s, A.LocalFun):
            pass

    def add_holder(self, h):
        self.holders.append(h)
        if h.var is not None:
            self.by_var[h.var] = h

    # ------------------------------------------------------------ expressions
    def expr_place(self, e):
        """Walk a place that is written or iterated (records reads of its parts)."""
        self.expr(e)

    def use_var(self, v, node):
        p = self.tick()
        self.uses.setdefault(v, []).append(p)
        self.reads.append((p, v, node))
        if getattr(v, "smart", None) and borrowish(v.ty) and v not in self.by_var:
            orig = getattr(v, "orig", None)
            if orig is not None:
                oh = self.by_var.get(orig)
                roots = list(oh.roots) if oh is not None and oh.kind != "closure" else [(orig, ())]
                h = Holder("smart", v, roots, p, node, v.name)
                self.add_holder(h)
        return p

    def expr(self, e):
        if e is None:
            return
        if isinstance(e, A.Name):
            k = getattr(e, "kind", None)
            if k == "var":
                p = self.use_var(e.var, e)
                if getattr(e, "moved_node", False):
                    self.writes.append((p, [(e.var, ())], e, "move"))
            elif k in ("field", "this_prop"):
                p = self.tick()
                if getattr(e, "moved_node", False):
                    self.writes.append((p, self.place_roots(e), e, "move"))
            return
        if isinstance(e, A.Lambda):
            self.lambda_expr(e)
            return
        if isinstance(e, A.IfExpr):
            self.expr(e.cond)
            self.branch.append((id(e), 0))
            self.block(e.then)
            self.branch.pop()
            if e.els is not None:
                self.branch.append((id(e), 1))
                if isinstance(e.els, A.Block):
                    self.block(e.els)
                else:
                    self.expr(e.els)
                self.branch.pop()
            return
        if isinstance(e, A.WhenExpr):
            self.expr(e.subject)
            for i, br in enumerate(e.branches):
                self.branch.append((id(e), i))
                for c in br.conds:
                    if not isinstance(c, A.IsPattern):
                        self.expr(c)
                if isinstance(br.body, A.Block):
                    self.block(br.body)
                else:
                    self.expr(br.body)
                self.branch.pop()
            return
        if isinstance(e, (A.BlockExpr, A.UnsafeBlock)):
            self.block(e.block)
            return
        if isinstance(e, A.JumpExpr):
            self.stmt(e.stmt)
            return
        if isinstance(e, A.Elvis):
            self.expr(e.left)
            self.branch.append((id(e), 1))
            self.expr(e.right)
            self.branch.pop()
            return
        if isinstance(e, A.Binary) and e.op in ("&&", "||"):
            self.expr(e.left)
            self.branch.append((id(e), 1))
            self.expr(e.right)
            self.branch.pop()
            return
        if isinstance(e, A.Call):
            self.call(e)
            return
        if isinstance(e, A.Member):
            self.expr(e.obj)
            p = self.tick()
            if getattr(e, "moved_node", False):
                self.writes.append((p, self.place_roots(e), e, "move"))
            return
        if isinstance(e, A.ObjectExpr):
            for n, v, t in getattr(e, "caps", []):
                self.use_var(v, e)
            return
        # generic: walk children in order
        for k, v in vars(e).items():
            if k in ("loc", "ty") or k.startswith("_"):
                continue
            if isinstance(v, A.Expr):
                self.expr(v)
            elif isinstance(v, list):
                for x in v:
                    if isinstance(x, A.Expr):
                        self.expr(x)
                    elif isinstance(x, A.Arg):
                        self.expr(x.value)
        self.tick()

    def lambda_expr(self, e):
        """Walk a lambda body in place, and note which outside variables it reads and changes."""
        start = self.pos + 1
        inside = set()

        def collect(n):
            if isinstance(n, A.VarDecl) and getattr(n, "var", None) is not None:
                inside.add(n.var)
            if isinstance(n, A.For):
                for a in ("var_info", "key_info", "val_info", "index_info"):
                    if getattr(n, a, None) is not None:
                        inside.add(getattr(n, a))
        self.c.walk(e, collect)
        for p in e.params:
            if getattr(p, "var_info", None) is not None:
                inside.add(p.var_info)
        stored = getattr(e, "stored", False) or getattr(e, "thread_lambda", False)
        if stored:
            # a stored lambda holds copies of what it uses: it borrows nothing
            saved = self.pos
            self.lambda_stack.append(start)
            self.block(e.body)
            self.lambda_stack.pop()
            e._span = (start, self.pos)
            e._caps = (set(), set())
            return
        nwrites = len(self.writes)
        self.lambda_stack.append(start)
        self.block(e.body)
        self.lambda_stack.pop()
        end = self.pos
        e._span = (start, end)
        writes, reads = set(), set()
        for p, roots, node, kind in self.writes[nwrites:]:
            for r, path in roots:
                if r not in inside and getattr(r, "kind", None) != "global":
                    writes.add((r, path))
        wvars = {r for r, _ in writes}
        for name in _collect_names(e.body):
            k = getattr(name, "kind", None)
            v = getattr(name, "var", None)
            if k == "var" and v is not None and v not in inside and v.kind != "global":
                if v not in wvars:
                    reads.add((v, ()))
            elif k in ("field", "this_prop"):
                for rp in self.place_roots(name):
                    reads.add(rp)
        e._caps = (writes, reads)

    def call(self, e):
        k = getattr(e, "kind", None)
        recv = getattr(e, "recv", None)
        c = e.callee
        if isinstance(c, A.Member):
            self.expr(c.obj)
        elif isinstance(c, A.Name) and getattr(c, "kind", None) == "var":
            self.use_var(c.var, c)
        claims = []      # (roots, exclusive, node, what)
        if recv is not None and not (isinstance(c, A.Member) and c.obj is recv):
            if recv not in [a.value for a in e.args]:
                self.expr(recv)
        excl_args = []     # earlier `mut ref` arguments: later arguments can't read them
        for a in e.args:
            nreads = len(self.reads)
            self.expr(a.value)
            v = a.value
            for p0, var, node in self.reads[nreads:]:
                for roots, xa in excl_args:
                    for r, path in roots:
                        if r is var and not path:
                            self.err(f"'{var.name}' is read here while an earlier argument of the same call "
                                     f"lends it as `mut ref`", node.loc,
                                     hint=f"read it into a local first (val v = ...), then make the call")
            if a.ref == "mut":
                excl_args.append((self.place_roots(v), True))
            if isinstance(v, A.Lambda):
                w, r = getattr(v, "_caps", (set(), set()))
                for rp in w:
                    claims.append(([rp], True, v, "a lambda that changes it"))
                for rp in r:
                    claims.append(([rp], False, v, "a lambda that reads it"))
            elif a.ref is not None or getattr(v, "nova_write", False):
                excl = a.ref == "mut" or getattr(v, "nova_write", False)
                claims.append((self.place_roots(v), excl, v, "`mut ref`" if excl else "`ref`"))
        p = self.tick()
        if recv is not None and k == "builtin_method" and getattr(e, "builtin", None) in MUTATING:
            recv.nova_write = True
        if recv is not None and getattr(recv, "nova_write", False):
            rr = self.place_roots(recv)
            claims.insert(0, (rr, True, recv, "the call's receiver"))
            self.writes.append((p, rr, recv, "write"))
        elif recv is not None:
            claims.insert(0, (self.value_roots(recv) or self.place_roots(recv), False, recv, "the call's receiver"))
        for a in e.args:
            if a.ref == "mut" or getattr(a.value, "nova_write", False):
                self.writes.append((p, self.place_roots(a.value), a.value, "write"))
        self.call_conflicts(e, claims)

    def call_conflicts(self, e, claims):
        for i in range(len(claims)):
            for j in range(i + 1, len(claims)):
                ra, xa, na, wa = claims[i]
                rb, xb, nb, wb = claims[j]
                if not (xa or xb) or na is nb:
                    continue
                hit = overlap(ra, rb)
                if hit is None:
                    continue
                name = self.root_name(ra + rb, hit)
                if wa == "the call's receiver":
                    if isinstance(nb, A.Lambda):
                        msg = (f"'{name}' is changed by this call while the lambda passed to it uses '{name}'"
                               if xa else f"the lambda changes '{name}' while this call is reading '{name}'")
                    else:
                        msg = (f"'{name}' is changed by this call and also passed to it as {wb}"
                               if xa else f"'{name}' is read by this call and also passed to it as {wb}")
                else:
                    msg = f"'{name}' is used twice in one call: as {wa} and as {wb}"
                self.err(msg, e.loc,
                         hint="a value can be lent to many readers or to one writer at a time; "
                              "make a copy with .copy(), or split this into two steps")

    # ------------------------------------------------------------ conflicts
    def exclusive(self, p, q):
        bp = dict(self.pos_branch.get(p, ()))
        for node, idx in self.pos_branch.get(q, ()):
            if node in bp and bp[node] != idx:
                return True
        return False

    def reachable(self, w, u):
        """Can control flow go from position w to a later use at u?"""
        for (s, e) in self.pos_dead.get(w, []):
            if u > e and not (s <= u <= e):
                return False
        return True

    def live_at(self, h, w):
        """Is holder h still needed at position w (a write)?"""
        if w <= h.decl_pos:
            return None
        if h.kind == "loop":
            return w if w <= h.end else None
        uses = self.uses.get(h.var, []) if h.var is not None else []
        for u in uses:
            if u > w and not self.exclusive(u, w) and self.reachable(w, u):
                return u
        # a use earlier in a loop that also contains w, and the borrow was made before the loop
        for loop in self.pos_loops.get(w, ()):
            if loop.start > h.decl_pos:
                for u in uses:
                    if loop.start <= u <= (loop.end or u) and u != w:
                        return u
        return None

    def check(self):
        # a holder used inside a closure lives as long as the closure
        closures = [h for h in self.holders if h.kind == "closure"]
        for c in closures:
            if c.span is None:
                continue
            s, e = c.span
            for h in self.holders:
                if h is c or h.var is None:
                    continue
                inside = [u for u in self.uses.get(h.var, []) if s <= u <= e]
                if inside:
                    self.uses[h.var] = self.uses.get(h.var, []) + self.uses.get(c.var, [])
        for h in self.holders:
            if h.kind == "closure":
                self.check_closure(h)
                continue
            if h.kind == "loop" and getattr(h, "exclusive", False):
                for p, v, node in self.reads:
                    if h.decl_pos < p <= h.end and any(r is v for r, _ in h.roots) and v is not getattr(h.node, "var_info", None):
                        self.err(f"'{v.name}' can't be used inside this loop: the loop changes its elements",
                                 node.loc, hint="read what you need into a local before the loop")
            for p, roots, node, kind in self.writes:
                if p <= h.decl_pos:
                    continue
                hit = overlap(h.roots, roots)
                if hit is None:
                    continue
                u = self.live_at(h, p)
                if u is None:
                    continue
                self.report(h, hit, node, kind, u)

    def check_closure(self, h):
        if h.span is None:
            return
        s, e = h.span
        caps = list(h.writes_caps | h.reads_caps)
        wvars = {r for r, _ in h.writes_caps}
        for p, roots, node, kind in self.writes:
            if p <= h.decl_pos or s <= p <= e:
                continue
            hit = overlap(caps, roots)
            if hit is not None:
                u = self.live_at(h, p)
                if u is not None:
                    verb = "moved" if kind == "move" else "changed"
                    nm = self.root_name(caps, hit)
                    self.err(f"'{nm}' can't be {verb} here: the lambda '{h.name}' "
                             f"{'changes' if hit in wvars else 'reads'} it and is used again later",
                             node.loc, hint=f"call '{h.name}' for the last time first, "
                                            f"or keep '{nm}' in an AtomicInt or a Shared")
        for p, v, node in self.reads:
            if p <= h.decl_pos or s <= p <= e or v not in wvars:
                continue
            if v is h.var:
                continue
            u = self.live_at(h, p)
            if u is not None:
                self.err(f"'{v.name}' can't be read here: the lambda '{h.name}' changes it and is used again later",
                         node.loc, hint=f"call '{h.name}' for the last time first, "
                                        f"or keep '{v.name}' in an AtomicInt or a Shared")

    def root_name(self, roots, root):
        if not isinstance(root, This):
            return root.name
        for r, p in roots:
            if r is root and p:
                return p[0]
        return "this object"

    def report(self, h, root, node, kind, use_pos):
        name = self.root_name(h.roots, root)
        loc = node.loc
        if h.kind == "loop":
            if kind == "move":
                msg = f"'{name}' can't be moved while the loop over {h.iter_text} is running"
            else:
                msg = f"'{name}' can't be changed while the loop over {h.iter_text} is running"
            it = h.iter_text.strip("'")
            self.err(msg, loc, hint=f"loop over a copy (`for (x in {it}.copy())`), "
                                    f"or collect the changes and apply them after the loop")
            return
        verb = "moved" if kind == "move" else "changed"
        if h.kind == "smart":
            self.err(f"'{name}' can't be {verb} here: it is smart-cast and still used as '{h.name}' afterwards",
                     loc, hint="finish using the smart-cast value first, or work on a copy")
            return
        self.err(f"'{name}' can't be {verb} while '{h.name}' still borrows from it", loc,
                 hint=f"'{h.name}' points into '{name}'; use `.copy()` when you make '{h.name}' to keep "
                      f"an independent value, or finish using '{h.name}' first",
                 note=(h.node.loc, f"'{h.name}' borrows from '{name}' here and is used again later"))


MUTATING = {"add", "addAll", "insert", "removeAt", "remove", "removeLast", "removeFirst", "clear", "set",
            "sort", "sortDescending", "sortBy", "sortByDescending", "sortWith", "shuffle", "reverse",
            "removeIf", "removeAll", "retainAll", "put", "putAll", "getOrPut", "append", "appendLine",
            "set_add", "set_remove", "set_clear", "set_addAll"}


def _collect_names(n):
    out = []
    _names(n, out)
    return out


def borrowish(t):
    if isinstance(t, RefTy):
        return not is_cheap(t.inner)
    if isinstance(t, NullableTy):
        return borrowish(t.inner)
    if isinstance(t, ClassTy) and getattr(t.info, "view", False):
        return True                       # an object of a class that holds `ref`s borrows too
    if isinstance(t, ListTy) and not isinstance(t, SliceTy):
        return borrowish(t.elem)
    return False


def overlap(ra, rb):
    """The shared root var if two lists of (root, path) overlap, else None."""
    for a, pa in ra:
        for b, pb in rb:
            if a is b:
                n = min(len(pa), len(pb))
                if pa[:n] == pb[:n]:
                    return a
    return None


def short(e):
    if isinstance(e, A.Name):
        return f"'{e.name}'"
    if isinstance(e, A.Member):
        inner = short(e.obj).strip("'")
        return f"'{inner}.{e.name}'"
    if isinstance(e, A.This):
        return "'this'"
    return "this collection"


def check_borrows(checker):
    return Borrows(checker).run()

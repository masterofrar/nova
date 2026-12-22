"""Nova types and the symbol information the checker builds."""
from dataclasses import dataclass, field
from typing import Optional


class Ty:
    nullable = False

    def __eq__(self, o):
        return type(self) is type(o) and self.key() == o.key()

    def __hash__(self):
        return hash(self.key())

    def key(self):
        return id(self)


class Prim(Ty):
    def __init__(self, name):
        self.name = name

    def key(self):
        return ("prim", self.name)

    def __str__(self):
        return self.name


INT = Prim("Int")
FLOAT = Prim("Float")
BOOL = Prim("Bool")
CHAR = Prim("Char")
STRING = Prim("String")
UNIT = Prim("Unit")
NOTHING = Prim("Nothing")
NULL = Prim("Nothing?")   # type of the `null` literal
ERROR = Prim("<error>")
SBUILDER = Prim("StringBuilder")
CONST_INT = Prim("const Int")    # the "bound" of a const type parameter: `<const N: Int>`


class ConstVal(Ty):
    """A number used as a type argument: the 3 in Matrix<3, 3>."""

    def __init__(self, n):
        self.n = n

    def key(self):
        return ("constval", self.n)

    def __str__(self):
        return str(self.n)


def is_const_tvar(t):
    return isinstance(t, TVar) and t.bound is CONST_INT
ANY = Prim("Any")
PRIMS = {"Int": INT, "Float": FLOAT, "Bool": BOOL, "Boolean": BOOL, "Char": CHAR,
         "String": STRING, "Unit": UNIT, "Nothing": NOTHING, "Double": FLOAT, "Long": INT,
         "StringBuilder": SBUILDER, "Any": ANY}


class ClassTy(Ty):
    def __init__(self, info, args=None):
        self.info = info
        self.args = list(args) if args else []

    def key(self):
        return ("class", self.info.name, tuple(a.key() for a in self.args))

    def __str__(self):
        name = getattr(self.info.decl, "display", None) or self.info.name
        if self.args:
            return f"{name}<{', '.join(map(str, self.args))}>"
        return name

    def subst_map(self):
        """{type parameter name: argument} for a generic class type."""
        return {tv.name: a for tv, a in zip(self.info.tparams, self.args)}


class EnumTy(Ty):
    def __init__(self, info):
        self.info = info

    def key(self):
        return ("enum", self.info.name)

    def __str__(self):
        return getattr(self.info.decl, "display", None) or self.info.name


class UnionTy(Ty):
    def __init__(self, info):
        self.info = info

    def key(self):
        return ("union", self.info.name)

    def __str__(self):
        return self.info.name


class ListTy(Ty):
    def __init__(self, elem):
        self.elem = elem

    def key(self):
        return ("list", self.elem.key())

    def __str__(self):
        return f"List<{self.elem}>"


class SetTy(ListTy):
    """Set<T>: unique elements in insertion order. Reads like a List (map, filter, for, in ...)."""

    def key(self):
        return ("set", self.elem.key())

    def __str__(self):
        return f"Set<{self.elem}>"


class SliceTy(ListTy):
    """Slice<T>: a read-only window into part of a list, without copying (Rust `[T]`).
    Always used borrowed: the type `Slice<T>` means `ref Slice<T>`."""

    def key(self):
        return ("slice", self.elem.key())

    def __str__(self):
        return f"Slice<{self.elem}>"


class ArrayTy(ListTy):
    """Array<T, N>: exactly N values, stored inline (on the stack); Rust `[T; N]`."""

    def __init__(self, elem, n):
        self.elem = elem
        self.n = n

    def key(self):
        return ("array", self.elem.key(), self.n)

    def __str__(self):
        return f"Array<{self.elem}, {self.n}>"


class MapTy(Ty):
    def __init__(self, k, v):
        self.k = k
        self.v = v

    def key(self):
        return ("map", self.k.key(), self.v.key())

    def __str__(self):
        return f"Map<{self.k}, {self.v}>"


class NullableTy(Ty):
    nullable = True

    def __init__(self, inner):
        self.inner = inner

    def key(self):
        return ("null", self.inner.key())

    def __str__(self):
        return f"{self.inner}?"


class ResultTy(Ty):
    def __init__(self, ok, err):
        self.ok = ok
        self.err = err

    def key(self):
        return ("result", self.ok.key(), self.err.key())

    def __str__(self):
        return f"Result<{self.ok}, {self.err}>"


class FnTy(Ty):
    def __init__(self, params, ret, pos=None):
        self.params = params
        self.ret = ret
        # for function parameters: "impl" (generic closure), "dyn" (passed along), "stored" (kept)
        self.pos = pos

    def key(self):
        return ("fn", tuple(p.key() for p in self.params), self.ret.key())

    def __str__(self):
        return f"({', '.join(map(str, self.params))}) -> {self.ret}"


class RangeTy(Ty):
    def key(self):
        return ("range",)

    def __str__(self):
        return "IntRange"


RANGE = RangeTy()


class ConcTy(Ty):
    """Shared<T>, Channel<T>, Task<T>, Thread<T>."""

    def __init__(self, kind, inner):
        self.kind = kind
        self.inner = inner

    def key(self):
        return ("conc", self.kind, self.inner.key())

    def __str__(self):
        return f"{self.kind}<{self.inner}>"


ATOMIC = Prim("AtomicInt")
# C interop: fixed-size numbers, C strings and raw pointers
INT8, INT16, INT32 = Prim("Int8"), Prim("Int16"), Prim("Int32")
UINT8, UINT16, UINT32, UINT64 = Prim("UInt8"), Prim("UInt16"), Prim("UInt32"), Prim("UInt64")
FLOAT32 = Prim("Float32")
SIZE = Prim("Size")     # the only pointer-width number: 64 bits on x86-64 and ARM64, 32 on 32-bit CPUs
CSTR = Prim("CStr")
CNUMS = {INT8: "i8", INT16: "i16", INT32: "i32", UINT8: "u8", UINT16: "u16", UINT32: "u32", UINT64: "u64",
         SIZE: "usize", FLOAT32: "f32"}
CINTS = {t for t in CNUMS if t is not FLOAT32}


class PtrTy(Ty):
    """Ptr<T>: a raw pointer. Making and comparing one is safe; using it needs `unsafe`."""

    def __init__(self, inner):
        self.inner = inner

    def key(self):
        return ("ptr", self.inner.key())

    def __str__(self):
        return f"Ptr<{self.inner}>"

ABOOL = Prim("AtomicBool")
COMPARABLE = Prim("Comparable")   # bound only: values can be ordered with < > and sorted
EQUATABLE = Prim("Equatable")     # bound only: values can be compared with ==
REFLECTABLE = Prim("Reflect")     # bound only: a @Reflect type (has T::class, works with Json.encode/decode)
JSONVAL_SENTINEL = Prim("__never")
JSONABLE = Prim("JsonCodable")    # bound only: values Json.encode / Json.decode can handle


class TVar(Ty):
    def __init__(self, name, bound=None):
        self.name = name
        self.bound = bound

    def key(self):
        return ("tvar", self.name)

    def __str__(self):
        return self.name


class RefTy(Ty):
    """A borrowed value: `ref T` (mut=False) or `mut ref T` (mut=True)."""

    def __init__(self, inner, mut=False):
        self.inner = inner
        self.mut = mut

    def key(self):
        return ("ref", self.inner.key(), self.mut)

    def __str__(self):
        if isinstance(self.inner, SliceTy) and not self.mut:
            return str(self.inner)          # a Slice is always borrowed: `Slice<Int>`
        return ("mut ref " if self.mut else "ref ") + str(self.inner)


def strip_ref(t):
    while isinstance(t, RefTy):
        t = t.inner
    return t


def nullable(t):
    if isinstance(t, NullableTy) or t is NULL:
        return t
    return NullableTy(t)


def is_copy(t):
    """Rust `Copy` types: reading them never moves."""
    t = strip_ref(t)
    if t in (INT, FLOAT, BOOL, CHAR, UNIT, NOTHING) or t in CNUMS or isinstance(t, PtrTy):
        return True
    if isinstance(t, EnumTy):
        return True
    if isinstance(t, ClassTy) and getattr(t.info, "value_copy", False):
        return True
    if isinstance(t, NullableTy):
        return is_copy(t.inner)
    return False


def is_ref_class(info):
    """`ref class` (one thread) and `shared class` (thread-safe): objects with identity, shared by handle."""
    return info is not None and ("ref" in info.modifiers or "shared" in info.modifiers)


def is_ref_obj(t):
    t = strip_ref(t)
    if isinstance(t, NullableTy):
        t = strip_ref(t.inner)
    return isinstance(t, ClassTy) and is_ref_class(t.info)


def is_cheap(t):
    """Types that are copied (cloned) implicitly on read, so they never 'move'."""
    t = strip_ref(t)
    if isinstance(t, ClassTy) and is_ref_class(t.info):
        return True     # a handle: copying it shares the object
    if is_copy(t) or t is STRING or t is RANGE or t is ATOMIC or t is ABOOL or t is ANY:
        return True
    if isinstance(t, ConcTy) and t.kind in ("Shared", "Channel", "Rc", "Weak", "SharedRw"):
        return True
    if isinstance(t, FnTy):
        return True     # stored functions are shared (reference counted)
    if isinstance(t, ClassTy) and getattr(t.info, "native", None):
        return True     # standard-library objects are shared handles
    if isinstance(t, ClassTy) and "value" in t.info.modifiers:
        return True
    if isinstance(t, NullableTy):
        return is_cheap(t.inner)
    return False


# ---------------------------------------------------------------- symbols

@dataclass(eq=False)
class FieldInfo:
    name: str
    ty: Ty
    mutable: bool
    owner: "ClassInfo"
    init: object = None             # Expr or None
    ctor_param: bool = False
    visibility: str = "public"
    loc: object = None
    stored: bool = True             # has storage in the struct
    getter: object = None           # FunInfo get_<name> for virtual/computed properties
    setter: object = None           # FunInfo set_<name>


@dataclass(eq=False)
class ParamInfo:
    name: str
    ty: Ty
    default: object = None
    vararg: bool = False


@dataclass(eq=False)
class FunInfo:
    name: str
    params: list
    ret: Optional[Ty]
    decl: object
    owner: Optional["ClassInfo"] = None
    type_params: list = field(default_factory=list)   # list[TVar]
    receiver: Optional[Ty] = None                     # extension functions
    modifiers: set = field(default_factory=set)
    checking: bool = False
    rust_name: str = ""

    @property
    def is_abstract(self):
        return "abstract" in self.modifiers or (self.decl is not None and self.decl.body is None)

    @property
    def is_mut(self):
        return "mut" in self.modifiers or "consume" in self.modifiers

    @property
    def is_consume(self):
        return "consume" in self.modifiers

    @property
    def is_override(self):
        return "override" in self.modifiers

    @property
    def is_open(self):
        return bool({"open", "abstract", "override"} & self.modifiers)


@dataclass(eq=False)
class ClassInfo:
    name: str
    decl: object
    kind: str                         # "class" | "interface"
    modifiers: set
    base: Optional["ClassInfo"] = None
    interfaces: list = field(default_factory=list)
    fields: dict = field(default_factory=dict)       # own fields only
    methods: dict = field(default_factory=dict)      # own methods only
    ctor_params: list = field(default_factory=list)  # ParamInfo
    subclasses: list = field(default_factory=list)
    implementors: list = field(default_factory=list)  # for interfaces
    resolved: bool = False
    statics: dict = field(default_factory=dict)      # companion members: FunInfo | VarDecl
    overloads: dict = field(default_factory=dict)    # name -> [FunInfo, ...] when overloaded
    tparams: list = field(default_factory=list)      # generic classes: [TVar]
    tvars: dict = field(default_factory=dict)        # name -> TVar
    boxed: bool = False                              # self-referencing: stored as Box<Self>

    def self_ty(self):
        return ClassTy(self, self.tparams)

    @property
    def is_interface(self):
        return self.kind == "interface"

    @property
    def is_abstract(self):
        return "abstract" in self.modifiers or "sealed" in self.modifiers or self.is_interface

    @property
    def is_open(self):
        return "open" in self.modifiers

    @property
    def is_data(self):
        return "data" in self.modifiers

    @property
    def is_sealed(self):
        return "sealed" in self.modifiers

    @property
    def polymorphic(self):
        """Values of this static type are boxed trait objects."""
        return (self.is_open or self.is_abstract) and not ("ref" in self.modifiers or "shared" in self.modifiers)

    @property
    def ref_dyn(self):
        """A ref/shared class in a class hierarchy: handles point at any subclass's state."""
        return ("ref" in self.modifiers or "shared" in self.modifiers) and \
            (self.is_open or self.is_abstract or self.base is not None)

    def ancestors(self):
        """Base classes, nearest first."""
        out = []
        c = self.base
        while c:
            out.append(c)
            c = c.base
        return out

    def chain(self):
        return [self] + self.ancestors()

    def root(self):
        c = self
        while c.base:
            c = c.base
        return c

    def all_interfaces(self):
        seen = []

        def add(i):
            if i not in seen:
                seen.append(i)
                for j in i.interfaces:
                    add(j)
        for c in self.chain():
            for i in c.interfaces:
                add(i)
        if self.is_interface:
            for j in self.interfaces:
                add(j)
        return seen

    def is_subclass_of(self, other):
        if self is other:
            return True
        if other.is_interface:
            return other in self.all_interfaces()
        return other in self.ancestors()

    def find_field(self, name):
        for c in self.chain():
            if name in c.fields:
                return c.fields[name]
        for i in self.all_interfaces():
            if name in i.fields:
                return i.fields[name]
        return None

    def find_method(self, name):
        for c in self.chain():
            if name in c.methods:
                return c.methods[name]
        for i in self.all_interfaces():
            if name in i.methods:
                return i.methods[name]
        return None

    def descendants(self):
        out = []
        for s in self.subclasses:
            out.append(s)
            out.extend(s.descendants())
        return out

    def concrete_descendants(self):
        return [c for c in [self] + self.descendants() if not c.is_abstract]


@dataclass(eq=False)
class EnumInfo:
    name: str
    cases: list
    decl: object
    fields: dict = field(default_factory=dict)     # name -> ParamInfo (constant per case)
    methods: dict = field(default_factory=dict)    # name -> FunInfo


@dataclass(eq=False)
class UnionInfo:
    name: str
    members: list            # list[Ty]
    decl: object

    def variant_name(self, t):
        t = strip_ref(t)
        if isinstance(t, (ClassTy, EnumTy, UnionTy)):
            return t.info.name
        if isinstance(t, Prim):
            return t.name
        if isinstance(t, ListTy):
            return "List"
        return "V" + str(abs(hash(t.key())) % 10000)


def common_ancestor(a: ClassInfo, b: ClassInfo):
    for c in a.chain():
        if b.is_subclass_of(c):
            return c
    for i in a.all_interfaces():
        if b.is_subclass_of(i):
            return i
    return None


PRIMS.update({"Int8": INT8, "Int16": INT16, "Int32": INT32, "Int64": INT, "UInt8": UINT8, "UInt16": UINT16,
              "UInt32": UINT32, "UInt64": UINT64, "Float32": FLOAT32, "Float64": FLOAT, "Byte": INT8,
              "Short": INT16, "UByte": UINT8, "UShort": UINT16, "UInt": UINT32, "ULong": UINT64, "CStr": CSTR, "Size": SIZE})

"""Nova syntax tree. Every node has `loc`; expressions get `ty` from the checker."""
from dataclasses import dataclass, field
from typing import Optional
from .diagnostics import Loc


@dataclass(eq=False)
class Node:
    loc: Loc


# ---------------------------------------------------------------- type syntax

@dataclass(eq=False)
class TypeRef(Node):
    name: str                       # "Int", "List", "User", "(fn)"
    args: list = field(default_factory=list)
    nullable: bool = False
    ref: Optional[str] = None       # None | "ref" | "mut"
    fn_params: Optional[list] = None  # for function types: list[TypeRef]
    fn_ret: Optional["TypeRef"] = None


# ---------------------------------------------------------------- expressions

@dataclass(eq=False)
class Expr(Node):
    def __post_init__(self):
        self.ty = None


@dataclass(eq=False)
class IntLit(Expr):
    value: int


@dataclass(eq=False)
class FloatLit(Expr):
    value: float


@dataclass(eq=False)
class BoolLit(Expr):
    value: bool


@dataclass(eq=False)
class CharLit(Expr):
    value: str


@dataclass(eq=False)
class StrLit(Expr):
    value: str


@dataclass(eq=False)
class Template(Expr):
    parts: list                    # str | Expr


@dataclass(eq=False)
class NullLit(Expr):
    pass


@dataclass(eq=False)
class Name(Expr):
    name: str


@dataclass(eq=False)
class FunRef(Expr):
    name: str                       # ::name


@dataclass(eq=False)
class Yield(Stmt if False else Node):
    value: object                   # Expr
    all: bool = False               # yieldAll(xs)


@dataclass(eq=False)
class TemplateValue(Expr):
    parts: list                     # str | Expr, the body of a tagged template: tag"..."


@dataclass(eq=False)
class ClassLit(Expr):
    type: object                    # TypeRef: Point::class, T::class


@dataclass(eq=False)
class This(Expr):
    pass


@dataclass(eq=False)
class Super(Expr):
    pass


@dataclass(eq=False)
class ListLit(Expr):
    items: list


@dataclass(eq=False)
class Unary(Expr):
    op: str
    operand: Expr


@dataclass(eq=False)
class Binary(Expr):
    op: str
    left: Expr
    right: Expr


@dataclass(eq=False)
class Member(Expr):
    obj: Expr
    name: str
    safe: bool = False              # ?.


@dataclass(eq=False)
class Arg:
    value: Expr
    name: Optional[str] = None
    ref: Optional[str] = None       # "ref" | "mut"


@dataclass(eq=False)
class Call(Expr):
    callee: Expr                    # Name / Member / other
    args: list                      # list[Arg]
    type_args: list = field(default_factory=list)


@dataclass(eq=False)
class Index(Expr):
    obj: Expr
    index: Expr


@dataclass(eq=False)
class Lambda(Expr):
    params: list                    # list[Param]  (types may be None)
    body: "Block"
    implicit_it: bool = False


@dataclass(eq=False)
class IfExpr(Expr):
    cond: Expr
    then: "Block"
    els: Optional[object]           # Block | IfExpr | None


@dataclass(eq=False)
class WhenBranch:
    conds: list                     # list of Expr or IsPattern; empty = else
    body: object                    # Block
    loc: Loc = None


@dataclass(eq=False)
class IsPattern:
    type: TypeRef
    negated: bool = False
    loc: Loc = None


@dataclass(eq=False)
class Pattern(Node):
    """A destructuring pattern in a `when` branch or `is` test.
    kind: "wild" (_), "bind" (name), "value" (expr), "range" (in expr), "is" (is Type),
          "class" (Type(p, ...)), "list" ([p, ..rest, p])"""
    kind: str
    name: Optional[str] = None
    expr: Optional[Expr] = None
    type: Optional[TypeRef] = None
    subs: list = field(default_factory=list)
    rest: Optional[str] = None      # list pattern: name of `..rest` ("_" for a bare `..`)
    rest_at: int = -1               # index in subs where the rest goes


@dataclass(eq=False)
class WhenExpr(Expr):
    subject: Optional[Expr]
    branches: list


@dataclass(eq=False)
class IsExpr(Expr):
    expr: Expr
    type: TypeRef
    negated: bool = False


@dataclass(eq=False)
class AsExpr(Expr):
    expr: Expr
    type: TypeRef
    safe: bool = False


@dataclass(eq=False)
class NotNull(Expr):
    expr: Expr


@dataclass(eq=False)
class Elvis(Expr):
    left: Expr
    right: Expr


@dataclass(eq=False)
class Try(Expr):                    # expr?
    expr: Expr


@dataclass(eq=False)
class RangeExpr(Expr):
    start: Expr
    end: Expr
    kind: str                       # ".." | "until" | "downTo"
    step: Optional[Expr] = None


@dataclass(eq=False)
class BlockExpr(Expr):
    block: "Block"


# ---------------------------------------------------------------- statements

@dataclass(eq=False)
class Stmt(Node):
    pass


@dataclass(eq=False)
class Block(Node):
    stmts: list


@dataclass(eq=False)
class VarDecl(Stmt):
    name: str
    type: Optional[TypeRef]
    init: Optional[Expr]
    mutable: bool


@dataclass(eq=False)
class Assign(Stmt):
    target: Expr
    op: str                         # "=", "+=", ...
    value: Expr


@dataclass(eq=False)
class ExprStmt(Stmt):
    expr: Expr


@dataclass(eq=False)
class Return(Stmt):
    value: Optional[Expr]


@dataclass(eq=False)
class Break(Stmt):
    label: Optional[str]


@dataclass(eq=False)
class Continue(Stmt):
    label: Optional[str]


@dataclass(eq=False)
class While(Stmt):
    cond: Expr
    body: Block
    label: Optional[str] = None
    do_while: bool = False


@dataclass(eq=False)
class For(Stmt):
    var: str
    iterable: Expr
    body: Block
    label: Optional[str] = None
    index_var: Optional[str] = None   # for ((i, x) in list.withIndex())


# ---------------------------------------------------------------- declarations

@dataclass(eq=False)
class Param:
    name: str
    type: Optional[TypeRef]
    default: Optional[Expr] = None
    loc: Loc = None
    prop: Optional[str] = None      # "val" | "var" in primary constructors
    vararg: bool = False
    visibility: str = "public"
    modifiers: set = field(default_factory=set)   # override / open on constructor properties


@dataclass(eq=False)
class FunDecl(Node):
    name: str
    params: list
    ret: Optional[TypeRef]
    body: Optional[object]          # Block | Expr | None (abstract)
    type_params: list = field(default_factory=list)   # list[(name, bound TypeRef|None)]
    receiver: Optional[TypeRef] = None                 # extension receiver
    modifiers: set = field(default_factory=set)        # open, abstract, override, mut, private...
    annotations: list = field(default_factory=list)


@dataclass(eq=False)
class PropDecl(Node):
    name: str
    type: Optional[TypeRef]
    init: Optional[Expr]
    mutable: bool
    modifiers: set = field(default_factory=set)
    getter: object = None          # Expr | Block | None
    setter: object = None          # (param name, Block) | None


@dataclass(eq=False)
class ClassDecl(Node):
    name: str
    kind: str                       # "class" | "interface"
    params: list                    # primary constructor params
    base: Optional[TypeRef]         # superclass
    base_args: list                 # args to superclass ctor
    interfaces: list                # list[TypeRef]
    members: list                   # FunDecl | PropDecl | InitBlock
    modifiers: set = field(default_factory=set)   # open abstract data sealed
    type_params: list = field(default_factory=list)
    annotations: list = field(default_factory=list)


@dataclass(eq=False)
class Companion(Node):
    members: list                   # FunDecl | PropDecl (static)


@dataclass(eq=False)
class InitBlock(Node):
    body: Block


@dataclass(eq=False)
class EnumDecl(Node):
    name: str
    cases: list                     # list[str]
    params: list = field(default_factory=list)      # enum class Planet(val mass: Float)
    case_args: dict = field(default_factory=dict)   # case name -> list[Arg]
    members: list = field(default_factory=list)     # methods
    interfaces: list = field(default_factory=list)


@dataclass(eq=False)
class UnionDecl(Node):
    name: str
    members: list                   # list[TypeRef]


@dataclass(eq=False)
class TopVal(Node):
    decl: VarDecl
    const: bool = False


@dataclass(eq=False)
class Import(Node):
    path: list                      # ["geo", "shapes", "Circle"] or [..., "*"]
    alias: Optional[str] = None


@dataclass(eq=False)
class Program(Node):
    decls: list
    imports: list = field(default_factory=list)


@dataclass(eq=False)
class LocalFun(Stmt):
    decl: "FunDecl"


@dataclass(eq=False)
class Destructure(Stmt):
    names: list                     # list[str]; "_" skips a component
    init: "Expr"
    mutable: bool


@dataclass(eq=False)
class TypeAlias(Node):
    name: str
    target: "TypeRef"


@dataclass(eq=False)
class AssocType(Node):
    """`type Item` in an interface, `type Item = Int` in a class implementing it."""
    name: str
    bound: Optional["TypeRef"] = None
    target: Optional["TypeRef"] = None


@dataclass(eq=False)
class ObjectExpr(Expr):
    decl: "ClassDecl"


@dataclass(eq=False)
class JumpExpr(Expr):
    stmt: "Stmt"                    # return / break / continue used as an expression


@dataclass(eq=False)
class Defer(Stmt):
    body: "Block"                   # runs when the enclosing block is left


@dataclass(eq=False)
class UnsafeBlock(Expr):
    block: "Block"                  # unsafe { ... }

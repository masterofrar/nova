# Nova Stage 1 (Core Language + Inheritance) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A working `nova` command that compiles Stage 1 Nova programs (core language plus C#/Java-style inheritance) to native binaries via Rust.

**Architecture:** Python front end (lexer → parser → checker) produces a typed AST; `codegen.py` emits one Rust crate per program that depends on the local `nova_rt` runtime crate by path; `driver.py` runs `cargo build --offline` and maps errors back to Nova lines.

**Tech Stack:** Python 3.13 standard library only; Rust 1.97, edition 2024, Cargo offline; no external crates.

**Spec:** Nova Language — Design (https://claude.ai/artifact/4ruUqQv6dC5D62vjbtGUVU)

## Global Constraints

- No third-party Python packages; no crates.io dependencies.
- `Int` = i64, `Float` = f64, `String` = runtime `Str` (Arc<str>, cheap clone), `T?` = `Option<T>`, `List<T>` = `Vec<T>`.
- Classes are final unless `open`/`abstract`; members final unless `open`/`abstract`/`override`.
- Value of open/abstract class type = `Box<dyn I_<Class>>`; final classes unboxed.
- Users never see generated Rust unless `--debug-rust`.
- Float printing matches Kotlin: `2.0` prints `2.0`.

## Review Focus

1. A base-class method calling an overridden method must dispatch to the subclass (template-method pattern).
2. Field of a grandparent class read through a grandchild and through a base-typed variable.
3. Mixed list `[Rect(..), Square(..)]` without a declared type infers the common base class.
4. A Nova type error must stop before rustc and print `file:line:col`.
5. `when` over a sealed hierarchy or enum missing a case is a compile error.

---

### Task 1: Scaffold, runtime crate, test runner
**Files:** Create `runtime/Cargo.toml`, `runtime/src/lib.rs`, `tests/run_tests.py`, `nova` (launcher script).
**Interfaces — Produces:** `nova_rt::{Str, Show, show}`; `Show::show(&self) -> String` implemented for i64, f64, bool, char, Str, Option<T>, Vec<T>, Result<T,E>, Box<dyn Fn..> excluded; `StrExt` methods: `length, uppercase, lowercase, trim, contains, starts_with, ends_with, split, substring, to_int, to_float, repeat`.
- [ ] Test: `tests/run/hello.nv` prints `Hello, Nova!`; runner compiles every `tests/run/*.nv`, compares to `.out`; every `tests/fail/*.nv` must fail with the text in its `// expect:` first line.
- [ ] Commit.

### Task 2: Lexer (`compiler/lexer.py`)
**Produces:** `tokenize(src: str, file: str) -> list[Token]`; `Token(kind, value, line, col)`; template strings as `TEMPLATE` tokens holding parts `list[str | list[Token]]`.
- [ ] Unit tests: keywords, numbers (`1`, `2.5`, `1_000`), strings with `$x` and `${a.b}`, comments, newline tokens, `?.`, `?:`, `!!`, `..`, `->`, `@label`.

### Task 3: AST + parser (`compiler/ast.py`, `compiler/parser.py`)
**Produces:** `parse(tokens) -> Program`; Pratt expression parser; declarations: fun (generic, extension, default args, expression body), class (open/abstract/data/sealed, primary ctor with val/var, base call, interfaces, members, init), interface, enum class, union, val/var, statements: if/when/while/for/return/break@/continue@.
- [ ] Unit tests parse each construct; syntax error reports `file:line:col`.

### Task 4: Type checker (`compiler/types.py`, `compiler/checker.py`)
**Produces:** `check(program) -> CheckedProgram` annotating every Expr with `.ty`; raises `NovaError` list.
Rules: local inference; null safety; smart cast for `if (x is T)`, `when (x) { is T -> }`, `if (x != null)`; exhaustive `when` on enum/sealed/union; unused `Result` error; override/open rules; abstract class not constructible; common-supertype for list literals.
- [ ] Fail tests: type mismatch, missing override target, calling abstract ctor, non-exhaustive when, null to non-null, unused Result, assigning `val`.

### Task 5: Rust codegen + driver (`compiler/codegen.py`, `compiler/driver.py`)
**Produces:** `generate(checked) -> str` (Rust source with `// nova:line` markers); `nova run|build|check|emit-rust`.
Inheritance lowering as in spec: struct embeds `__base`; trait `I_X` per open/abstract class with accessors `__X()`/`__X_mut()`, all methods as defaults; `__as_<Sub>()` downcasts in hierarchy root trait.
- [ ] Run tests: hello, arithmetic, control flow, functions with default/named args, classes, data classes (`toString`, `==`, `copy`), inheritance (3 levels, super, template method), interfaces, enums, unions, nullable, Result + `?`, lambdas + list ops, extensions, generics.

### Task 6: Examples + README
**Files:** `examples/*.nv`, `README.md`.
- [ ] Every example runs via `nova run`; README documents install and language tour.

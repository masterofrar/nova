# Nova

Nova is a systems programming language with Kotlin-style syntax, Rust-style memory
safety and native speed. Programs compile ahead of time into small, standalone
native executables, with no garbage collector and no runtime to install.

```kotlin
abstract class Shape(val name: String) {
    abstract fun area(): Float
    fun describe(): String = "$name with area ${area()}"   // calls the subclass's override
}

class Circle(val r: Float) : Shape("circle") {
    override fun area(): Float = 3.14159 * r * r
}

fun main() {
    val shapes: List<Shape> = [Circle(1.0), Circle(2.0)]
    for (s in shapes) println(s.describe())
}
```

**Status: prototype, Stages 1 and 3 done.** The core language works, including C#/Java-style
inheritance, plus a first version of the ownership checker. Concurrency also works:
threads, channels, parallel loops and async/await. Reflection, the standard library and
the tooling come in later stages (see the roadmap below).

## Requirements

- Python 3.10 or newer (the compiler is written in Python, standard library only)
- Rust 1.86 or newer with Cargo (Nova compiles through Rust; install it from https://rustup.rs)

No internet access is needed to build Nova programs.

## Quick start

**Easiest:** run the setup script. It installs Python and Rust if they're missing, then runs
the examples.

- Windows: double-click `setup-windows.bat`
- macOS and Linux: in a terminal in this folder, run `sh setup-mac-linux.sh`

Or do it by hand:

```sh
./nova run examples/hello.nv          # compile and run
./nova build examples/shapes.nv --release -o shapes
./shapes                              # a standalone native program
./nova check myprogram.nv             # report errors without building
python3 tests/run_tests.py            # run the test suite
```

On Windows, run the compiler as `python nova run hello.nv`.

## VS Code

The `editors/nova-lang-0.1.0.vsix` file adds Nova support to VS Code. It gives you:

- syntax colors and code shortcuts
- errors underlined as you type
- a value's type when you hover over it
- jumping to definitions with Ctrl+click
- an outline of your file
- a ▶ Run button

To install it, open the Extensions view in VS Code, click the `...` menu, choose
**Install from VSIX...** and pick the file. Then open the Nova folder with **File → Open Folder**.
See `editors/vscode/README.md` for details. To rebuild the file after changing the extension,
run `python3 tools/package_vscode.py`.

## Language tour

### Basics

```kotlin
val name = "Nova"            // immutable
var count = 0                // mutable
count += 1
val ratio: Float = 2         // Int literals adapt to Float
println("Hello, $name! ${count * 2}")

fun greet(name: String, greeting: String = "Hello"): String = "$greeting, $name"
greet("Lina", greeting = "Hi")      // default and named arguments

for (i in 1..10) { }                 // also: 0 until n, 10 downTo 0 step 2
outer@ for (i in 0..9) { for (j in 0..9) if (i * j > 20) break@outer }

val size = when {
    count < 10 -> "small"
    else -> "large"
}
```

### Null safety

`T?` is the only kind of type that can hold `null`.

```kotlin
val email: String? = findEmail(id)
println(email?.length)               // null if email is null
println(email ?: "no email")
if (email != null) println(email.uppercase())   // smart cast
```

### Errors without exceptions

```kotlin
fun parseAge(s: String): Result<Int, String> {
    val n = s.toInt()
    if (n == null) return Err("not a number")   // n is an Int after this line
    return Ok(n)
}

fun nextYear(s: String): Result<Int, String> {
    val age = parseAge(s)?           // `?` passes the error up to the caller
    return Ok(age + 1)
}
```

Ignoring a `Result` is a compile error.

### Classes and inheritance

- Classes are final unless marked `open` or `abstract`. Methods are final unless marked
  `open`, `abstract` or `override`.
- A class has one base class and any number of interfaces.
- `super.method()` calls the parent's version of a method.
- A method in a base class that calls an overridden method runs the subclass's version.

```kotlin
open class Animal(val name: String) {
    var energy = 10
    open fun sound(): String = "..."
    fun speak(): String = "$name says ${sound()}"
    mut fun eat(food: Int) { energy += food }   // `mut fun` may change the object
}

class Dog(name: String) : Animal(name) {
    override fun sound(): String = "Woof"
}

interface Greeter {
    fun name(): String
    fun greet(): String = "Hello from ${name()}"  // default method
}

data class User(val id: Int, val name: String)    // toString, ==, copy()
val u2 = User(1, "Lina").copy(name = "Lina K")

enum class Color { Red, Green, Blue }
union Pet = Cat | Dog                             // one of several types
sealed class Expr                                  // closed hierarchy
```

`when` over an enum, a union or a sealed class must cover every case, or the code
won't compile. `is` and `as?` work on class hierarchies, with smart casts.

```kotlin
// visibility: private (this class), protected (this class and subclasses), public (default)
open class Base {
    private var secret = 1
    protected fun helper(): Int = secret
}

// properties with getters and setters
class Thermometer {
    var celsius: Float = 0.0
        set(value) { field = if (value < -273.15) -273.15 else value }   // `field` is the stored value
    val fahrenheit: Float get() = celsius * 9.0 / 5.0 + 32.0             // computed, no storage
}

// abstract, open and interface properties
interface Named { val name: String }
abstract class Animal(override val name: String) : Named {
    abstract val legs: Int
    open val sound: String = "..."
}

// operator overloading: + - * / % unary -, compareTo (< > <= >=), [] get/set, `in` (contains)
data class Vec2(val x: Float, val y: Float) {
    operator fun plus(o: Vec2): Vec2 = Vec2(x + o.x, y + o.y)
    operator fun compareTo(o: Vec2): Int = (x - o.x).toInt()
}

// static members
class Money(val cents: Int) {
    companion {
        val ZERO = Money(0)
        fun of(dollars: Int): Money = Money(dollars * 100)
    }
}
Money.of(5)

// overloading: same name, different parameter types
fun area(side: Float): Float = side * side
fun area(w: Float, h: Float): Float = w * h

// generic classes, including ones that refer to themselves
class Stack<T> {
    val items: List<T> = []
    mut fun push(x: T) { items.add(x) }
    mut fun pop(): T? = if (items.isEmpty()) null else items.removeLast()
}
class Node<T>(val value: T, var next: Node<T>?)     // stored indirectly, automatically
```

### Ownership and borrowing

Every object has one owner. Passing an object to a function moves it, and Nova
reports any later use as an error. To lend an object instead, pass it with `ref`
(read-only) or `mut ref` (changeable). There are no lifetime annotations: borrows
only live as function parameters and local variables.

```kotlin
fun audit(acc: ref Account): String = "${acc.owner}: ${acc.balance}"
fun payDay(acc: mut ref Account, amount: Int) { acc.deposit(amount) }

var acc = Account("Lina")
payDay(mut ref acc, 50)
println(audit(ref acc))
```

```
error: 'b' was moved and can't be used again
  --> main.nv:7:10
   |
 7 |     take(b)
   |          ^
note: 'b' was moved at line 6 (main.nv:6:10)
hint: pass it with `ref b` to lend it instead, or make a copy with `.copy()`
```

Numbers, `Bool`, `Char`, `String` and enums are cheap values. They are copied
automatically and never move.

### Lambdas and collections

```kotlin
val nums = [5, 3, 8, 1]
nums.filter { it > 2 }.map { it * 10 }.sorted()
products.sortedBy { it.price }.joinToString(", ") { it.name }
products.groupBy { it.category }
val total = products.sumOf { it.price * it.qty.toFloat() }

val scores = Map<String, Int>()
scores["ann"] = 90
println(scores["ann"] ?: 0)

fun <T> firstOr(xs: ref List<T>, fallback: T): T = if (xs.isEmpty()) fallback else xs[0].copy()
fun String.shout(): String = uppercase() + "!"          // extension function
```

### Concurrency

Nova checks thread safety at compile time. These mistakes are errors, not bugs found later:

- an object borrowed by a thread
- a parallel loop changing an outside variable
- an object used after it moved into a thread

```kotlin
// threads and shared state
val counter = Shared(0)                       // changed only while locked
val threads = (1..4).map { spawn { repeat(1000) { counter.lock() += 1 } } }
threads.joinAll()
println(counter.get())                        // 4000

val hits = AtomicInt(0)                       // lock-free counter
parFor(0 until 500) { i -> hits.add(1) }      // runs on every CPU core
val squares = nums.parMap { it * it }         // keeps the order

// channels, like Go
val jobs = Channel<Job>(10)                   // capacity 10; Channel<Job>() is unlimited
spawn { for (j in work) jobs.send(j); jobs.close() }
for (job in jobs) handle(job)                 // ends when the channel is closed

select {                                      // wait on several channels at once
    onReceive(fast) { msg -> println(msg) }
    onReceive(slow) { n -> println(n) }
    onTimeout(1000) { println("timeout") }
}

// async / await with structured concurrency
async fun fetchPrice(item: String): Int { sleep(30); return item.length * 7 }

val total = taskScope {                       // every task inside finishes before this returns
    val a = fetchPrice("tea")
    val b = async { slowSquare(4) }
    a.await + b.await
}
```

If a task inside `taskScope` fails, its sibling tasks are cancelled at their next `sleep`,
`.await` or channel wait. The scope then raises the first real error.

## How it works

Nova compiles ahead of time, in these stages:

1. **lexer → parser → type checker → ownership checker.** These stages are Nova's own
   checks. They catch mistakes and report them in Nova's terms.
2. **Rust code generator.** It writes a Rust program that's equivalent to the Nova program.
3. **cargo / rustc.** Rust compiles that program to native code. Rust's own checks act as a
   second safety net.

Inheritance is lowered to Rust in four steps:

- Each class becomes a struct that embeds its parent.
- Each open or abstract class becomes a trait whose default methods call shared function
  bodies, which gives true virtual dispatch.
- A value whose type is an open class is a `Box<dyn Trait>`.
- Final classes stay unboxed and have no dispatch cost.

`nova emit-rust file.nv` shows the generated code.

```
compiler/   lexer.py  parser.py  ast.py  types.py  checker.py  ownership.py  codegen.py  driver.py
runtime/    nova_rt Rust crate: strings, printing, ranges, maps, list helpers, concurrency (conc.rs)
tests/      run/ (programs + expected output), fail/ (expected compile errors), panic/ (expected runtime errors)
examples/   hello, shapes, bank, inventory, library (object-oriented features), pipeline (concurrency)
```

## Roadmap

| Stage | Contents | Status |
|---|---|---|
| 1. Core language | syntax, types, null safety, classes, inheritance, interfaces, enums, unions, sealed, lambdas, collections, generic functions and classes, extensions, Result, properties, operators, static members, overloading, visibility | **done** |
| 2. Safety | full ownership checker, `Rc`/`Weak`, `deinit`, `defer`, `unsafe`, C interop | started: moves, loop moves, borrow mutability |
| 3. Concurrency | `spawn`, `Shared`, `AtomicInt`, channels, `select`, `parMap`/`parFor`/`parFilter`, async/await, `taskScope` with cancellation | **done** |
| 4. Reflection | `@Reflect`, `@derive`, `const fun`, generators | planned |
| 5. Standard library | files, JSON, regex, time, TCP, HTTP, SQLite | planned |
| 6. Tools and platforms | VS Code extension (errors, hover, go to definition, outline, run/build) | **started** |
| | `nova new/test/fmt`, a language server for other IDEs, cross-compilation targets, CI | planned |

### Known limits of the prototype

- Every async task and every `spawn` runs on its own operating-system thread, and `.await`
  blocks the thread that waits. That's fine for hundreds of tasks, but not for many
  thousands. A lightweight scheduler (epoll/kqueue/IOCP) is planned behind the same syntax.
- Only top-level functions can be `async`, and they can't take `ref` parameters.
- `select` works on channels only.

- Generic classes are final: they can't be open or abstract or extend another class
  (they can implement interfaces). Their type parameters can't have bounds yet.
- Overloaded methods can't be open, abstract or override.
- Open, abstract and overriding properties must be `val`. Overriding properties that hold
  objects return a copy.
- Local `fun` declarations are not supported; use a lambda (`val f = { x: Int -> x * 2 }`).
- Inside a lambda, `return` is not allowed; the last expression is the lambda's result.
- `filter`, `sortedBy` and similar functions return copies of the objects they keep.
- Error messages for rare cases come from the Rust backend, labelled as such.

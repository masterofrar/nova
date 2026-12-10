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

The `editors/nova-lang-0.2.0.vsix` file adds Nova support to VS Code. It gives you:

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

// generic interfaces and open/abstract generic classes, with bounds
interface Repository<T> { fun all(): List<T>; fun count(): Int = all().size }
fun <T: Comparable> maxOf3(a: T, b: T, c: T): T = ...
```

More object-oriented features:

```kotlin
// enums with properties and methods
enum class Planet(val mass: Float, val radius: Float) {
    Earth(5.976e24, 6.37814e6),
    Jupiter(1.9e27, 7.1492e7);
    fun gravity(): Float = 6.67e-11 * mass / (radius * radius)
}
Planet.entries; Planet.valueOf("Earth"); Planet.Earth.name; Planet.Earth.ordinal

object Config { val appName = "Demo"; var launches = 0 }    // singleton
value class Meters(val v: Float)                              // a cheap wrapper type

// secondary constructors
class Temp(val celsius: Float) {
    constructor(fahrenheit: Int) : this((fahrenheit.toFloat() - 32.0) * 5.0 / 9.0)
}

// nested classes and sealed hierarchies
sealed class Shape {
    data class Circle(val r: Float) : Shape()
    data class Rect(val w: Float, val h: Float) : Shape()
    object Empty : Shape()
}
when (s) { is Shape.Circle -> ...; is Shape.Rect -> ...; else -> ... }

// anonymous objects (they keep copies of the local values they use)
val greeter = object : Greeter { override fun name(): String = prefix }

// super<I> picks between interface defaults with the same name
override fun hi(): String = super<A>.hi() + super<B>.hi()

// Any holds a value of any type; `is`, `as`, `as?` and `when` look inside
fun describe(x: Any): String = when (x) { is Int -> "int"; is String -> "text"; else -> "?" }

// scope functions and builders
val cfg = Config().apply { host = "example.com"; port = 8080 }
val n = cfg.run { port + 1 }
with(cfg) { println(host) }
val text = buildString { append("a"); appendLine("b") }

// extension properties, infix functions, type aliases, constants
val Point.length: Float get() = sqrt(x * x + y * y)
infix fun Vec2.dot(o: Vec2): Float = x * o.x + y * o.y
typealias Handler = (String) -> Unit
const val MAX = 10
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

// pairs, destructuring, maps and sets
val p = 3 to "three"                          // Pair(3, "three"); also Triple
val (q, r) = divmod(17, 5)                    // data classes, pairs and lists destructure
for ((name, age) in ages) println("$name is $age")
val prices = mapOf("apple" to 1.5, "pear" to 2.0)
val seen = mutableSetOf<String>()             // Set: add, remove, in, union, intersect, subtract
nums.fold(0) { acc, x -> acc + x }; nums.partition { it > 2 }; nums.zip(names)
nums.chunked(2); nums.windowed(3); lists.flatten(); words.flatMap { it.toList() }
people.sortedWith(compareBy({ it.age }, { it.name }))

// functions are values: store them, return them, pass them around
class Button(val label: String, val onClick: () -> Unit)
fun adder(n: Int): (Int) -> Int = { x -> x + n }
val ops = [::square, adder(5)]                // ::name refers to a function
fun main() {
    fun fib(n: Int): Int = if (n < 2) n else fib(n - 1) + fib(n - 2)   // local function
}
```

A function stored in a property, list or map is shared and can be sent to other threads,
so it can't change local variables from outside it (use an `AtomicInt` or a `Shared` for
that state). A lambda that does change a local stays a plain local closure: you can call it
and pass it to a function, but not store it.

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
examples/   hello, shapes, bank, inventory, library and shop (object-oriented features), pipeline (concurrency)
```

## Roadmap

| Stage | Contents | Status |
|---|---|---|
| 1. Core language | syntax, types, null safety, classes, inheritance, interfaces, enums with members, unions, sealed and nested classes, objects, anonymous objects, value classes, secondary constructors, Any, lambdas and function values, local functions, collections (List, Map, Set, Pair), destructuring, generics with bounds, extensions, Result, properties, operators, infix functions, scope functions, static members, overloading, visibility | **done** |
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

- Open, abstract and overriding properties must be `val`. Overriding properties that hold
  objects return a copy.
- Local functions can't use the enclosing function's variables (pass them as parameters),
  and anonymous objects keep copies of the local values they use.
- Not supported: `lateinit`, enum constants with their own bodies, `inner` classes,
  declaration-site variance (`out`/`in` are accepted and ignored), `equals`/`hashCode`
  overrides (data classes get them automatically).
- Inside a lambda, `return` is not allowed; the last expression is the lambda's result.
- `filter`, `sortedBy` and similar functions return copies of the objects they keep.
- Error messages for rare cases come from the Rust backend, labelled as such.

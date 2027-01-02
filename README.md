# Nova

[![CI](https://github.com/masterofrar/nova/actions/workflows/ci.yml/badge.svg)](https://github.com/masterofrar/nova/actions/workflows/ci.yml)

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

**Status: version 1.3. All seven stages are done: language, safety, concurrency, compile time,
standard library, platforms and tools.** The full documentation is on the website,
<https://masterofrar.github.io/nova/>, with an API reference for every standard library type. The standard library covers HTTPS, HTTP/2 and HTTP/3, WebSockets, TLS servers,
cryptography, compression and zip archives, and time zones. Programs can span many files (modules), and the language closes the main
gaps with Kotlin, Rust, C++ and C#: closures that share variables, pattern matching, delegation,
slices and borrowing classes, variance (also for interfaces and open classes), associated
types, const generics, fixed-size arrays, user code generators (`@macro`), a task-pool scheduler
whose async tasks don't hold threads while they wait, flows, panic recovery, inline assembly and
arena allocation. The core language works, including C#/Java-style
inheritance, and so do the safety checks (ownership, borrowing, `unsafe`, C interop),
concurrency (threads, channels, parallel loops, async/await), and reflection and compile-time
features (`@Reflect`, `@derive(Json)`, `const fun`, generators, lazy sequences, tagged templates,
context parameters). The standard library covers files, processes, time, math, JSON/CSV/TOML,
regular expressions, hashing, logging, TCP/UDP, an HTTP client and server, databases and a test
runner. One source file builds for Linux, Windows and macOS on x86-64 and ARM64
(see [Platforms and CPUs](#platforms-and-cpus)), and a Nova library can be the inside of an
[Android app](#android). The tools include a project generator, a formatter, a
package manager and a language server for any editor.

## Requirements

- Python 3.10 or newer (the compiler is written in Python, standard library only)
- Rust 1.86 or newer with Cargo (Nova compiles through Rust; install it from https://rustup.rs)

No internet access is needed to build Nova programs. (One exception: the first
[Android](#android) library that uses a database downloads SQLite's source.)

## Install

One command installs everything Nova needs, puts `nova` on your PATH and compiles Nova's
runtime once so your first build is quick. Run it again to update. What it does:

- installs Python 3, Rust and a C linker if they're missing (the Visual Studio C++ build tools
  on Windows, Apple's Command Line Tools on macOS)
- installs Nova into `~/.nova` (`%LOCALAPPDATA%\Nova` on Windows) and adds the VS Code
  extension if VS Code is installed

macOS and Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/masterofrar/nova/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/masterofrar/nova/main/install.ps1 | iex
```

From a downloaded copy of Nova, run `setup-windows.bat` (double-click) or
`sh setup-mac-linux.sh` instead. They run the same installer with the files in that folder.
To remove Nova, run `sh install.sh --uninstall` or `.\install.ps1 -Uninstall`.

Then open a new terminal:

```sh
nova new hello
cd hello
nova run
```

## Quick start

Inside the Nova folder you can also run the compiler directly:

```sh
./nova run examples/hello.nv          # compile and run
./nova build examples/shapes.nv --release -o shapes
./shapes                              # a standalone native program
./nova build examples/shapes.nv --small -o shapes   # optimized for size instead of speed
./nova check myprogram.nv             # report errors without building (also for a library of @export functions)
./nova test tests/unit/shop_test.nv   # run a file's @Test functions
./nova run examples/http_server.nv    # a JSON web API that tests itself
python3 tests/run_tests.py            # run the compiler's own test suite
```

On Windows, run the compiler as `python nova run hello.nv`.

## Projects, packages and formatting

`nova new` starts a project: a folder with a `nova.toml`, a `main.nv`, a module and a test file.
Inside the folder, commands need no file name.

```sh
nova new hello            # a program (nova new mylib --lib for a library)
cd hello
nova run                  # Hello, world!
nova run Alice            # arguments go to the program: Hello, Alice!
nova test                 # runs the @Test functions in every *_test.nv file
nova build --release      # writes build/hello
nova fmt                  # formats every .nv file in the project
nova fmt --check          # lists files that need formatting (for CI); changes nothing
```

`nova.toml` names the project and its entry file:

```toml
[package]
name = "hello"
version = "0.1.0"
main = "main.nv"          # a library has no main

[dependencies]
```

### Packages

Packages are Nova libraries fetched with git, the way Go modules work: any GitHub (or other git)
repository with a `lib.nv` and version tags like `v1.2.0` is a package, and there is no
registry server.

```sh
nova add github.com/someone/nova-json        # the newest version; nova add ...@1.2 for 1.2.x
nova add ../my-utils --path                   # a folder on this computer
nova deps                                     # the project's packages, and theirs
nova update                                   # newest allowed versions (nova update json: just one)
nova remove json
```

```toml
[dependencies]
json  = { git = "github.com/someone/nova-json", version = "1.2.0" }   # 1.2.0 up to, not including, 2.0.0
edge  = { git = "github.com/someone/edge", branch = "main" }
utils = { path = "../my-utils" }
```

```kotlin
import json.*                   // the package's lib.nv
import json.util.escape         // the package's util.nv (or util/escape.nv)
```

Versions follow Cargo's rules: `1.2.0` accepts newer compatible versions (below 2.0.0), `0.3`
accepts 0.3.x, and `=1.2.0` only that one. Two packages may need different major versions of a
third; both are used. `nova.lock` records the exact commit of every package, so every build
uses the same code (commit it with your project); `nova run`/`build` download what's missing,
and everything is cached in `~/.cache/nova/packages`, so builds work offline after that. To
publish a package, push a repository with `nova.toml` (made by `nova new mylib --lib`) and
`lib.nv`, and tag a version: `git tag v1.0.0 && git push --tags`.

Packages listed in the package index (`packages/index.json` in this repository) can be added
by name. `nova search <words>` searches it, and `nova add json` adds the package listed as
`json`. To list your own package, run `nova publish` in it. It checks that the package is ready
(a description, a version tag, `nova check` and `nova test` passing) and prints the entry to add
to the index with a pull request.

### Formatting

`nova fmt` puts code in one standard layout: 4-space indentation, spaces around operators and
after commas, `{ }` spacing, one blank line between top-level declarations, no trailing
spaces. It keeps your comments, line breaks and string contents. Before writing a file it
checks that the compiler would read the result exactly as before, so formatting can never
change what a program does. Editors can pipe unsaved text through `nova fmt --stdin`.

## Editors

Nova comes with a language server, `nova lsp`, so editors get errors as you type, hover types,
go to definition (across files), completion (also after a dot), signature help, find references,
rename, an outline and formatting.

**VS Code:** install `editors/nova-lang-1.3.0.vsix` (Extensions view → `...` menu →
**Install from VSIX...**), then open the Nova folder or your project with **File → Open Folder**.
It adds Run (▶ / Ctrl+F5), Build, Test, New Project and Format Document. See
`editors/vscode/README.md`; rebuild the file with `python3 tools/package_vscode.py`.

**Neovim, Helix, Zed, Sublime Text, Emacs, JetBrains IDEs and other editors:** point the editor's
LSP support at `python3 /path/to/nova/nova lsp` for `.nv` files. `docs/editors.md` has the
settings for each.

### Debugging

Breakpoints, stepping, the call stack and variables all work on the Nova source. In VS Code,
install the CodeLLDB extension, set breakpoints in a `.nv` file and press F5. From a terminal,
`nova debug app.nv` starts gdb or lldb, and `nova build -g` makes a debug build for any other
debugger. See [docs/debugging.md](docs/debugging.md).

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

### Modules and multiple files

Every `.nv` file is a module, named after its path from the project root: `geo/shapes.nv` is
`geo.shapes`. The project root is the folder that holds `nova.toml`, or else the folder of the
file you run. `nova run app.nv` compiles `app.nv` and every module it imports.

```kotlin
// geo/shapes.nv
data class Circle(val r: Float) { fun area(): Float = PI * r * r }
val PI = 3.14159
fun describe(c: ref Circle): String = "circle of area ${c.area()}"
private fun helper() { }               // private: only this file can use it
```

```kotlin
// app.nv
import geo.shapes.Circle               // one name
import geo.shapes.describe as info     // one name, renamed in this file
import geo.util.*                      // every public name of a module
import geo.shapes                      // the module itself: shapes.PI, shapes.Circle(...)

fun main() {
    val c = Circle(2.0)
    println(info(c))
    println(shapes.PI)
}
```

- A file sees its own declarations, the standard library, and what it imports. Using a name
  from another module without importing it is an error that names the `import` to add.
- Two modules can declare the same name. Each file uses the one it imports, and importing the
  same name from two modules with `*` is reported where the name is used.
- Extension functions are imported like other functions (`import text.utils.shout`).
- Modules can import each other in a cycle. Every module's `main` is ignored except the
  file you run. `nova test` runs the `@Test` functions of every module.
- `import std.*` lines are accepted and do nothing: the standard library is always there.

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

An error that stops the program (a failed `!!`, an index out of range, `panic(...)`) can be
caught where you choose, as a `Result`:

```kotlin
val r = catchPanic { riskyParse(input) }      // Ok(value) or Err("index 7 out of bounds for list of size 3")
println(r.errorOrNull())
```

While the error travels out, `deinit` and `defer` blocks run as usual, except for `defer` blocks that
use the object itself (`this` or its properties).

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

### Pattern matching

`when` branches can take values apart, test what's inside, and add an `if` guard. A lone
name in a pattern binds that part; `_` skips it; literals, `Color.RED` and `in 1..5` compare.

```kotlin
sealed class Shape
data class Circle(val r: Float) : Shape()
data class Rect(val w: Float, val h: Float) : Shape()

fun describe(s: ref Shape): String = when (s) {
    is Circle(r) if r > 10.0 -> "big circle"
    is Circle(r) -> "circle $r"
    is Rect(w, h) if w == h -> "square $w"
    is Rect(w, _) -> "rect $w wide"        // every case covered: no `else` needed
}

when (line) {
    is Line(Point(0, 0), to) -> "from the origin to $to"            // nested
    is Line(Point(x1, _), Point(x2, _)) if x1 == x2 -> "vertical"
    else -> "a line"
}

when (xs) {                                // lists
    [] -> "empty"
    [x] -> "one: $x"
    [first, .., last] if first == last -> "same ends"
    [head, ..rest] -> "$head, then $rest"
}

when (n) {
    in 90..100 -> "A"
    else if n < 0 -> "invalid"             // Kotlin-style guard on else
    else -> "other"
}

if (shape is Rect(w, h) && w > 0.0) println(w * h)     // also in `if` and `&&`
```

A pattern that always matches (like `is Rect(w, _)`) counts toward covering a sealed class;
a branch with an `if` guard doesn't. Class patterns match the properties of the primary
constructor, in order (data classes, `Pair`, `Triple`).

### Delegation

`by` hands a property, a local or a whole interface to another object:

```kotlin
class Settings {
    val config: String by lazy { loadConfig() }        // computed on first use, then remembered
    var theme: String by Delegates.observable("light") { old, new -> println("$old -> $new") }
    var volume: Int by Delegates.vetoable(5) { old, new -> new in 0..10 }   // refuses 50
}

fun main() {
    val answer by lazy { expensive() }                  // never computed if never read
}

interface Printer { fun print(text: String): String; fun name(): String }
class Loud(val inner: Printer) : Printer by inner {     // forwards everything it doesn't override
    override fun name(): String = "loud " + inner.name()
}
```

Any class with `fun getValue(): T` (and `mut fun setValue(value: T)` for a `var`) can be a
delegate. A top-level `val` can use `by lazy`; top-level values are already computed on first
use. A `lazy` block inside a class can't read the object's other properties (it can't use
`this`); compute those in a method instead.

### More class features

```kotlin
class Service {
    lateinit var db: String                 // set later; reading it before that stops the program
}

class Outer(val base: Int) {
    inner class Adder(val n: Int) {         // sees the outer object's members
        fun total(): Int = base + n
    }
}
val o = Outer(10)
val a = o.Adder(5)                          // a.total() == 15

class Account(var balance: Int) {
    inner class Teller {                    // changes the outer object: borrows it with `mut ref`
        mut fun deposit(n: Int) { balance += n }
    }
}
var acc = Account(100)
var t = acc.Teller()
t.deposit(50)                               // acc.balance == 150

class Tree<T>(val label: String) {
    val items = mutableListOf<T>()
    inner class Cursor(var index: Int) {    // inside a generic class: Cursor means Cursor<T>
        fun current(): T? = if (index < items.size) items[index].copy() else null
    }
}

enum class Op {
    PLUS { override fun apply(a: Int, b: Int): Int = a + b },
    TIMES { override fun apply(a: Int, b: Int): Int = a * b };
    abstract fun apply(a: Int, b: Int): Int
}

class Money(val cents: Int, val note: String) {           // your own equality
    override fun equals(other: Any?): Bool = other is Money && other.cents == cents
    override fun hashCode(): Int = cents                    // required with equals
}

open class Base { open var level: Int = 1 }               // open/abstract/override `var`
class Child : Base() {
    override var level: Int = 5
        set(value) { field = value * 10 }
}

fun firstNegative(xs: List<Int>): Int {
    xs.forEach { if (it < 0) return it }    // leaves the function, as in Kotlin
    return 0
}
```

An inner object borrows its outer object rather than copying it, so it always sees the
outer object as it is. Like any borrow, it can't outlive the outer object, and the outer object
can't be changed by others while the inner one is in use. An inner class that changes the
outer object holds a `mut ref` to it, so it can't be copied.

### Generics: variance and fixed-size arrays

A `List<Circle>` can be used where a `List<Shape>` is expected (owned or lent with `ref`).
A class that only hands its type out can say so with `out`, and gets the same freedom:

```kotlin
class Bag<out T>(val items: List<T>, val best: T?)    // T only comes out of a Bag
fun area(b: Bag<Shape>): Float = b.items.sumOf { it.area() }
area(Bag([Circle(1.0)], null))                          // a Bag<Circle> is a Bag<Shape>
```

Nova checks the promise: an `out T` can't be a method parameter or a `var`, and an `in T`
can't be returned. A `mut ref List<Circle>` is never a `mut ref List<Shape>`: the function
could put a Square into it.

Interfaces and open classes convert too. Nova wraps the value in a small adapter that converts
what comes out (`out`) and what goes in (`in`), and calls on the adapter still reach the original
object's own methods:

```kotlin
interface Source<out T> { mut fun next(): T }
interface Sink<in T> { fun put(x: T) }

val cats: Source<Cat> = CatShelter()
val animals: Source<Animal> = cats         // reads Cats as Animals
val printer: Sink<Animal> = Printer()
val catSink: Sink<Cat> = printer            // anything that takes Animals takes Cats
```

The adapter converts `T`, `T?`, `List<T>` and `ref T` in method signatures. An open class also
needs `val` properties, since the adapter keeps a converted copy of its data.

`Array<T, N>` holds exactly N values inline, without a heap allocation (Rust's `[T; N]`).
It reads like a list, can be changed element by element, and can be lent as a `Slice<T>`:

```kotlin
const val N = 5
var squares = Array(N) { i -> i * i }     // [0, 1, 4, 9, 16]
val corners: Array<Int, 4> = [4, 3, 2, 1]
squares[0] = 100
total(ref squares)                        // fun total(xs: Slice<Int>)
```

### Associated types

An interface can leave a type for each implementation to choose, as in Rust and Swift:

```kotlin
interface Container {
    type Item
    fun get(i: Int): Item
    fun size(): Int
}

class IntBag(val items: List<Int>) : Container {
    type Item = Int
    override fun get(i: Int): Int = items[i]
    override fun size(): Int = items.size
}

fun <C : Container> first(c: ref C): C.Item = c.get(0)   // C.Item: whatever C chose
fun total(c: ref Container<Item = Int>): Int { ... }     // any Container of Ints

first(ref IntBag([3, 4]))                                 // 3
```

An associated type can have a bound (`type Key : Comparable`), an interface that extends one
passes it on, and `IntBag.Item` names the chosen type directly.

### Const generic parameters

A type parameter can be a number known at compile time:

```kotlin
fun <const N: Int> sum(a: ref Array<Int, N>): Int { ... }     // any array size
fun <const N: Int> squares(): Array<Int, N> = Array(N) { i -> i * i }

class Matrix<const R: Int, const C: Int>(val cells: Array<Float, R>) {
    fun size(): Int = R * C                                     // N, R, C are values too
}

val a: Array<Int, 3> = [1, 2, 3]
sum(ref a)                             // N = 3, worked out from the array
val sq: Array<Int, 4> = squares()      // N = 4, from the declared type
val m = Matrix<2, 3>([1.0, 2.0])
```

### Ownership and borrowing

Every object has one owner. Passing an object to a function moves it, and Nova
reports any later use as an error. To lend an object instead, pass it with `ref`
(read-only) or `mut ref` (changeable). There are no lifetime annotations: Nova works out
what each borrow comes from.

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

A borrow lasts until its last use. While it lasts, the value it borrows from can't be
changed or moved, and Nova says so before anything is compiled:

```kotlin
val first = items[0]           // `first` borrows from `items`
items.add(Item("new"))         // error: 'items' can't be changed while 'first' still borrows from it
println(first)

for (x in xs) xs.add(x)        // error: 'xs' can't be changed while the loop over 'xs' is running
for (p in people) p.age += 1   // fine: the loop changes its elements in place

var count = 0
val inc = { count += 1 }       // a lambda that changes a local borrows it until its last call
inc(); println(count); inc()   // error: 'count' can't be read here: the lambda 'inc' changes it ...
```

The same rules cover `f(ref x, mut ref x)`, fields moved out of an object
(`val l = obj.list` then using `obj`), lambdas passed to a call that changes the
same value, and smart casts. Methods can take their object by value with `consume fun`:

```kotlin
class Builder {
    var parts: List<String> = []
    consume fun with(p: String): Builder { parts.add(p); return this }
    consume fun build(): String = parts.joinToString(" ")
}
val s = Builder().with("hello").with("nova").build()
```

### Slices and classes that borrow

A `Slice<T>` is a read-only window into part of a list, with no copying (Rust's `&[T]`).
It has the usual read operations (`size`, `[i]`, `for`, `map`, `sum`, `contains`, `view`...),
and `.toList()` makes an owned copy.

```kotlin
fun total(xs: Slice<Int>): Int = xs.sum()

val nums = [1, 2, 3, 4, 5, 6]
val part = nums.view(2, 5)               // [3, 4, 5], shares nums' memory
total(part); total(ref nums)             // a whole list can be passed as a Slice
```

A class can hold borrowed values (`ref` properties, slices). Its objects then borrow from what
they were made with, and Nova checks that they don't outlive it:

```kotlin
class Cursor(val text: ref String) {
    var pos = 0
    mut fun next(): Char { val c = text[pos]; pos += 1; return c }
}
fun cursorOn(s: ref String): Cursor = Cursor(ref s)   // borrows from s

var src = "hello"
var c = cursorOn(ref src)
c.next()
src = "changed"        // error while `c` is still used: 'src' can't be changed while 'c' borrows it
```

The rules: a function that returns a borrowed value takes exactly one borrowed parameter (or is
a method, borrowing from `this`) and never returns a borrow of its own locals; a borrowing class
can't be open, generic, implement interfaces or be `@Reflect`; borrowed values can't go into
top-level values, stored lambdas or other threads.

### Cleanup: deinit and defer

```kotlin
class File(val name: String) {
    deinit { println("closing $name") }       // runs when the last owner is gone
}

fun work(): Result<Int, String> {
    defer { println("cleanup") }              // runs when the block is left: normally, by
    val n = step()?                           // return, break, continue or `?`
    return Ok(n)
}
```

A subclass's `deinit` runs before its base class's. `defer` blocks run in reverse order,
before the block's objects are destroyed. An error that stops the block (a panic) runs both, except
for `defer` blocks that use the object itself (`this` or its properties): they run on normal ways out.

### Sharing

Classes are values: assigning one copies (or moves) it. When objects need identity, so that
everyone holding one sees the same object (trees with parent links, graphs, caches, game
entities), declare the class `ref class` (one thread) or `shared class` (many threads):

```kotlin
ref class Node(val name: String) {
    weak var parent: Node? = null           // doesn't keep the parent alive (no cycle)
    val children: MutableList<Node> = mutableListOf()

    fun add(child: Node): Node {
        children.add(child)
        child.parent = this                 // `this` is a handle to the same object
        return child
    }
}

shared class Account(val owner: String, var balance: Int) {
    fun deposit(amount: Int) { balance += amount }      // methods run one at a time
}

fun main() {
    val root = Node("root")
    val kid = root.add(Node("kid"))
    println(kid.parent?.name)               // root
    val acct = Account("ana", 0)
    val jobs = (1..4).map { spawn { repeat(1000) { acct.deposit(1) } } }
    jobs.forEach { it.join() }
    println(acct.balance)                   // 4000
}
```

- Copying a ref/shared object's variable shares the object; `==` compares identity.
- Properties change through any handle, even a `val` one; methods don't need `mut`.
- Each property read is a short borrow. Changing a property while the same property is in
  use (adding to a list property from inside a loop over it) stops the program with a clear
  error, like Kotlin's ConcurrentModificationException.
- A `ref class` object stays on one thread; Nova rejects it in `spawn`, `async`, channels and
  `shared class` properties. A `shared class` method holds the object's lock while it runs, so
  its methods are atomic; one method may call another. Two threads locking two objects in
  opposite orders can still deadlock, as in Java.
- `weak var p: Node? = null` breaks cycles: it reads as `null` once the object is gone.
- Ref and shared classes can be `open` or `abstract` and have subclasses (a subclass of a ref
  class is a ref class too): open methods dispatch on the real object, `super` calls work, and
  `is`/`as?` see the real class. Init blocks run once the whole object exists, base class first.
- `deinit` runs when the last handle goes away. It can use the object's properties, not its
  methods.
- `@Reflect` and `@derive(Eq, Hash, Ord, Json, Debug, Default)` work on ref and shared classes.
  `@derive(Eq)` compares properties; without it `==` means the same object. `toJson()` skips
  `weak` properties and stops with a clear error if the objects form a cycle.
- In this version, classes in a ref/shared hierarchy can't be generic or use `@Reflect`/`@derive`.

| Need | Nova type | Notes |
|---|---|---|
| several owners, one thread | `Rc<T>` | `rc.read { it.x }`, `rc.update { it.x = 1 }`, `get()`, `set()`, `refCount()` |
| back-references that don't keep a value alive (trees, graphs) | `Weak<T>` | `rc.weak()`, `w.get(): Rc<T>?`, `Weak<T>()` |
| several owners, many threads | `Shared<T>` | `lock()`, `withLock { }`, `get()`, `set()` |
| many readers, few writers, many threads | `SharedRw<T>` | `read { }`, `write { }` |
| counters and flags | `AtomicInt`, `AtomicBool` | |

```kotlin
class TreeNode(val name: String) {
    var children: List<Rc<TreeNode>> = []
    var parent: Weak<TreeNode> = Weak<TreeNode>()    // a strong parent link would leak the tree
}
```

`Rc` and `Weak` stay on one thread: Nova rejects them in `spawn`, `async`, channels,
`Shared` and parallel helpers. Overlapping `read`/`update` of the same `Rc` value (for
example, updating it from inside its own `read { }`) stops the program with a clear error.

### Unsafe code and C interop

```kotlin
@link("m")                                   // optional: a C library to link (Linux/macOS)
extern "C" fun cos(x: Float): Float
extern "C" fun strlen(s: CStr): UInt64       // a String is passed as a C string
extern "C" fun getenv(name: CStr): CStr      // a returned C string becomes String?

@repr(C)
class Point(var x: Int32, var y: Int32)      // C struct layout

fun main() {
    val n = unsafe { strlen("hello") }       // calling C is unsafe
    var x: Int32 = 10
    val p: Ptr<Int32> = addressOf(x)         // taking an address is safe
    unsafe { p.write(p.read() + 1) }         // using the pointer is not
    println(sizeOf<Point>())
}
```

- `unsafe { }` blocks and `unsafe fun` mark code that can break memory safety. Calling C,
  calling an `unsafe fun`, reading or writing through a `Ptr` (`read`, `write`, `p[i]`,
  `offset`, `readVolatile`, `writeVolatile`) and `asm("...")` need it.
- `asm` takes operands by name, as in Rust: a plain value is an input register, `out(x)` and
  `inout(x)` write a local `var`. Pick the instructions per CPU with `when (arch)`:

```kotlin
var r = a
when (arch) {
    X86_64 -> unsafe { asm("add {r}, {b}", r = inout(r), b = b) }
    Arm64 -> unsafe { asm("add {r}, {r}, {b}", r = inout(r), b = b) }
    else -> r = a + b
}
```

- `Arena<T>` is a pool allocator: objects live in one block and are named by `ArenaId<T>`
  values, which can be stored anywhere (graphs with cycles need no `Rc`). Removing an object
  frees its slot for reuse, and an old id to it is caught (it stops with an error instead of
  reaching the new object):

```kotlin
data class Node(val name: String, val next: ArenaId<Node>?)
var nodes = Arena<Node>()
val a = nodes.add(Node("a", null))
val b = nodes.add(Node("b", a))
nodes.set(a, Node("a", b))                 // a -> b -> a
println(nodes[nodes[a].next!!].name)       // b
```

- C number types: `Int8`, `Int16`, `Int32`, `UInt8` … `UInt64`, `Float32`, with
  `toInt32()`, `toInt()` and friends. `Int` is 64-bit, `Float` is a C `double`.
- Every build checks for number overflow and stops with an error instead of wrapping. Where
  wrapping is what you want (hashes, random generators, hot loops), say so: `a.wrappingAdd(b)`,
  `a.checkedMul(b)` (null on overflow), `a.saturatingSub(b)`, or mark a whole function
  `@unchecked` to make its `+ - *` on integers wrap.
- `@export fun` plus `nova build lib.nv --lib` makes a C library (shared and static) and a
  header `lib.h`. See `examples/clib`.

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

Lambdas and local functions share the variables they use with the function around them, as
in Kotlin: a change on either side is seen by the other, and a lambda can keep a variable alive
after its function returns.

```kotlin
fun makeCounter(): () -> Int {
    var count = 0
    return { count += 1; count }            // keeps `count`; each call adds one
}

var total = 0
val add = { x: Int -> total += x }
add(5); add(3)
println(total)                              // 8

fun main() {
    val seen = mutableListOf<String>()
    fun visit(name: String) { seen.add(name) }   // local functions too
    visit("a"); visit("b")
    println(seen)                           // [a, b]
}
```

A lambda kept as a value inside a method (returned, stored in a property, passed to a class)
can use `this`: it keeps its own copy of the object as it was when the lambda was made. It can
read properties and call non-`mut` methods; changing the object from such a lambda is an error,
since it would only change the copy.

```kotlin
class Greeter(val greeting: String) {
    fun maker(): (String) -> String = { name -> "$greeting, $name!" }
}
```

Objects are still values: `val copy = items` makes a copy, even for a shared variable. A
shared variable can't be used by another thread (`spawn`, `async`, generators); give a thread
a copy, or use an `AtomicInt` or a `Shared`. Changing a shared list while a loop is reading it
(`items.forEach { add(it) }` where `add` changes `items`) stops the program with an error
instead of corrupting the list.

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
`.await`, channel wait or, in async code, TCP call (one that waits already notices it when the
connection moves again). The scope then raises the first real error.

Async code gives its thread back whenever it waits. Inside an `async fun` or `async { }` block,
`.await`, `sleep`/`delay`, channel `send`/`receive`, `for (x in channel)` and the TCP calls
(`connect`, `accept`, `readLine`, `read`, `write`, `writeLine`, `writeBytes`) suspend the task
and free its thread. A task that never has to wait, because more data is always there, lets the
others go on from time to time. A timer thread and an I/O watcher (`poll` on Linux and macOS,
`WSAPoll` on Windows) resume the task when it can continue. So 10,000 sleeping tasks, or hundreds
of open connections, run on the few pool threads:

```kotlin
async fun handle(conn: TcpConnection): Int {
    var n = 0
    while (true) {
        val line = conn.readLine() ?: break       // waits without holding a thread
        conn.writeLine("echo: $line")!!
        n += 1
    }
    return n
}

async fun server(l: TcpListener) {
    while (true) { handle(l.accept()!!) }        // one task per connection
}
```

The same calls in ordinary (non-async) code, and inside lambdas, block as usual.

Methods can be `async` too, in classes, open classes and interfaces. Each call runs on its own
task with a copy of the object, so an async method reads the object but doesn't change it (keep
state that tasks change in a `Shared` or `AtomicInt` property, which the copy shares). A `ref`
parameter of an async function gives the task its own copy of the argument.

```kotlin
interface Loader {
    async fun load(key: String): Int
    async fun loadTwice(key: String): Int = load(key).await * 2
}

class Table(val rows: Map<String, Int>) : Loader {
    override async fun load(key: String): Int = rows[key] ?: -1
}

val t: Loader = Table(mapOf("a" to 1))
println(t.loadTwice("a").await)               // 2
```

### Flows

A `Flow<T>` is a cold stream, as in Kotlin: its block runs every time it's collected, and each
value goes straight to the collector.

```kotlin
fun ticks(n: Int): Flow<Int> = flow {
    for (i in 1..n) { delay(100); emit(i) }
}

ticks(5).map { it * 10 }.filter { it > 20 }.collect { println(it) }
ticks(1000000).take(3).toList()          // stops the producer after three values
listOf("a", "bb").asFlow().map { it.length }.toList()
```

Operators: `map`, `filter`, `onEach`, `take`, `collect`, `toList`, `count`, `first`,
`firstOrNull`, `fold`; `flowOf(...)` and `list.asFlow()` make flows from values.

### Reflection and compile-time features

Reflection is opt-in: only types marked `@Reflect` carry type information, so everything else
costs nothing. `@derive(...)` asks the compiler to write common code for you.

```kotlin
@derive(Json)                       // also implies @Reflect
data class User(
    val id: Int,
    @Json("user_name") val name: String,   // a different name in JSON
    val tags: List<String> = [],
    val email: String? = null
)

@derive(Ord)                        // compareTo by properties in order: <, >, sorted()
data class Version(val major: Int, val minor: Int)

@derive(Eq, Hash, Debug, Default)   // ==, use in sets/maps, readable printing, Settings.default()
class Settings(val volume: Int, val theme: String)

fun main() {
    val text = Json.encodeText(User(1, "ann", ["admin"]))
    println(text)                                    // {"id":1,"user_name":"ann","tags":["admin"],"email":null}
    val back = Json.decodeText<User>(text)!!         // or User.fromJsonText(text)
    println(back.name)
    println(Json.decodeText<User>("""{"id": "x"}""").errorOrNull())
    // JSON error at $.id: expected a whole number but found a string

    println(Version(1, 2) < Version(1, 10))          // true
    println(Settings.default())                      // Settings(volume=0, theme=)

    val t = User::class                              // the TypeInfo of a @Reflect type
    for (f in t.fields) println("${f.name}: ${f.typeName}")
    val u = User(2, "bo")
    println(Reflect.get(u, "name"))                  // Ok(bo)
}
```

`Reflect` can also set `var` fields (`Reflect.set(mut ref x, "count", 5)`), call methods by name
(`Reflect.call(x, "status")`, `Reflect.callMut` for methods that change the object), build objects
from a map (`Point::class.construct(mapOf("x" to 1, "y" to 2))`), and read your own annotations
(`field.annotation("Range")?.arg(0)`). Mismatches return a `ReflectError`; they never crash.
In generic code, `<T : Reflect>` gives you `T::class` and `Json.encode`/`Json.decode`.
See `examples/reflection.nv` and `examples/json_roundtrip.nv`.

**`const fun` and `const val`** run inside the compiler when their inputs are constants, so the
program just contains the answer:

```kotlin
const fun fib(n: Int): Int = if (n < 2) n else fib(n - 1) + fib(n - 2)
const val FIB_40 = fib(40)            // computed while compiling: 102334155
const val LIMIT = 1000 * 4
```

A const fun can use Int, Float, Bool, String and Char values, if/when, loops and other const
funs. Mistakes such as dividing by zero or an endless loop are compile errors.

**Generators and lazy sequences.** `seq { }` produces values one at a time with `yield`; nothing
runs until a value is asked for, so a sequence can be infinite. `asSequence()` makes list and range
queries lazy too.

```kotlin
fun fibs(): Sequence<Int> = seq {
    var a = 0
    var b = 1
    while (true) {
        yield(a)
        val next = a + b
        a = b
        b = next
    }
}

fun main() {
    println(fibs().filter { it % 2 == 0 }.take(5).toList())        // [0, 2, 8, 34, 144]
    println((1..1000000000).asSequence().map { it * it }.first { it > 50 })
    println(generateSequence(1) { if (it < 100) it * 3 else null }.toList())
}
```

**Tagged templates.** Writing `name"..."` passes the text and the values separately to the function
`name`, so values are handled safely. Built in: `sql` (values become query parameters, never SQL
text), `html` (values are escaped) and `url` (values are percent-encoded). Any function that takes a
`Template` can be a tag.

```kotlin
val name = "Robert'); drop table users;--"
val rows = db.select(sql"select * from users where name = $name")!!   // the name is a parameter
println(html"<p>$comment</p>")                            // <, >, & and quotes are escaped
fun shout(t: Template): String = t.build { it.toString().uppercase() }
println(shout"hello ${"world"}")                          // hello WORLD
```

**Context parameters** pass things like a logger or settings through a chain of calls without
writing them at every call:

```kotlin
context(log: Logger)
fun save(name: String) { log.info("saving $name") }

context(log: Logger)
fun saveAll(names: List<String>) { for (n in names) save(n) }   // the logger is passed along

fun main() {
    context(Log.logger("app")) {
        saveAll(["a", "b"])
    }
}
```

## Platforms and CPUs

### Targets

`nova targets` lists every target and what this machine still needs to build it:

| Target | CPU | Tier | Built on |
|---|---|---|---|
| `linux-x64` (`linux`) | x86-64 | 1 | Linux |
| `linux-arm64` | ARM64 | 1 | Linux (natively, or cross from x86-64) |
| `windows-x64` (`windows`) | x86-64 | 1 | Windows |
| `windows-arm64` | ARM64 | 1 | Windows (natively, or cross from x86-64) |
| `macos-x64` (`macos`) | x86-64 | 1 | a Mac |
| `macos-arm64` (`macos-arm`) | ARM64 (Apple silicon) | 1 | a Mac |
| `macos-universal` | both, in one file | 1 | a Mac |
| `linux-riscv64`, `linux-armv7`, `linux-x86` | RISC-V, 32-bit ARM, 32-bit x86 | 2 | Linux |
| `android-arm64`, `android-x64`, `android-armv7` | ARM64 (phones), x86-64 (the emulator), 32-bit ARM (old phones) | 2 | Linux, Windows or a Mac, with the Android NDK |
| `android` | all three, for `nova build --lib` | 2 | the same |

Tier 1 targets run the full test suite in CI on real machines. Tier 2 targets build and run
under emulation, and a failure there doesn't block a release. Of the Android ones, CI runs
`android-x64` on the emulator and only builds the other two (see [Android](#android)).

```text
nova build app.nv                          # for this machine
nova build app.nv --target linux-arm64     # -> app-linux-arm64
nova run   app.nv --target linux-arm64     # builds, then runs it under QEMU on an x86-64 PC
nova build app.nv --target windows-arm64   # on Windows -> app-windows-arm64.exe
nova build app.nv --target macos-universal # on a Mac   -> one file for Intel and Apple silicon
```

When something is missing, Nova says what to install. Cross-building for ARM64 Linux on an
x86-64 PC needs the Rust standard library for that target and a linker:

```text
rustup target add aarch64-unknown-linux-gnu
sudo apt install gcc-aarch64-linux-gnu qemu-user    # qemu-user only for `nova run`
```

Building Windows programs on Linux, or Mac programs anywhere but a Mac, isn't supported;
build those on the OS itself (or let CI do it).

### Android

A Nova library can be the inside of an Android app: the screens are Kotlin, and what happens
behind them (network, database, files, cryptography, threads) is Nova. `nova build` makes the
native libraries and a Kotlin file that calls them, so there is no C and no glue code to write.
The library runs on Android 7 (API 24) and newer.

The steps below go from nothing to a running app. Android Studio's menus move and change names from
version to version. If one isn't where a step says, look for the thing in the step's title: the
menu is only one way to it.

**1. Install what you need, once.** That is [Nova](#install),
[Android Studio](https://developer.android.com/studio), and in Android Studio the NDK, Android's
compiler for native code: open Tools > SDK Manager (on the welcome screen: More Actions > SDK
Manager), choose the tab "SDK Tools", tick "NDK (Side by side)" and press Apply. Then give Rust the
three kinds of phone processor, in a terminal (on Windows, PowerShell):

```text
rustup target add aarch64-linux-android x86_64-linux-android armv7-linux-androideabi
```

Nova finds the NDK where Android Studio puts it. If yours is somewhere else, set
`ANDROID_NDK_HOME` to its folder. Everything is there when `nova targets` says "ready" for the
three `android-` lines ("ready to build" is enough). If Android Studio was open while you installed
Nova, close it and open it again, so that its terminal finds `nova`.

**2. Make an empty app.** In Android Studio: New Project > Empty Activity, and fill in:

- Package name: `com.example.myapp`
- Minimum SDK: API 24
- Build configuration language: Kotlin DSL

Any empty app in Kotlin will do. If its package has another name, use that name in the `package`
line of both Kotlin files below, and in the folders that they go into.

**3. Write the library.** Put this file into the project's own folder, the one that has the folder
`app` in it. In Android Studio, that folder shows when the list on the left is set to "Project" and
not "Android"; Explorer or Finder shows it too. Kotlin will see the functions marked `@export`:

```kotlin
// shop.nv
@export
fun findPrice(item: String): Result<Float, String> {
    val prices = mapOf("tea" to 2.5, "coffee" to 4.0)
    val price = prices.get(item)
    if (price == null) return Err("there is no $item in this shop")
    return Ok(price)
}
```

**4. Build it,** in a terminal in that same folder (Android Studio has one: View > Tool Windows >
Terminal):

```text
nova build shop.nv --lib --target android --package com.example.shop
```

`--package` is the Kotlin package that the library gets. It is the library's own, not the app's.
Add `--release` for the app that you publish: the libraries are then smaller and faster. The
command makes this:

```text
shop-android/
  jniLibs/arm64-v8a/libshop.so            phones
  jniLibs/armeabi-v7a/libshop.so          old 32-bit phones
  jniLibs/x86_64/libshop.so               the emulator
  kotlin/com/example/shop/Shop.kt         what your code calls
```

**5. Copy both folders into the app,** and again after each build:

```text
shop-android/jniLibs  ->  app/src/main/jniLibs
shop-android/kotlin   ->  app/src/main/kotlin
```

(Or let Gradle read them from where they are, with two lines in `app/build.gradle.kts`, as the
[sample app](examples/android/README.md) does.)

**6. Add two libraries of Android's.** Open `app/build.gradle.kts` (the one in the folder `app`;
there is another one above it) and put these lines inside the `dependencies { }` that is already
there. Android Studio then offers "Sync Now": press it.

```kotlin
// app/build.gradle.kts, inside dependencies { }
    implementation("androidx.activity:activity-ktx:1.10.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
```

**7. Start Nova once.** Make a new file next to the app's `MainActivity.kt`:

```kotlin
// app/src/main/java/com/example/myapp/ShopApp.kt
package com.example.myapp

import android.app.Application
import com.example.shop.Shop

class ShopApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Shop.init(this)
    }
}
```

Android has to know about this class. In the manifest, add the `android:name` line to the
`<application` that is there. The other line goes above `<application`; this app would run without
it, but a library that uses the network needs it:

```xml
<!-- app/src/main/AndroidManifest.xml, two lines to add -->
<uses-permission android:name="android.permission.INTERNET" />

        android:name=".ShopApp"
```

**8. Call it, off the main thread.** A call runs on the thread that makes it until it is done, and
an app whose main thread is busy stands still (after some seconds Android offers to close it).
`Dispatchers.IO` is for this. Replace everything in the `MainActivity.kt` that Android Studio made:

```kotlin
// app/src/main/java/com/example/myapp/MainActivity.kt
package com.example.myapp

import android.os.Bundle
import android.view.Gravity
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import com.example.shop.NovaException
import com.example.shop.Shop
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val view = TextView(this)
        view.gravity = Gravity.CENTER
        setContentView(view)
        lifecycleScope.launch {
            view.text = try {
                val price = withContext(Dispatchers.IO) { Shop.findPrice("tea") }
                "tea costs $price"
            } catch (e: NovaException) {
                e.message                        // the text from Err(...)
            }
        }
    }
}
```

**9. Press Run** (the green triangle), with a phone connected or an emulator chosen next to it. A
phone needs USB debugging turned on first: in its Settings, tap "Build number" seven times (often
under "About phone"), then turn on "USB debugging" in the "Developer options" that appear, connect
the cable, and allow this computer on the phone. If there is no emulator to choose, make one under
Tools > Device Manager. The middle of the screen says
"tea costs 2.5". Ask for "cake" instead of "tea", and it says "there is no cake in this shop".

What an exported function can take and return:

| Nova | Kotlin |
|---|---|
| `Int` | `Long` |
| `Int32` | `Int` |
| `Float` | `Double` |
| `Bool` | `Boolean` |
| `String` | `String` |
| `List<UInt8>` | `ByteArray` |
| any of these with `?` | the same with `?` |
| `Result<T, String>` (only returned) | `T`, or a `NovaException` with the error's text |
| no result | no result |

For anything else, pass JSON text.

Good to know:

- **Errors don't end the app.** An `Err`, and also an error that would stop a program (an index
  out of range, a failed `!!`), arrives as a `NovaException`. What does end it: a function that
  calls itself without end, until the stack is full; no memory left; and `Os.exit`.
- `println` and `Log` write to Logcat, under the tag `Nova`.
- `Os.homeDir()` is the app's own folder for files, and `Fs.tempDir()` its cache folder. The time
  zone is the phone's, also after it changed while the app runs.
- **Give each library its own `--package`.** Two libraries with the same one don't compile in one
  app.
- Default values of an `@export fun`'s parameters don't reach Kotlin: pass every argument.
- **Database files belong to one side.** Don't open the same SQLite file from Nova and from
  Android's own SQLite or Room at the same time, nor from two Nova libraries. Each has its own
  copy of SQLite, the copies don't see each other's locks, and the file can be damaged.
- Native code can't use Android's SQLite, so Nova builds SQLite into a library that opens a
  database. That adds about 1.15 MB for each kind of phone. The first such build downloads
  SQLite's source from sqlite.org and checks its fingerprint; later ones need no internet. Without
  internet, Nova says which file to download and where to put it.
- HTTPS uses Android's own TLS (HTTP/3 uses Nova's). In both, Android checks the server's
  certificate and follows the app's network security settings.
  Connections with certificates of your own (`trust()`, `trustOnly()`) don't follow those
  settings. For them the system's certificates are read once each time the app starts, so a later
  change in the phone's settings counts from the next start.
- **An old phone can refuse a site that a new one accepts**, with "its issuer isn't known". Android 7
  doesn't know newer certificate issuers, such as the one that www.cloudflare.com used in December
  2026. If the server is yours, give it a certificate chain from an issuer that old phones know;
  otherwise pass the issuer's root certificate to `Http.trust(pem)`, which has the effect on pins
  that the next point describes.
- **`Http.trust(pem)` is for every request of the library**, not only for the server that needs it:
  from then on none of the library's `Http` requests follows the app's network security settings,
  so one private CA turns off the certificate pins for all hosts. To keep them, use `trust()` on
  the `TlsOptions` of a single `TlsConnection` or `WebSocket`, or put the CA in the app's network
  security settings.
- `http://` addresses work whatever the app says about unencrypted traffic
  (`usesCleartextTraffic`, `cleartextTrafficPermitted`): Android leaves that to each library, and
  Nova doesn't ask. Only write `https://` where it matters; Nova never follows a redirect from
  https:// to http://.
- 64-bit libraries are ready for phones with 16 KB memory pages, which Google Play asks for.
  `nova build` checks each one.

To try something quickly, run an ordinary program on the emulator or a phone (with USB debugging
on): `nova run app.nv --target android-x64`, or `android-arm64` for a phone. Such a program has no
app around it, so TLS that checks certificates doesn't work there.

Not there yet, or different on Android:

- **ARM64 and ARMv7 libraries are built and checked by CI, but haven't run on a phone yet.** The
  tests run on the emulator, which is x86-64. The [sample app](examples/android/README.md) is made
  to try Nova on a real phone.
- Nova can't call back into Kotlin, and screens can't be written in Nova.
- There are no HTTPS servers (`listenTls`, `TlsListener`) and no ODBC. Starting other programs
  (`Process`) isn't supported in apps.
- On Android 7 to 9, Android's TLS stops at TLS 1.2, and HTTPS uses HTTP/1.1. A server that speaks
  only TLS 1.3 needs Android 10. HTTP/3 (`Http.setHttp3(true)`) works on these versions too, as it
  uses Nova's own TLS 1.3.
- A server's certificate must list its names as alternative names, as public ones do. One that
  only has a common name is refused.
- TLS without a certificate check (`acceptInvalidCertificates`, and a database's default
  `sslmode=prefer`) works only with servers that speak TLS 1.3. For others, and for SQL Server
  always, use `sslmode=verify-full`, with `sslrootcert=` for a certificate authority of your own.

### Portable by default

- Number types have the same size everywhere: `Int` is always 64 bits, `Int32` always 32.
  The one type whose size follows the CPU is `Size` (64 bits on x86-64 and ARM64, 32 on
  32-bit CPUs), for C interop and memory sizes; convert with `toSize()`.
- Binary data always names its byte order, so files written on one CPU read the same on
  another:

```kotlin
val bytes = mutableListOf<UInt8>()
Bytes.writeInt32(mut ref bytes, 305419896, ByteOrder.BigEndian)   // 12 34 56 78
val n = bytes.readInt32(0, ByteOrder.BigEndian)                     // 305419896 on every CPU
```

- Atomics (`AtomicInt`, `AtomicBool`) are sequentially consistent, so code that is correct on
  x86-64 is also correct on ARM64's weaker memory model.

### Code for one platform

`when (os)` and `when (arch)` are decided at compile time. Only the matching branch is
type-checked and compiled, so a branch can call functions that exist only on that platform.

```kotlin
val unit = when (arch) {
    X86_64 -> "SSE/AVX"
    Arm64 -> "NEON"
    else -> "scalar"
}
```

The names are `Linux`, `Windows`, `MacOS`, `Android` for `os`, and `X86_64`, `Arm64`, `RiscV64`,
`Arm32`, `X86` for `arch`. Whole declarations can be limited with `@platform(...)` and
`@arch(...)`, and `expect`/`actual` declare a function once and implement it per platform. Nova
checks that every target has exactly one `actual`, with the same signature:

```kotlin
expect fun configDir(): String

@platform(Windows)
actual fun configDir(): String = (Os.env("APPDATA") ?: "C:\\") + "\\myapp"

@platform(Linux, MacOS)
actual fun configDir(): String = (Os.env("HOME") ?: "/tmp") + "/.config/myapp"
```

At run time, `Platform` reports where the program is running: `os()`, `arch()`, `target()`
(for example `linux-arm64`), `pointerBits()`, `isLittleEndian()`, `lineSeparator()`,
`exeSuffix()`.

### SIMD and CPU features

Vector types work on every CPU. They become SSE/AVX instructions on x86-64, NEON on ARM64,
and plain loops elsewhere:

| Type | Lanes |
|---|---|
| `Float32x4`, `Float32x8` | 4 or 8 × Float32 |
| `Float64x2`, `Float64x4` | 2 or 4 × Float64 |
| `Int32x4`, `Int32x8` | 4 or 8 × Int32 |

They support `+ - * /`, unary minus, `min`, `max`, `abs`, `sum`, `dot`, `minLane`, `maxLane`,
`load(list, index)`, `store(mut ref list, index)`, and for float types `sqrt` and `mulAdd`.
`Simd.dot`, `Simd.sum` and `Simd.axpy` work on whole lists.

`Cpu.has("avx2")` checks the CPU at run time (`Cpu.features()` lists them all, `Cpu.count()`
gives the core count). A function marked `@targetFeature` is compiled to use those
instructions. Calling it is `unsafe`, because it crashes on a CPU without them, so check first:

```kotlin
@targetFeature("avx2", "fma")
fun dotAvx(a: ref List<Float32>, b: ref List<Float32>): Float32 { ... }

fun dot(a: ref List<Float32>, b: ref List<Float32>): Float32 =
    if (Cpu.has("avx2") && Cpu.has("fma")) unsafe { dotAvx(ref a, ref b) }
    else dotPortable(ref a, ref b)
```

When a program is built for ARM64, an x86-only `@targetFeature` function is compiled as an
ordinary function, and the `Cpu.has` check sends calls to the portable path.

### Continuous integration

`.github/workflows/ci.yml` runs on every push:

- the whole test suite natively on `ubuntu-24.04`, `ubuntu-24.04-arm`, `windows-2025`,
  `windows-11-arm`, `macos-15-intel` and `macos-15` (Apple silicon), and checks that release
  builds contain code for the right CPU (`tools/exe_arch.py` reads the file header)
- the whole suite again built on x86-64 Linux for ARM64 and run under QEMU
  (`python tests/run_tests.py --target linux-arm64`)
- a Windows ARM64 cross build, a macOS universal binary checked with `lipo`, and tier-2
  RISC-V and 32-bit ARM jobs
- on an Android 14 emulator: the suite's programs (`python tests/run_tests.py --target
  android-x64`) without the two for TLS and HTTP/3, which need an app around them, and without
  those that need a database server; a test app that calls Nova from Kotlin and covers TLS and
  HTTP/3; the sample app; and the app from the
  [Android](#android) section. On an Android 7 emulator: the test app, the sample app and the time
  zone test, not the whole suite. The ARM64 and ARMv7 libraries are built and checked as files,
  and Android libraries are also built on Windows

## Standard library

Everything below is available in every program; there's nothing to import. Functions that can
fail return a `Result<T, String>`, so you handle the error, propagate it with `?`, or stop
with `!!`.

| Area | What's there |
|---|---|
| Files and paths | `Fs` (read/write/append text, lines and bytes; list, walk, copy, move, remove; size, modified time), `Path` (join, parent, fileName, extension, normalize, absolute) |
| Operating system | `Os` (environment variables, arguments, cwd, platform, exit), `Process` (run with captured output, shell, spawn with pipes), `Cli` (flags, options with defaults, positional arguments, subcommands, generated help) |
| Time | `Duration` (`5.sec`, `200.ms`, `2.hours`; `sleep(200.ms)` works), `Instant` (timing), `DateTime` (UTC, ISO 8601 parse and format, `format("EEE d MMM yyyy")`, calendar arithmetic), `TimeZone` and `ZonedDateTime` (every IANA zone from the OS, daylight saving, `format("HH:mm zzz XXX")`) |
| Math | `Math` (trigonometry, logs, powers, rounding, gcd/lcm, primes), `Random` (seeded and repeatable, or unseeded), `BigInt` (any size), `Decimal` (exact, for money), `Stats` (mean, median, percentiles, standard deviation, correlation) |
| Data formats | `Json` (parse, build, path lookups like `"users[0].name"`, pretty printing; `Json.encode`/`Json.decode` for your own `@derive(Json)` classes), `Csv` (RFC 4180 quoting, records with headers), `Toml` (configuration files, read into `Json`) |
| Sequences | `Sequence<T>` (lazy `map`, `filter`, `take`, `drop`, `flatMap`, `chunked`, `distinct`...), `seq { yield x }`, `asSequence()`, `generateSequence`, `sequenceOf` |
| Reflection | `Reflect` (`typeOf`, `get`, `set`, `call`, `callMut`, `construct`, `fieldValues`, `forName`), `TypeInfo`, `FieldInfo`, `MethodInfo`, `AnnotationInfo`, `ReflectError` |
| Templates | `Template`, and the `sql`, `html` and `url` tags; `Database.run`/`select` take a `sql"..."` query |
| Text | `Regex` (Nova's own engine: classes, groups, named groups, alternation, lazy quantifiers, back-references, look-ahead and look-behind of any length, flags), `"\\d+".toRegex()`, `Utf8`, `"text".toBytes()` |
| Hashing and encoding | `Hash` (SHA-1/256/384/512, HMAC, BLAKE3, FNV-1a, CRC-32, constant-time comparison), `Base64`, `Hex` |
| Cryptography | `SecureRandom` (the OS's generator: bytes, numbers, tokens, UUIDs), `Crypto` (encrypt/decrypt with a key, HKDF, PBKDF2, HMAC), `Password` (hash and verify), `AesGcm`, `ChaCha20Poly1305`, `X25519` (key agreement), `Ed25519` (signatures), `RsaPrivateKey` / `RsaPublicKey` (PKCS#1 v1.5 and PSS signatures, OAEP encryption), `EcdsaPrivateKey` / `EcdsaPublicKey` (P-256, P-384 and P-521 signatures and ECDH), PEM/DER keys that OpenSSL reads, plain or password-protected, `Pkcs12` (.pfx files) |
| Compression | `Gzip`, `Zlib`, `Deflate` (levels 0-9; decompression limits against "zip bombs"), `ZipWriter` and `ZipArchive` (Zip64 for big archives, password-protected entries with AES) |
| Logging | `Log` and named `Logger`s: levels (also via the `NOVA_LOG` environment variable), text or JSON lines, structured fields |
| Threads | `ThreadPool` (fixed workers, `execute`, `waitAll`), `Once`, plus the concurrency features above |
| Networking | `TcpListener` / `TcpConnection`, `UdpSocket`, `Dns.lookup`, `TlsListener` / `TlsConnection` (TLS 1.2 and 1.3 with the OS's TLS and certificate store, ALPN), `WebSocket` (`ws://` and `wss://`) |
| HTTP | `HttpServer` (routes with `:params` and `*rest`, query strings, headers, JSON bodies, keep-alive, 404/405/500 handling, gzip, WebSocket routes, `start()` on a free port, `listen(8080)` or `listenTls(443, certificate)`, HTTP/2 for HTTPS clients, HTTP/3 with `setHttp3(true)`), `Http` client (http and https, HTTP/2 when the server offers it, HTTP/3 with `Http.setHttp3(true)`, gzip, get/post/put/delete, JSON, redirects, timeouts) |
| Databases | `Db.connect(url)` for PostgreSQL, MySQL, MariaDB, SQL Server, SQLite and any ODBC database, behind one `Database` interface (parameters with `?`, rows as `Json` or your own classes, `transaction { }`, `Db.pool`); `Redis` and `Mongo` clients. See [Databases](#databases) |
| Testing | `@Test` and `@Bench` functions, `assertEq`, `assertNotEq`, `assertTrue`, `assertClose`, `assertFails` |

A web API in a few lines (see `examples/http_server.nv` for a complete one with its own client tests):

```kotlin
data class Greeting(val to: String, val times: Int)

fun main() {
    val server = HttpServer()
    server.get("/hello/:name") { req ->
        val name = req.param("name") ?: "world"
        val times = req.query("times")?.toIntOrNull() ?: 1
        HttpResponse.json(Json.obj().set("message", "hi $name").set("times", times))
    }
    server.post("/echo") { req ->
        val body = req.json()
        if (body.isErr()) return@post HttpResponse.json(Json.obj().set("error", "send JSON"), 400)
        HttpResponse.json(body!!)
    }
    server.listen(8080)!!
}
```

HTTPS, WebSockets and certificates:

```kotlin
val page = Http.get("https://example.com/")!!          // checked against the OS's trusted certificates

val cert = TlsCertificate.fromFiles("cert.pem", "key.pem")!!   // Linux and macOS; on Windows use
val server = HttpServer()                                     // TlsCertificate.fromPkcs12(bytes, password)
server.get("/") { req -> HttpResponse.text("hello over https") }
server.websocket("/chat") { req, ws ->
    while (true) {
        val msg = ws.receiveText() ?: break                   // null when the client leaves
        ws.send("you said: $msg")!!
    }
}
server.setCompression(true)                                   // gzip text responses
server.listenTls(443, cert)!!

val ws = WebSocket.connect("wss://chat.example.com/chat")!!
ws.send("hi")!!
```

`Http` follows up to five redirects. When one leads to another server (another scheme, host or
port), the `Authorization`, `Cookie` and `Proxy-Authorization` headers stay behind, for good;
headers with names of your own go along. A redirect from https:// to http://, or to anything that
is neither, is an error that names the address.

TLS uses each operating system's own TLS stack: OpenSSL on Linux (loaded when a program first
uses TLS), SChannel on Windows and the Security framework on macOS. Certificates are checked
against the system's trusted roots and the host name. `TlsOptions.create().trust(pem)` adds
your own CA or a self-signed certificate.

Encryption, signatures and passwords:

```kotlin
val key = Crypto.newKey()                                    // 32 random bytes
val secret = Crypto.encryptText(ref key, "meet at noon")!!   // ChaCha20-Poly1305, random nonce
println(Crypto.decryptText(ref key, secret)!!)

val stored = Password.hash("correct horse")                  // PBKDF2-SHA256, 600,000 rounds, random salt
Password.verify("correct horse", stored)                     // true

val me = Ed25519.generate()
val msg = "pay 10 to bob".toBytes()
val sig = Ed25519.sign(ref me.secretKey, ref msg)
Ed25519.verify(ref me.publicKey, ref msg, ref sig)           // true

// signatures and encryption with public keys (keys in PEM that OpenSSL reads too)
val key = EcdsaPrivateKey.generate()                     // P-256; or generate("P-384"), RsaPrivateKey.generate(2048)
val signed = key.sign(ref msg)
println(key.publicKey().verify(ref msg, ref signed))     // true
Fs.writeText("key.pem", key.toPem("a passphrase"))!!     // encrypted; toPem() for a plain key
val again = EcdsaPrivateKey.fromPem(Fs.readText("key.pem")!!, "a passphrase")!!
val rsa = RsaPrivateKey.fromPem(Fs.readText("rsa.pem")!!)!!
val secret = rsa.publicKey().encrypt(ref "meet at noon".toBytes())!!     // RSA-OAEP
```

The algorithms are Nova's own Rust code. Every CI run checks them against the official RFC and
NIST test vectors. Every CI run also compares RSA, ECDSA, OAEP and ECDH with OpenSSL in both
directions, and fuzzes the key and protocol parsers. Secret keys and nonces go through
constant-time code, and AES uses the CPU's AES instructions on x86-64 and ARM64. What was
reviewed, what was fixed and what is still open is in
[docs/security-review.md](docs/security-review.md). It is a self-review, not an independent
audit.

Time zones:

```kotlin
val baghdad = TimeZone.of("Asia/Baghdad")!!
val call = ZonedDateTime.of(2026, 12, 20, 9, 0, zone = TimeZone.of("Europe/Paris")!!)
println(call.withZone(baghdad).format("HH:mm zzz"))         // 11:00 +03
println(DateTime.now().toLocal())                            // this machine's zone
```

Files, JSON and the command line:

```kotlin
fun main() {
    val cli = Cli("wordcount", "Counts words in a file")
        .flag("json", "j", "print JSON")
        .positional("file", "the file to read")
    val parsed = cli.parse(Os.args())
    if (parsed.isErr()) { println(parsed.errorOrNull()); Os.exit(2) }
    val args = parsed!!
    val file = args.positional("file")!!

    val text = Fs.readText(file)
    if (text.isErr()) { println("can't read it: ${text.errorOrNull()}"); Os.exit(1) }
    val words = Regex("\\w+").findAll(text!!).size
    if (args.flag("json")) println(Json.obj().set("file", file).set("words", words))
    else println("$file: $words words")
}
```

### Databases

One `Database` interface for every SQL database. PostgreSQL, MySQL/MariaDB and SQL Server
are spoken by Nova's own drivers, so nothing else needs installing; SQLite uses the system's
SQLite library (except on [Android](#android), where Nova builds it in), and ODBC reaches
everything else (Oracle, DB2, Snowflake...) through an installed ODBC driver.

```kotlin
@derive(Json)
data class User(val id: Int, val name: String, val active: Bool)

fun main() {
    val db = Db.connect(Os.env("DATABASE_URL") ?: "sqlite::memory:")!!
    db.executeScript("create table users (id integer primary key, name text, active bool)")!!
    db.executeScript("create table accounts (id integer primary key, balance integer)")!!
    db.execute("insert into accounts (id, balance) values (?, ?), (?, ?)", Json.of(1), Json.of(100), Json.of(2), Json.of(0))!!
    db.execute("insert into users (id, name, active) values (?, ?, ?)", Json.of(1), Json.of("ana"), Json.of(true))!!

    val users = db.queryAs<User>("select id, name, active from users where active = ?", Json.of(true))!!
    val row = db.queryOne("select count(*) as n from users")!!      // Json? ({"n": 1}), null when there's no row

    // commits when the block returns Ok; rolls back on Err or when it stops with an error
    val moved = db.transaction { t ->
        t.execute("update accounts set balance = balance - ? where id = ?", Json.of(50), Json.of(1))?
        t.execute("update accounts set balance = balance + ? where id = ?", Json.of(50), Json.of(2))?
        Ok("done")
    }
}
```

| URL | Database |
|---|---|
| `postgres://user:password@host:5432/db` (or `postgresql://`) | PostgreSQL 10 and newer (password, MD5 and SCRAM-SHA-256 logins) |
| `mysql://user:password@host:3306/db`, `mariadb://...` | MySQL 5.7 and 8.x, MariaDB (caching_sha2_password, also without TLS; mysql_native_password) |
| `sqlserver://user:password@host:1433/db` (or `mssql://`) | SQL Server 2012 and newer, Azure SQL (SQL Server logins; Azure's redirects are followed) |
| `sqlite:path/to/app.db`, `app.db`, `sqlite::memory:` | SQLite (a plain path ending in `.db`, `.sqlite`, `.sqlite3` or `.db3` works too) |
| `odbc:Driver={...};Server=...;` or `odbc:DSN=name;UID=...;PWD=...` | anything with an ODBC driver |

Options go after `?`: `sslmode=disable|prefer|require|verify-full` (prefer, the default, uses
TLS when the server offers it without checking the certificate; verify-full checks it, with
`sslrootcert=ca.pem` for your own CA), `connectTimeout=` and `timeout=` in seconds (30 by
default; `connectTimeout` covers connecting and logging in, `timeout` each call after).
SQL Server also takes `encrypt=true|false` and `trustServerCertificate=true`.
Special characters in a user name or password are %-escaped (`p%40ss` for `p@ss`).
MySQL 8 without TLS needs the server's RSA key to log in a user the first time; Nova fetches
it only with `allowPublicKeyRetrieval=true` (like MySQL's own clients), since on an untrusted
network an impostor could send its own. `rediss://` encrypts without checking the
certificate unless the URL adds `sslmode=verify-full`.

Write `?` for each parameter whatever the database; Nova rewrites it to `$1` or `@p1` where
needed, and leaves `?` inside quotes and comments alone. Write `??` for a literal `?` (for
PostgreSQL's jsonb operators: `doc ?? 'key'`). Values go in and come out as `Json`:

| Column | Json |
|---|---|
| integers | Int (MySQL `BIGINT UNSIGNED` above Int's range: text) |
| floating point | Float |
| `numeric` / `decimal`, `money` | text, so no digits are lost (`"12345678901234567890.50"`) |
| `bool` / `bit` (MySQL `tinyint(1)`) | Bool |
| text, `uuid`, `enum` | String |
| dates and times | ISO 8601 text (`"2024-05-06T07:08:09.5"`, `"2024-05-06T07:08:09+03:00"`) |
| binary (`bytea`, `blob`, `varbinary`) | Base64 text |
| PostgreSQL `json`/`jsonb`, MySQL `json` | the Json value itself |
| NULL | `null` |

A `transaction` inside a `transaction` is a savepoint: the inner one can roll back on its own,
and nothing is kept unless the outer one commits.

For many threads, a pool lends out connections and replaces ones the server dropped. A
connection that comes back with a transaction still open is rolled back first:

```kotlin
val pool = Db.pool(url, size = 10)!!
val n = pool.use { db -> db.queryOne("select count(*) as n from orders") }!!
```

Redis and MongoDB have their own clients:

```kotlin
val cache = Redis.connect("redis://:password@localhost:6379/0")!!     // rediss:// for TLS
cache.set("session:42", token, ttl = 30.minutes)!!
println(cache.get("session:42")!!)
cache.command("ZADD", "scores", "10", "ana")!!                       // any command

val mongo = Mongo.connect("mongodb://user:password@localhost:27017/?authSource=admin")!!
val people = mongo.collection("shop", "people")
people.insertOne(Json.parse("""{"name": "ana", "age": 31}""")!!)!!
val older = people.find(Json.parse("""{"age": {"$gt": 30}}""")!!)!!
people.updateOne(Json.parse("""{"name": "ana"}""")!!, Json.parse("""{"$set": {"age": 32}}""")!!)!!
```

MongoDB's own types use its extended JSON: `{"$oid": "..."}`, `{"$date": "2024-05-06T07:08:09Z"}`,
`{"$binary": {"base64": "...", "subType": "00"}}`, `{"$numberDecimal": "..."}`.

Not there yet: an ORM or query builder, migrations, async database calls, LISTEN/NOTIFY and
COPY (PostgreSQL), Windows logins for SQL Server, MongoDB transactions, change streams,
GridFS, `mongodb+srv://` URLs and replica-set failover (the first host is used), Redis
Cluster, Sentinel and pub/sub subscribing, and SQL Server VARCHAR text in the Japanese,
Chinese and Korean code pages (NVARCHAR works). `lastInsertId()` is 0 over ODBC; use the
database's own way (`RETURNING`, `SCOPE_IDENTITY()`).

### Code generators (`@macro`)

A function marked `@macro` runs inside the compiler. It receives a `TypeDecl` describing a
class (its name, properties with their types and annotations, methods, enum cases) and returns
Nova source code, which joins the program and is checked like the rest. Use it with `@derive`:

```kotlin
@macro
fun Builder(t: TypeDecl): String {
    var out = "class ${t.name}Builder {\n"
    for (f in t.fields) {
        out += "    var ${f.name}: ${f.type}? = null\n"
        out += "    mut fun ${f.name}(v: ${f.type}): ${t.name}Builder { ${f.name} = v; return this.copy() }\n"
    }
    val args = t.fields.joinToString(", ") { "${it.name}!!" }
    return out + "    fun build(): ${t.name} = ${t.name}($args)\n}\n"
}

@derive(Builder)
data class User(val name: String, val age: Int)       // UserBuilder now exists
```

Generated code can add members to the class itself with `extend User { ... }` (including a
`companion { }`). `nova expand app.nv` prints everything the macros generated. Inside a macro
you can use strings, numbers, lists, `map`/`filter`/`joinToString`, loops, `when`, and other
`@macro` or `const` functions; errors in the code it generates point into that code.

### Tests and benchmarks

Put `@Test` functions in any file and run them with `nova test`. Each test runs on its own;
a failing assertion or any other error marks that test as failed and the others keep going.
Add words after the file name to run only the tests whose names contain them.

```kotlin
fun parsePrice(text: String): Decimal = Decimal.parse(text.trim())!!

@Test fun addsPrices() {
    assertEq(parsePrice("19.99") + parsePrice("0.01"), Decimal.of(20))
}

@Test fun rejectsBadPrices() {
    val msg = assertFails { parsePrice("abc") }
    assertTrue(msg.contains("not a decimal"))
}

@Bench fun parseManyPrices() {
    for (i in 0 until 100) parsePrice("12.50")
}
```

```
$ nova test prices.nv
running 2 tests in prices.nv
  ok    addsPrices (21.3 µs)
  ok    rejectsBadPrices (35.0 µs)

2 passed in 98.2 µs
$ nova bench prices.nv            # builds with optimizations, then times each @Bench
```

## How it works

Nova compiles ahead of time, in these stages:

1. **lexer → parser → type checker → ownership checker → borrow checker.** These stages
   are Nova's own checks. They catch mistakes and report them in Nova's terms.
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

### Speed and program size

`--release` builds use link-time optimization and strip symbols. `--small` optimizes for size
instead (about 5–10% slower). Time in seconds, best of 3 runs, on x86-64 Linux:

| Program | C (gcc -O2) | Rust | Nova `--release` |
|---|---|---|---|
| `fib(38)`, recursive calls | 0.07 | 0.14 | 0.21 |
| prime sieve, 30 million entries | 0.17 | 0.20 | 0.20 |
| Mandelbrot, 1200×1200 | 0.27 | 0.28 | 0.28 |
| 200,000 objects, 200 steps | 0.07 | 0.09 | 0.08 |
| 2 million map updates with string keys | 0.30 | 0.26 | 0.42 |

- **Number-heavy code and objects run as fast as Rust.**
- **Recursive integer code is slower because Nova checks every addition for overflow** (Rust's
  release builds don't). With `@unchecked` on the function, `fib` takes 0.08 s.
- **Map-heavy code is about 1.5× Rust.** Nova strings are shared and immutable, which costs a
  copy when one is built.

Size of the stripped program:

| Program | `--release` | `--small` |
|---|---|---|
| hello | 318 KB | 302 KB |
| JSON round trip | 518 KB | 471 KB |
| HTTP server with JSON API | 797 KB | 698 KB |

About 280 KB of every program is Rust's standard library, which is linked into the program so
that it runs without installing anything. A C program is smaller because it uses the C library
already on the system. To run the comparison yourself: `python benchmarks/run.py`.

```
compiler/   lexer.py  parser.py  ast.py  types.py  checker.py  ownership.py  borrows.py  codegen.py
            derive.py (@derive)  reflectgen.py (@Reflect tables, JSON codecs)  consteval.py (const fun)
            cheader.py  driver.py
stdlib/     the standard library's Nova declarations (time, os, math, data, sys, net, db); the classes
            marked @native are implemented in the runtime
runtime/    nova_rt Rust crate: strings, printing, collections, concurrency (conc.rs) and the standard
            library (stdtime, stdos, stdmath, stddata, stdregex, stdhash, stdsys, stdnet, stdsqlite); jni and
            tls_java are for Android
tests/      run/ (programs + expected output), fail/ (expected compile errors), panic/ (expected runtime
            errors), unit/ (files for `nova test`), android/ (a test app)
benchmarks/ the speed comparison above: each program in Nova, C and Rust, and run.py
examples/   hello, shapes, bank, inventory, library and shop (object-oriented features), pipeline (concurrency),
            http_server (a JSON API that tests itself), reflection, json_roundtrip, clib (a C program
            calling a Nova library), android (an Android app around one)
```

## Roadmap

| Stage | Contents | Status |
|---|---|---|
| 1. Core language | syntax, types, null safety, classes, inheritance, interfaces, enums with members, unions, sealed and nested classes, objects, anonymous objects, value classes, secondary constructors, Any, lambdas and function values, local functions, collections (List, Map, Set, Pair), destructuring, generics with bounds, extensions, Result, properties, operators, infix functions, scope functions, static members, overloading, visibility | **done** |
| 2. Safety | ownership and borrow checker (moves, partial moves, borrow lifetimes, loops, lambdas, calls), `consume fun`, `Rc`/`Weak`, `SharedRw`, `AtomicBool`, Send checks, `deinit`, `defer`, `unsafe`, `Ptr<T>`, `extern "C"`, C number types, `@repr(C)`, `@export` + `nova build --lib`, overflow checks | **done** |
| 3. Concurrency | `spawn`, `Shared`, `AtomicInt`, channels, `select`, `parMap`/`parFor`/`parFilter`, async/await, `taskScope` with cancellation | **done** |
| 4. Reflection and compile time | `@Reflect` with runtime type information (fields, methods, annotations, enum cases, union members; get/set/call/construct by name), `T : Reflect` and `T::class`, `@derive(Eq, Hash, Ord, Json, Debug, Default)`, `Json.encode`/`decode` with `@Json`/`@JsonIgnore`, `const fun`/`const val`, generators (`seq { yield }`), lazy sequences, tagged templates, context parameters | **done** |
| 5. Standard library | fs, path, os, process, Cli, time and time zones, math, BigInt, Decimal, Random, Stats, JSON, CSV, TOML, regex (with look-around), hashing, Base64/Hex, crypto (AES-GCM, ChaCha20-Poly1305, X25519, Ed25519, HKDF, PBKDF2, passwords, secure random), gzip/zlib/zip, logging, ThreadPool, Once, TCP, UDP, DNS, TLS, HTTP/1.1, HTTP/2 and HTTP/3 client and server, HTTPS server, WebSockets, SQLite, `nova test` / `nova bench` | **done** |
| 5b. Language gaps | modules and multi-file programs; closures and local functions that share variables; pattern matching (class, nested, list, guards, `is` patterns in `if`); delegation (`by lazy`, observable, custom delegates, interface delegation); `lateinit`, `inner`, enum constants with bodies, `equals`/`hashCode`, open `var` properties, `return` in `forEach`; `catchPanic` and `defer` on panic; `Slice<T>` and classes that hold borrows; `out`/`in` for lists, classes and interfaces; associated types; const generics; `Array<T, N>`; `@macro` code generators; task pool, non-blocking async I/O and `Flow`; `asm` operands; `Arena<T>` | **done** |
| 6. Platforms | `--target` for Linux, Windows and macOS on x86-64 and ARM64 (+ macOS universal, tier-2 RISC-V/ARM32/x86), `when (os/arch)`, `@platform`/`@arch`, `expect`/`actual`, `Size`, `Bytes`/`ByteOrder`, `Platform`, `Cpu`, SIMD vector types, `@targetFeature`, CI on native x86-64 and ARM64 runners | **done** |
| 7. Tools | `nova new`, `nova fmt`, packages from Git (`nova add/update/remove`, `nova.lock`), a language server for any editor (`nova lsp`), the VS Code extension, the documentation website | **done** |
| 8. Phones | Nova libraries for Android apps: `nova build --lib --target android`, a generated Kotlin file, Android's own TLS, SQLite built in, a sample app | **works on the emulator**; not tried on a real phone yet |

Version 1.1 added source-level debugging, faster builds, one-line installers, a package index,
P-384 and P-521 keys, password-protected keys and zip entries, a scalable HTTP server, lists in
`const fun`, and a security review with fuzz and OpenSSL comparison tests.

Version 1.2 adds HTTP/3 (client and server, on Nova's own QUIC), `ref class` and
`shared class` (objects with identity, for one thread or many), weak properties, and `@Reflect`
and `@derive(Json)` on generic classes.

Version 1.3 lets ref and shared classes have subclasses, adds `deinit`, `@Reflect` and
`@derive` to them, and gives HTTP/3 session resumption with 0-RTT, Retry, connection
migration and `.p12` certificates.

Still to come: a compiler backend of Nova's own instead of Rust, and screens written in Nova.

### Known limits

- `async` tasks share a pool of worker threads (one per CPU) and give their thread back while
  they wait. Waiting inside a lambda, in `select`, in `Shared.lock()` or in file and HTTP calls
  still holds the thread (the pool adds threads so nothing deadlocks). `spawn { }` always starts
  a real thread.
- Extension functions can't be `async` (methods and top-level functions can).
- `select` works on channels only.

- Overriding properties that hold objects return a copy.
- Anonymous objects, and lambdas kept as values, hold copies of the objects they use (`this`
  included), as of when they were made.
- `out`/`in` adapters convert `T`, `T?`, `List<T>` and `ref T` in method signatures. A method
  that uses T another way (in a lambda type, say) rules the conversion out, and Nova says why.
  `in` on a final class isn't convertible (its data would have to be converted backwards).
- Const generic parameters are `Int`s used as sizes and values. Arithmetic on them in types
  (`Array<Int, N + 1>`) isn't supported, as in Rust.
- A plain `return` inside a lambda works in `forEach`/`forEachIndexed` statements, where it
  leaves the enclosing function as in Kotlin. In other lambdas the last expression is the result;
  to leave early, write `return@name value`, where `name` is the function the lambda was passed
  to (for example `return@get` inside `server.get("/x") { ... }`).
- Objects are values, like Swift structs: `filter`, `sortedBy` and similar functions return a
  new list with copies of the objects they keep (a list that's thrown away right after, as in
  `load().filter { }.sortedBy { }`, is reused without copying). To keep the very same objects,
  change the list in place (`retainAll`, `sortBy`) or hold them through `Shared`/`Rc`.
- If a program slips past Nova's checker and the Rust backend rejects it, the error points at
  the Nova line in Nova's words and asks you to report it.

Platform limits:

- `when (os)`/`when (arch)` branches must name the platforms directly (no `||` or ranges);
  use `else` for the rest.
- SIMD types have fixed widths (128 or 256 bits). There's no scalable SVE/RVV type, and
  AVX-512 is available only through `@targetFeature` with the 256-bit types.
- `@targetFeature` goes on top-level functions, and one function can't mix x86-64 and ARM64
  features.
- Cross-building for Windows from Linux, or for macOS anywhere but a Mac, isn't supported.
- Android has limits of its own, listed at the end of [Android](#android).

Reflection and compile-time limits:

- `@Reflect` works on generic classes (each use, like `Box<Int>`, gets its own type info, and
  their type parameters must be JSON-friendly types), but not on interfaces or objects.
  `@derive(Json)` on a generic class gives `toJson()`; decode with `Json.decodeText<Box<Int>>(text)`.
  Methods with type parameters, function parameters or `mut ref` parameters can't be called
  through reflection.
- Values read through reflection are copies placed in an `Any`.
- `const fun` works with Int, Float, Bool, String and Char values and Lists of them (not maps
  or objects) and must be a top-level function.
- Each running generator (`seq { }`) uses its own thread while a consumer is reading it, like
  async tasks do; it stops as soon as the consumer stops asking.
- Context parameters work on top-level functions (not on methods, extensions or async
  functions), and a `context(...)` block can't hold two values of the same type.

Standard library limits:

- HTTP/2 works over TLS (client and server); plain `http://` stays HTTP/1.1. WebSockets use
  HTTP/1.1 connections.
- HTTP/3 runs on Nova's own QUIC and TLS 1.3, client and server, and is off by default:
  `server.setHttp3(true)` serves it on the HTTPS port number over UDP (and advertises it with
  `Alt-Svc`), with a PEM or .p12 certificate; `Http.setHttp3(true)` makes the client try it first
  and fall back to HTTP/2 or HTTP/1.1 when a server doesn't answer over UDP. Certificates are
  checked by the system's verifier, as for HTTPS. The server follows clients that change address
  (a new network, NAT rebinding), and under load it checks new clients' addresses with a Retry
  first (set `NOVA_HTTP3_RETRY=1` to always do so). A new connection to a server Nova has talked
  to resumes the session with a ticket and sends GET, HEAD and OPTIONS requests at once (0-RTT);
  the server runs these three at once, and other requests that arrive that early only once the
  handshake has proved the client. So someone who records such a first packet can send it again
  for about 10 seconds, and a GET, HEAD or OPTIONS handler runs again; use POST for whatever
  changes something. There's no setting for this alone: without `setHttp3(true)` it doesn't
  happen. `Http.closeConnections()` closes the kept HTTP/3 connections. When a kept connection ends
  with a request under way, GET, HEAD and OPTIONS go out again on a new one. For the others, such as
  a POST, `Http` gives an error, because the server may have got the request: find out before you
  send it again. Not supported yet: server push.
- The HTTP server serves each request on a thread (up to 1024 at once). A plain-HTTP keep-alive
  connection that has gone quiet gives its thread back and waits in one poller thread. So a
  server can hold tens of thousands of open connections (5,000 idle ones used 3 threads in a
  test). HTTPS connections keep their thread while open.
- A server gives a client 10 seconds for the TLS handshake (over QUIC too), and 30 seconds for the
  first line and the headers of a request. It ends an answer when the client has taken nothing of
  it for 30 seconds (up to 120 when its system holds much that it may still have to read); as long as
  something moves, an answer may take any time. Over HTTP/2 the same holds for the connection, but each
  answer is also given up when the client makes no room for it for 30 seconds, or up to two minutes
  while it takes other data: a client that opens a very large window and then reads slowly can lose
  one. An HTTP/2 connection ends after about two minutes in which nothing happens on it. A server runs
  up to 1,024 HTTP/2 requests at once and asks clients to try more of them again later, but each
  connection may always run two.
- `TlsListener.accept()` runs up to 200 handshakes side by side, so a slow client doesn't hold up the
  others, and gives connections in the order in which the handshakes end. More than 200 clients that
  say nothing can hold up a good one for about ten seconds. A client whose handshake fails is a connection
  that has ended already: reading gives nothing and writing gives the reason.
- TLS clients have the time they are given (`timeout`, `Http.setTimeout`, `connectTimeout=`) for the
  whole handshake.
- On macOS, TLS clients use Nova's own TLS 1.3 client, with the system checking certificates
  (and Apple's TLS for servers that only speak TLS 1.2); TLS servers need OpenSSL 3 from Homebrew.
- Public keys: RSA (2048 to 8192 bits) and the P-256, P-384 and P-521 curves. Password-protected
  PEM keys use AES (PKCS#8 with PBES2, or OpenSSL's older format); 3DES-encrypted keys need
  converting first (Nova's error message gives the command).
- Encrypted zip entries: AES (written and read, the WinZip format) and the old ZipCrypto
  (read only, because it is weak).
- Time zone abbreviations come from the OS: on Windows they're ICU's (often `GMT+3`) rather than
  the database's (`+03`).
- Unions and open/abstract classes can't be turned into JSON automatically; data classes,
  plain classes, enums, lists, maps and sets can.
- SQLite needs the SQLite library on the machine that runs the program (`libsqlite3-0` on
  Linux; macOS and Windows 10 and newer have it built in), except on Android, where it is part of
  the program. ODBC, which Android doesn't have, needs a driver manager
  (unixODBC on Linux and macOS) and the database's ODBC driver.
- With MongoDB, a URL with several hosts (a replica set) uses the first one.
- `executeScript` over ODBC splits the script at `;`, so stored procedure bodies with `;` in
  them need to go in one `execute` each.

## License

Nova is released under the [MIT License](LICENSE).

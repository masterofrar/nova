# Debugging Nova programs

Nova programs can be debugged on their Nova source: breakpoints on `.nv` lines, stepping
line by line, the call stack with `.nv` file names and lines, and variables shown as Nova
values (`"text"`, `List(size=3) = {1, 2, 3}`, `Map(size=2) = {["a"] = 1, ...}`).

## In VS Code

1. Install a native debugger extension. **CodeLLDB** (`vadimcn.vscode-lldb`) works on Windows,
   macOS and Linux. Microsoft's **C/C++** extension works too: it uses gdb on Linux, lldb on
   macOS and the Visual Studio debugger on Windows.
2. Open a `.nv` file, click in the margin to set breakpoints, and press **F5**. You can also
   click **Debug This File** in the editor's title bar.

Nova builds the program with debug information, then starts it under the debugger. If the
build fails, the errors appear in the Nova output panel.

To pass arguments or debug a whole project, add a `launch.json` entry:

```json
{
  "type": "nova",
  "request": "launch",
  "name": "Debug my app",
  "program": "${workspaceFolder}",
  "args": ["--port", "8080"]
}
```

`program` is a `.nv` file, or a project folder with a `nova.toml`. Other settings are `cwd`,
`env` and `stopOnEntry`. The `nova.debugger` setting picks the debugger when you have more
than one: `auto`, `lldb`, `cppdbg` or `cppvsdbg`.

## From the command line

```sh
nova debug app.nv [args...]
```

This builds `app.nv` with debug information and starts gdb (Linux) or lldb (macOS), with
Nova's value printers loaded. Inside a project, plain `nova debug` debugs the main program.
Set `NOVA_DEBUGGER=lldb` or `NOVA_DEBUGGER=gdb` to choose the debugger.

```
(gdb) break shapes.nv:12
(gdb) run
(gdb) next
(gdb) print total
(gdb) bt
```

`nova build -g app.nv` makes the same debug build without starting a debugger, for other
tools: Visual Studio (`devenv /debugexe app.exe`), WinDbg, Xcode, or a debugger on another
machine. `nova run -g` and `nova test -g` build the same way.

To load the value printers yourself:

- gdb: `source <nova folder>/tools/debug/nova_gdb.py`
- lldb: `command script import <nova folder>/tools/debug/nova_lldb.py`

## How it works

Nova compiles through Rust, and a Rust debug build normally points the debugger at the
generated Rust. For debug builds, Nova lays the generated code out so that each statement sits
on the same line as in your `.nv` file, with one generated file per Nova file. It then tells
the Rust compiler to record the real `.nv` paths in the debug information. The program is the
same as a normal build, but every debugger sees Nova source, with no plug-in needed.

## Limits

- Type names show the way the runtime spells them: `nova_rt::Str` for String, `i64` for Int,
  `alloc::vec::Vec<i64>` for List<Int>. Values print the Nova way when the printers are
  loaded, as in VS Code and `nova debug`.
- A `return x` line has no code of its own when `x` is a plain local, so a breakpoint there
  moves to the function's closing `}`. Rust programs behave the same way.
- Expressions typed into the debugger use the debugger's language (Rust or C), not Nova:
  `print total` works, and so does `print box.w`, but not `print box.area()`.
- Release builds (`--release`) have no debug information.
- On Windows, the debugger reads Nova values through Rust's standard visualisers: strings and
  lists show their contents, and Nova's own printers aren't used.

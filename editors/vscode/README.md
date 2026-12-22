# Nova for VS Code

Language support for [Nova](../../README.md) `.nv` files, powered by the Nova language server
(`nova lsp`):

- syntax highlighting
- errors underlined as you type, with the same messages and hints as the compiler
- hover to see a value's type or a function's signature
- Ctrl+click (or F12) to go to a definition, also in another file of the project
- completion of keywords, names, standard-library types, and members after a dot: your own classes
  (`point.`), the standard library (`Fs.`, `server.`) and built-in types (`text.`, `list.`)
- signature help while you type a call's arguments
- find all references (Shift+F12), highlight a name's other uses, rename (F2)
- outline of classes, functions and properties
- **Debugging**: set breakpoints in `.nv` files and press F5. Stepping, the call stack and
  variables work on the Nova source. It needs the CodeLLDB extension, or Microsoft's C/C++
  extension (see `docs/debugging.md` in the Nova folder)
- **Format Document** (Shift+Alt+F) with `nova fmt`'s layout; turn on "Format On Save" to use it on every save
- snippets: `main`, `fun`, `class`, `data`, `when`, `for`, `spawn`, `taskScope`, `select`, `test`, `bench`,
  `httpserver`, `readfile`, `seq`, `derivejson`, `reflect`, `contextfun`, `constfun` and more
- **Run** (the ▶ button or Ctrl+F5), **Build** (Ctrl+Shift+B), **Show Generated Rust**, **Run Test Suite**,
  **Run Tests in This File** (`nova test`), **Run Benchmarks in This File** (`nova bench`),
  **New Project** (`nova new`) and **Restart Language Server**

## Setup

The extension uses the Nova compiler from the Nova folder, so you need Python and Rust
installed as described in Nova's README.

It finds the compiler by itself when you open the Nova folder (or a folder inside it) in
VS Code. If your programs live somewhere else, set **Nova: Compiler Path** in the settings
to the `nova` file inside the Nova folder, for example `C:\Users\you\nova\nova`.

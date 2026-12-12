# Nova for VS Code

Language support for [Nova](../../README.md) `.nv` files:

- syntax highlighting
- errors underlined as you type, with the same messages and hints as the compiler
- hover to see a value's type or a function's signature
- Ctrl+click (or F12) to go to a definition
- outline of classes, functions and properties
- completion of keywords, built-ins and names in the file
- standard-library completion after a dot: `Fs.`, `Json.`, `Http.`, `5.` (durations), and the members of
  variables such as `server.` or `req.`; hover a standard-library type to see its members
- snippets: `main`, `fun`, `class`, `data`, `when`, `for`, `spawn`, `taskScope`, `select`, `test`, `bench`,
  `httpserver`, `readfile`, `seq`, `derivejson`, `reflect`, `contextfun`, `constfun` and more
- **Run** (the ▶ button or Ctrl+F5), **Build** (Ctrl+Shift+B), **Show Generated Rust**, **Run Test Suite**,
  **Run Tests in This File** (`nova test`) and **Run Benchmarks in This File** (`nova bench`)

## Setup

The extension uses the Nova compiler from the Nova folder, so you need Python and Rust
installed as described in Nova's README.

It finds the compiler by itself when you open the Nova folder (or a folder inside it) in
VS Code. If your programs live somewhere else, set **Nova: Compiler Path** in the settings
to the `nova` file inside the Nova folder, for example `C:\Users\you\nova\nova`.

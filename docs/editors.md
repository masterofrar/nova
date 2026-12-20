# Using Nova in your editor

Nova's language server runs with `nova lsp`. It speaks the Language Server Protocol over
standard input and output, so any editor with LSP support can use it. It gives:

- errors as you type (the compiler's own messages and hints)
- hover: a value's type, a function's signature, a standard-library type's members
- go to definition, also into other files of the project
- completion: keywords, names in scope, standard-library types and functions, and members after a
  dot (your classes, standard-library types, built-in types like `String` and `List`)
- signature help while typing a call's arguments
- find references and highlight in the file
- rename: local names, and names a file keeps to itself (a top-level name another file imports is
  refused, because renaming across files isn't supported yet)
- outline (document symbols)
- formatting, with `nova fmt`'s layout

In the examples below, replace `/path/to/nova` with the Nova folder. On Windows use `python`
instead of `python3` and a path like `C:/Users/you/nova/nova`.

## VS Code

Install `editors/nova-lang-1.0.0.vsix` (Extensions view, `...` menu, **Install from VSIX...**). The
extension starts the language server for you. If it can't find Nova, set **Nova: Compiler Path** to
the `nova` file inside the Nova folder.

## Neovim (0.11 or newer)

```lua
vim.filetype.add({ extension = { nv = "nova" } })
vim.lsp.config("nova", {
  cmd = { "python3", "/path/to/nova/nova", "lsp" },
  filetypes = { "nova" },
  root_markers = { "nova.toml", ".git" },
})
vim.lsp.enable("nova")
```

## Helix

In `~/.config/helix/languages.toml`:

```toml
[language-server.nova]
command = "python3"
args = ["/path/to/nova/nova", "lsp"]

[[language]]
name = "nova"
scope = "source.nova"
file-types = ["nv"]
roots = ["nova.toml"]
comment-token = "//"
indent = { tab-width = 4, unit = "    " }
language-servers = ["nova"]
formatter = { command = "python3", args = ["/path/to/nova/nova", "fmt", "--stdin"] }
```

## Zed

In `settings.json`:

```json
{
  "file_types": { "Nova": ["nv"] },
  "lsp": {
    "nova": { "binary": { "path": "python3", "arguments": ["/path/to/nova/nova", "lsp"] } }
  }
}
```

Zed needs a small extension that declares the Nova language and the `nova` server name; until one
is published, the generic LSP settings above apply to editors that accept them.

## Sublime Text

Install the **LSP** package, then in **Preferences → Package Settings → LSP → Settings**:

```json
{
  "clients": {
    "nova": {
      "enabled": true,
      "command": ["python3", "/path/to/nova/nova", "lsp"],
      "selector": "source.nova"
    }
  }
}
```

Sublime needs a syntax for `.nv` files to set `source.nova`; the VS Code grammar in
`editors/vscode/syntaxes/nova.tmLanguage.json` can be converted with the **PackageDev** package.

## Emacs (eglot, built into Emacs 29+)

```elisp
(define-derived-mode nova-mode prog-mode "Nova")
(add-to-list 'auto-mode-alist '("\\.nv\\'" . nova-mode))
(with-eval-after-load 'eglot
  (add-to-list 'eglot-server-programs '(nova-mode "python3" "/path/to/nova/nova" "lsp")))
(add-hook 'nova-mode-hook 'eglot-ensure)
```

## JetBrains IDEs (IntelliJ IDEA, CLion, PyCharm, Rider, ...)

Install the **LSP4IJ** plugin (by Red Hat). Then **Settings → Languages & Frameworks → Language
Servers → +**: name `Nova`, command `python3 /path/to/nova/nova lsp`, and in **Mappings → File
name patterns** add `*.nv`. For syntax colors, **Settings → Editor → TextMate Bundles → +** and
pick `editors/vscode` (it holds a TextMate grammar).

## Visual Studio

Visual Studio needs an extension to start a language server; there isn't a Nova one yet. VS Code,
or any editor above, works today.

## Formatting from the command line

`nova fmt` formats files or folders; `nova fmt --check` lists files that need it without changing
them (useful in CI); `nova fmt --stdin` reads code and writes the formatted code, for editors
that run a formatter command.

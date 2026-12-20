# Changelog

## 1.0.0

The first stable release. Everything in the language tour, the standard library and the tools
below is covered by the test suite on Linux, Windows and macOS, on x86-64 and ARM64.

**Tools**

- `nova new` creates a program or a library (`--lib`) with a `nova.toml`, a test file, a
  README and a `.gitignore`. Inside a project, `nova run`, `nova build`, `nova test` and
  `nova check` need no file name.
- `nova fmt` formats files or whole folders (`--check` for CI, `--stdin` for editors). It checks
  that the program's meaning is unchanged before writing anything.
- Packages from Git, as in Go: `nova add github.com/user/lib@1.2`, `nova update`, `nova remove`,
  `nova install`, `nova deps`. Versions follow Cargo's rules, `nova.lock` pins exact commits,
  and two major versions of a package can live side by side.
- `nova lsp`, a language server for any editor: errors as you type, hover, go to definition
  across files, find references, rename, outline, completion, signature help and formatting.
  The VS Code extension now uses it; `docs/editors.md` shows Neovim, Helix, Emacs, Sublime Text
  and Zed set-ups.
- A documentation website built from this repository (`tools/gen_site.py`), with search and an
  API reference generated from the standard library's declarations.

**Language**

- `async` methods (the object is copied into the task, as with lambdas).
- Lambdas kept as values can use `this`.
- Inner classes of generic classes; borrowing classes can be generic.
- Overflow control: `wrappingAdd`/`checkedAdd`/`saturatingAdd` (and Sub, Mul) on every integer
  type, and `@unchecked` functions where `+`, `-` and `*` wrap.
- Errors from the Rust backend are shown in Nova's words; an error inside Nova's own runtime
  is shown as it is, with a request to report it.

**Standard library**

- Public-key cryptography: RSA (PKCS#1 v1.5, PSS and OAEP signatures and encryption) and
  ECDSA/ECDH on P-256, with PEM and DER keys in PKCS#1, PKCS#8, SEC1 and SPKI formats.
- An HTTP/2 server: `HttpServer` speaks HTTP/2 to clients that offer it over TLS
  (`setHttp2(false)` turns it off).
- Zip64 archives, read and written, for archives over 4 GB or 65,535 entries.
- Windows TLS servers accept PEM certificates and keys like the other platforms.
- On macOS, TLS clients use TLS 1.3 (Nova's own client, with the system checking
  certificates).

**Speed and size**

- Release builds use link-time optimisation and one code-generation unit, and are stripped;
  `--small` optimises for size.
- Faster range loops, string building, maps and sets; the runtime library is optimised even
  in debug builds.

## 0.9.0

The complete standard library: TLS on each operating system's own stack, an HTTP/2 client,
WebSockets, cryptography, compression and zip archives, time zones and regular expressions
with look-around.

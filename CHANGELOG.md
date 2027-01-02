# Changelog

## Unreleased

**Security** (details in `docs/security-review.md`)

- HTTP/3 clients, and TLS clients on macOS, could be fooled by an impostor. A server that left out
  the message that proves who it is was accepted without any check of its certificate, so someone
  between a program and its server could pose as that server. Affected: HTTPS and other TLS
  connections on macOS in 1.0 to 1.3, and HTTP/3 requests on every system in 1.2 and 1.3
  (`Http.setHttp3(true)`; it is off by default). TLS over TCP on Linux and Windows was never
  affected. The server's messages now have to come once each and in order.
- An error in an HTTP/3 handshake closed the connection, but a right message after it could open it
  again. It is final now, on both sides. Affected: HTTP/3 clients and servers in 1.2 and 1.3.
- Nova's HTTP/3 server ran ordinary (1-RTT) requests that arrived before the client's last handshake
  message, which confirms that both sides saw the same handshake. They now wait for it. Affected:
  servers with `setHttp3(true)` in 1.2 and 1.3. Only the client that had made the connection could
  send such a request, so this let nobody else in. GET, HEAD and OPTIONS requests that a returning
  client sends with its first packet (0-RTT) still run early, by design. Someone who records such a
  packet can send it again for about 10 seconds, and the handler runs again. So these handlers
  shouldn't change anything; other methods wait for the handshake.
- After `Http.acceptInvalidCertificates(true)` and back to `false`, HTTP/3 requests could still go
  over a connection made without a check, or resume such a session. Connections and sessions are now
  kept apart by trust settings. Affected: programs that switch this setting while they run and use
  HTTP/3 (1.2 and 1.3).
- Two threads that wrote to one TLS connection at the same time, or a write after one that had
  timed out, could lose or mix data. Writers now take turns, in the order in which they came, and
  after a write that stopped part-way the connection takes no more. Affected: all systems, up to
  1.3.
- `close()` on a TCP connection waited for a write that was under way, and `close()` on a
  WebSocket for a `send`. The other side could hold up both for ever by not reading. On Windows,
  closing also didn't end what others were waiting for: reads and writes on TLS connections, and
  reads on plain TCP ones. `close()` now ends every read and write on the connection, blocking and
  async, on every system. A WebSocket still sends its close frame first, behind sends that are
  under way, but gives up when nothing has moved for a second, and after ten seconds in all. A
  cancelled task closes a WebSocket too. Affected: all systems, up to 1.3.
- The TLS handshake had no time limit on Linux: a server that accepted a connection and then said
  nothing held up `TlsConnection.connect`, `Http`, `wss://` and database connections for ever,
  whatever timeout they had. On servers (Linux, and macOS, where they use OpenSSL too) every
  silent client held a thread, so 1,024 of them stopped an HTTPS server for everybody. On every
  system, a side that sent a byte now and then went on for ever, and one slow client held up
  `TlsListener.accept()` for all others. Every handshake now has one time limit for all of it: the
  timeout given to a client, and 10 seconds on a server, over QUIC too. A request's first line and
  headers have 30 seconds together, and `WebSocket.connect` keeps to `Http.setTimeout` for the
  server's answer. Affected: all systems, up to 1.3.
- The HTTP server without TLS waited for ever for clients that didn't take their answer, each on a
  thread, so 1,024 of them stopped it for everybody. It now gives up when a client has taken
  nothing for 30 seconds, or up to 120 when the client's system holds much that it may still have to
  read. Over HTTPS the limit was 15 seconds until there was plenty of room again,
  which cut off clients that read a large answer slowly; the same rule holds there now. Affected:
  `HttpServer`, on all systems, up to 1.3.
- An HTTP/2 client that gave no room for its answers held a thread for each of up to 100 requests on
  one connection, for as long as it sent a ping now and then. Such an answer is given up after 30
  seconds, or up to 120 when the client takes other data meanwhile, and so is a connection on which
  nothing moves. Requests over HTTP/2 now have a limit of
  1,024 at once, like the others. Affected: HTTPS servers, on all systems, 1.0 to 1.3 (HTTP/2 is on by
  default).
- An HTTP/2 connection ended when the client had sent nothing for 120 seconds, also in the middle of
  an answer or while a handler still worked on one. It now ends only when nothing happens on it for
  that long. Affected: HTTPS servers, on all systems, 1.0 to 1.3.
- `Http` sent the `Authorization`, `Cookie` and `Proxy-Authorization` headers of a request to
  whatever server a redirect led to, also from https:// to http://, where anyone on the way can
  read them. They now stay behind when the scheme, host or port changes (also from http:// to
  https:// on one host), and don't come back when the way leads back. A redirect from https:// to
  http:// is an error that names the address, and so is one to anything but http and https.
  Affected: programs that send such headers with `Http`, on all systems, up to 1.3, over HTTP/1.1,
  HTTP/2 and HTTP/3. If your programs talked to a server that redirects elsewhere, renew those
  passwords and tokens.
- `TlsOptions.serverName("")` turned off the check of the host name on Linux, so any certificate that
  the system trusts was accepted. An empty name, and other text that isn't a server name, is an
  error now on every system. Affected: programs on Linux that pass a name that can be empty, up
  to 1.3.
- `TlsListener.accept()` runs handshakes side by side, and a failed one is no longer an error:
  `accept()` gives a connection that has ended, where reading gives nothing and writing gives the
  reason. Before, anyone could end a server that stops at the first error, as `accept()!!` does, by
  connecting and hanging up.

**Android**

- `nova build lib.nv --lib --target android` makes a Nova library for Android apps (Android 7 and
  newer): the native libraries for ARM64, ARMv7 and x86-64, and a Kotlin file that calls them.
  `Result` errors and errors that would stop a program arrive as a `NovaException`. HTTPS goes
  through Android's own TLS (HTTP/3 through Nova's), SQLite is built in when the library uses it,
  and files, the time zone and `println` follow the app. See "Android" in the README.
- `nova build` stops when a 64-bit library isn't ready for phones with 16 KB memory pages.
- `nova run app.nv --target android-x64` (or `android-arm64`) runs a program on the emulator or
  a phone through `adb`. `when (os)` and `@platform` know `Android`.
- A sample app (`examples/android`), which CI also builds as an APK to install.
- Tested on x86-64 emulators: the suite's programs on Android 14, and a test app and the sample
  app on Android 14 and Android 7. The ARM64 and ARMv7 libraries are built and checked, but
  haven't run on a phone yet.

**Fixes**

- An async write of a large block on a TCP connection gives its thread back while it waits, and
  `setTimeout` counts for async writes on TLS connections too.
- An async task that never has to wait, say on a channel that always has something in it, now lets
  other tasks have its thread from time to time.
- On Windows, `setTimeout` on a TCP connection now counts for reads.
- An HTTP/3 request over a kept connection that is dead (a restarted server, a phone in another
  network) no longer waits out the whole timeout: after 3 seconds without any sign from the server
  GET, HEAD and OPTIONS requests go out again on a new connection, and others fail.
- An HTTP/3 request that can change something, such as a POST, could reach the server twice when
  the server closed the kept connection while the request was under way. `Http` now gives an error
  that says the server may have got it, and sends it again only when the server says that it did
  nothing with it. GET, HEAD and OPTIONS are still sent again.
- An HTTPS server with HTTP/3 on a port that the system chooses (`startTls(0, ...)`) no longer
  fails when that number is taken for UDP, as can happen on Windows: it gets another one.
- A `defer` block that fails while its scope ends in a normal way ran twice. It runs once now.
- After a redirect, `Http` no longer sends a `Content-Type` for a body that it no longer sends, a
  HEAD request stays one after a 303, and `//host/path` leads to that host.
- A blocking read on a TCP connection after an async one no longer loses what had arrived already.
- Threads that read lines from the same TLS connection no longer get them mixed up, and a cancelled
  `receive()` leaves a WebSocket usable.
- An error in a `deinit` that runs because of another error no longer aborts the program: the
  first error is the one that is reported.
- A program that uses TLS on Linux, or serves it on macOS, could end with a crash when another thread
  was in the middle of a TLS handshake, as in an HTTPS server that clients still connect to.
- An error in a `defer` block that runs because of another error no longer replaces it, as with
  `deinit`.
- `nova check` takes a library: a file with `@export` functions needs no `fun main()`.
  `--lib` checks what a library needs, and `--target android` checks for Android.
- `Http` takes addresses with an IPv6 host and no port (`http://[::1]/`), and names such hosts in the
  `Host` header with their brackets.
- `NOVA_BUILD_DIR` can be a relative path when a build for Android uses SQLite.

**Standard library**

- `Db.connect(url)` opens PostgreSQL, MySQL, MariaDB, SQL Server, SQLite and ODBC databases
  behind the `Database` interface. PostgreSQL, MySQL/MariaDB and SQL Server use drivers of
  Nova's own (no client library to install), with TLS (`sslmode=...`) and their modern
  logins (SCRAM-SHA-256, caching_sha2_password). Write `?` for parameters whatever the
  database; values are `Json`, with dates as ISO text and decimals as text.
- `transaction { db -> ... }` commits on Ok and rolls back on Err or an error that stops the
  block (inside another transaction it is a savepoint); `queryAs<T>` / `queryOneAs<T>` turn rows into `@derive(Json)` classes;
  `Db.pool(url, size)` shares connections between threads and replaces dropped ones.
- `Redis.connect(...)` (get/set with a ttl, counters, hashes, lists, publish, any command)
  and `Mongo.connect(...)` (insert, find, update, delete, count, any command; BSON types as
  MongoDB's extended JSON).
- SQLite is loaded when a program first opens a database instead of being linked, so programs
  build anywhere; Windows 10 and newer have it built in. (On Android it is compiled in.)
- **Breaking:** SQLite columns declared `BOOL`/`BOOLEAN` come back as `true`/`false` instead of
  `1`/`0` (read them with `asBool()`).

- `lastInsertId()` works on PostgreSQL (the last `serial`/identity value); MySQL statements
  without parameters go over the text protocol (so ones that can't be prepared work); SQL
  Server follows Azure SQL's redirects; MongoDB filters must be objects, `find(limit = n)`
  closes its cursor and write-concern errors are reported; a closed pool stops lending.

**Language**

- `?` works inside a lambda that is passed where a function returning a Result is expected.
- `if (...) Ok(x) else Err(e)` has one Result type; `obj.method<T>(...)` passes `T`, and the
  wrong number of type arguments is an error.
- A value moved in a branch that returns is still usable after the `if`.

## 1.3.0

**Language**

- Ref and shared classes can be `open` or `abstract` and have subclasses: open methods
  dispatch on the real object, `super` calls work, `is`/`as?` see the real class, and lists
  of the base class hold any subclass. A subclass of a ref class is a ref class too.
- `deinit` on ref and shared classes: it runs when the last handle goes away.
- `@Reflect` and `@derive(Eq, Hash, Ord, Json, Debug, Default)` on ref and shared classes.
  `@derive(Eq)` compares properties (without it, `==` means the same object); `toJson()`
  skips `weak` properties and refuses cycles with a clear error.

**Standard library**

- HTTP/3 resumes sessions: a new connection to a server Nova has talked to skips the
  certificate exchange, and GET, HEAD and OPTIONS requests go out at once (0-RTT). The server
  answers before the handshake ends (0.5-RTT) and holds other early requests until the client
  is proven, so replays can't repeat them. `Http.closeConnections()` closes kept connections.
- The HTTP/3 server checks new clients' addresses with Retry tokens under load (or always,
  with `NOVA_HTTP3_RETRY=1`), gives clients spare connection ids, and follows a client whose
  address changes (a new network, NAT rebinding) on the same connection.
- The HTTP/3 server takes `.p12` certificates (`TlsCertificate.fromPkcs12`): Nova reads
  PKCS#12 itself, with AES, 3DES and RC2-40 and the MAC checked first.

## 1.2.0

**Language**

- `ref class` and `shared class`: objects with identity. Copying a variable shares the object,
  `==` compares identity, and properties change through any handle (even a `val` one); methods
  don't need `mut`. A `ref class` object stays on one thread (Nova rejects it in `spawn`,
  `async`, channels and `shared class` properties). A `shared class` is for many threads: each
  method holds the object's lock while it runs, so methods are atomic and may call each other.
  Changing a property while the same property is in use stops the program with a clear error.
- `weak var parent: Node? = null` in ref and shared classes: a reference that doesn't keep its
  object alive, so trees with parent links and other cycles are freed.
- `@Reflect` and `@derive(Json)` on generic classes: `Box<Int>` and `Box<String>` each get
  their own type information, and `Json.decodeText<Box<Int>>(text)` works.

**Standard library**

- HTTP/3, client and server, on Nova's own QUIC (RFC 9000, 9001, 9002) and TLS 1.3, with QPACK.
  `server.setHttp3(true)` serves it next to HTTPS on the same port number over UDP and
  advertises it with `Alt-Svc`. `Http.setHttp3(true)` makes the client try HTTP/3 first and
  fall back to HTTP/2 or HTTP/1.1 when a server doesn't answer over UDP. Tested against Chrome
  and against public servers (Cloudflare, Google).
- Certificate chains are checked with the system's verifier on every OS (OpenSSL on Linux,
  CertGetCertificateChain on Windows, SecTrust on macOS), for HTTP/3 and Nova's TLS 1.3 client.

**Fixes**

- `x?.add(v)` (and other changes through `?.`) on a nullable list property compiled to wrong
  Rust code.

## 1.1.0

**Tools**

- Debugging on Nova source. `nova debug app.nv` starts gdb or lldb. `nova build -g` makes a
  debug build for any debugger. In VS Code, F5 debugs a .nv file (with CodeLLDB or Microsoft's
  C/C++ extension). Breakpoints, stepping, the call stack and variables all work on .nv files
  and lines, and strings, lists, maps and sets show as Nova values.
- Faster builds:
  - The standard library is parsed once and cached.
  - When nothing changed, the build skips the Rust compiler altogether.
  - `nova warmup` compiles the runtime ahead of time.
  - A typical edit-and-run is about half a second.
- One-line installers: `install.sh` (macOS, Linux) and `install.ps1` (Windows). They set up
  Python, Rust and a C linker if missing, put `nova` on the PATH, warm the build cache and add
  the VS Code extension. `setup-mac-linux.sh` and `setup-windows.bat` now use them.
- A package index: `nova search <words>`, `nova add <name>`, and `nova publish` (checks that a
  package is ready and prints its index entry).

**Language**

- `const fun` and `const val` work with Lists of Int, Float, Bool, String and Char.
- `fun main(): Int` returns the program's exit code.

**Standard library**

- ECDSA and ECDH on P-384 and P-521 (`EcdsaPrivateKey.generate("P-384")`). TLS 1.3 accepts
  servers with P-384 and P-521 certificates.
- Password-protected private keys: `fromPem(pem, password)` reads OpenSSL's encrypted PKCS#8
  and its older format, and `toPem(password)` writes encrypted PKCS#8.
- Encrypted zip entries: `ZipWriter.setPassword` writes WinZip AES-256, and
  `ZipArchive.open(bytes, password)` reads AES and ZipCrypto.
- The HTTP server parks quiet keep-alive connections in one poller thread, so it can hold tens
  of thousands of open connections. New `idleConnections()` and `activeConnections()`.

**Security** (details in `docs/security-review.md`)

- ECDSA nonces are processed in constant time, so their size no longer shows in the timing
  ("Minerva").
- ECDSA signatures are checked before they are returned.
- OAEP decryption no longer branches on secret data.
- RSA keys are fully checked when loaded.
- RSA public keys have size limits.
- TLS 1.3 checks the PSS salt length.
- Fuzz tests of every parser found and fixed crashes in JSON, TOML, hex, date and PEM parsing.
- TOML now has a nesting limit.
- Regular expressions no longer overflow the stack on long texts, and they skip texts that lack
  a character the pattern needs.
- Every CI run compares RSA, ECDSA, OAEP, ECDH, encrypted keys and zip encryption with OpenSSL,
  zip and 7-Zip.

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

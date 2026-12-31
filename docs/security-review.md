# Security review of Nova's cryptography and parsers

This review covers the code in Nova's runtime that handles secrets or reads input from outside
the program. It describes what was checked, what was found and fixed, how the checks keep
running, and what is still open.

It was carried out with the same tools that wrote the code. It is a careful self-review backed
by testing against OpenSSL, not an independent audit. Before you protect high-value secrets
with Nova's own RSA and ECDSA code, have it audited independently, or use the operating
system's TLS (Nova's default on Linux and Windows).

## What was reviewed

| Area | Code | Risk if wrong |
|---|---|---|
| RSA: keys, PKCS#1 v1.5 and PSS signatures, OAEP encryption | `runtime/src/stdpk.rs`, `stdbig.rs` | forged signatures, leaked keys |
| ECDSA and ECDH on P-256, P-384 and P-521 | `stdpk.rs` | leaked keys (nonces), invalid-curve attacks |
| Password-protected keys (PKCS#8 PBES2, OpenSSL's older format) | `stdpk.rs` | weak key derivation, crashes |
| PEM, DER, PKCS#8, SEC1 and SPKI key formats | `stdpk.rs` | crashes on damaged keys |
| TLS 1.3 client (used on macOS) | `stdtls13.rs` | accepting a server without proof |
| QUIC (packet protection, the TLS 1.3 handshake client and server, loss recovery, flow control) and HTTP/3 with QPACK | `stdquic.rs`, `stdh3.rs` | accepting a server without proof, crashes or memory exhaustion from the network, amplification |
| HTTP/1.1, HTTP/2 (frames, HPACK, Huffman), WebSockets, URLs | `stdnet.rs`, `stdh2.rs` | crashes or memory exhaustion from the network |
| Deflate, gzip, zlib, zip and Zip64, encrypted zip entries | `stdcompress.rs` | decompression bombs, crashes, unauthenticated data |
| JSON, TOML, CSV, dates, Base64, hex | `stddata.rs`, `stdtime.rs`, `stdhash.rs` | crashes on hostile files |
| Regular expressions | `stdregex.rs` | crashes or hangs on hostile text |
| The random number source | `stdcrypto.rs` | predictable keys |
| Android: calls between Kotlin and Nova (JNI), TLS through Android's `SSLEngine`, the download of SQLite's source | `runtime/src/jni.rs`, `tls_java.rs`, `compiler/androidgen.py`, `sqlitelib.py` | crashes of the app, accepting a server without proof, foreign code in the app |
| Database drivers: PostgreSQL, MySQL/MariaDB and SQL Server wire protocols, Redis (RESP), MongoDB (BSON, OP_MSG), ODBC; SCRAM-SHA-256, MySQL's password exchanges, TDS's TLS-inside-PRELOGIN | `stdsql.rs`, `stdpg.rs`, `stdmysql.rs`, `stdtds.rs`, `stdredis.rs`, `stdmongo.rs`, `stdodbc.rs` | logging in to an impostor, SQL injection, crashes or memory exhaustion from a hostile server |

## Problems found and fixed

**Timing of ECDSA signing (serious).** The scalar multiplication took less time when the
nonce had leading zero bits. Timing many signatures can reveal enough about the nonces to
recover the private key (the "Minerva" attack). The scalar is now always 257 bits (k + n or
k + 2n, chosen without branching), so every multiplication does the same work. The final
step, s = k⁻¹(z + r·d) mod n, now uses constant-time Montgomery arithmetic instead of general
division.

**No check of ECDSA signatures before release.** A hardware fault while signing can leak the
key. Nova now verifies each ECDSA signature before returning it, as it already did for RSA.

**OAEP decryption branched on secret data.** Finding the 0x01 separator used an `if` on
decrypted bytes. It is now done with masks, so the time doesn't depend on the plaintext.

**Damaged RSA private keys crashed while signing.** A key file whose CRT values didn't match
loaded without complaint, then failed the self-check on first use (a panic). Keys are now
fully checked when loaded (dP, dQ, qInv and e·d), and a bad key is refused with an error.

**Unbounded RSA public keys.** A hostile certificate could carry a huge modulus or exponent
and make verification very slow. Keys are now limited to 16384-bit moduli and 64-bit public
exponents.

**RSA key generation.** It now requires |p − q| > 2^(bits/2 − 100), as FIPS 186-4 asks.
Otherwise p and q could be close enough to factor.

**TLS 1.3 accepted PSS signatures with any salt length.** RFC 8446 requires the salt to be
as long as the hash, and Nova now checks this.

**A DER length could overflow on 32-bit CPUs.** On ARMv7, a length near 4 GB could wrap
around when added to the offset. All length arithmetic in the DER reader is now checked.

**PEM text with the END line before the body crashed** (a slice with its end before its
start). The END line is now looked for only after the body starts.

**JSON, TOML, hex and dates crashed on some non-ASCII text.** Error messages and parsers cut
strings inside a multi-byte UTF-8 character, which panics. These were found by the fuzz
tests below. All four now step by whole characters.

**TOML had no nesting limit.** `a = [[[[...` 200,000 levels deep overflowed the stack, which
aborts the whole program. Nesting is now limited to 512 levels, like JSON.

**Regular expressions overflowed the stack on long texts.** A repeated group such as `(a|b)*`
recursed once per repetition, so a 100 KB text aborted the program. Nova now watches how much
stack a match uses. When a match needs more, it moves to a thread with a stack sized for the
text (up to 1 GB on 64-bit systems). Beyond that, it stops with a clear error instead of
crashing. Patterns nested more than 1000 groups deep are refused when compiled.

**A TLS server that proved nothing was accepted (critical).** In TLS 1.3 a server sends its
certificate, then a signature that proves the certificate is its own (CertificateVerify), then
Finished. Nova's TLS 1.3 code checked the certificate when the signature arrived, but didn't
notice when it never arrived. A server that left it out was accepted with any certificate, also
somebody else's, so whoever sat between a program and its server could pose as the server. This
affected every HTTP/3 request in 1.2 and 1.3 (HTTP/3 is off by default) and TLS clients on macOS
in 1.0 to 1.3. TLS over TCP on Linux and Windows uses the system's TLS and wasn't affected. Now
each message must come once and in its place, and Finished counts only after the signature and the
certificate have been checked, or after a session ticket from a checked connection. Handshake data
at the wrong encryption level is refused too. The review for 1.2 listed these checks as sound, and
was wrong: it looked at what each check does, not at whether a server can skip it.

**An error in the HTTP/3 handshake wasn't final.** A message out of order closed the connection,
but a later Finished could open it again. With the check above in place this let no impostor in:
a server still had to prove itself. It affected clients and servers in 1.2 and 1.3. A connection
that is closing now takes nothing but the other side's close.

**The HTTP/3 server read ordinary requests before the client's Finished.** The client's Finished
confirms that both sides saw the same handshake, and the standard (RFC 9001, 5.7) has a server
wait for it before it takes ordinary (1-RTT) data. Nova's ran requests that arrived earlier. This
affected servers with `setHttp3(true)` in 1.2 and 1.3. Such a request needs the connection's keys,
which only the client that made the connection has, and Nova's server doesn't ask clients for
certificates, so nobody else could send one or read the answer, and no check of the client was
skipped. The server now drops 1-RTT data that comes too early, and the client sends it again.
Requests in 0-RTT are another matter, and still run early: see "Still open".

**Unchecked HTTP/3 connections and sessions were reused for checked requests.** Connections were
kept by host and port alone, and session tickets by name and port. After
`Http.acceptInvalidCertificates(true)` and back to `false`, requests to a server from before could
go on unchecked. This affected programs that switch this setting while they run and use HTTP/3
(connections in 1.2 and 1.3, sessions in 1.3). The trust settings, extra certificates included,
are now part of what a connection or a ticket is kept by, and an unchecked connection leaves no
ticket.

**Writes on one TLS connection could mix.** When two threads wrote at the same time, or a write
followed one that had timed out part-way, data was lost or mixed up, or the program stopped with
an error. The other side saw wrong data from the right program; nothing became readable to others.
This affected every system, up to 1.3. Writers now take turns for a whole write, in the order in
which they came, and after a write that was cut off the connection refuses further ones. Nova's
TLS 1.3 client, used on macOS, also sent a write's data twice when new keys arrived in the middle
of it (1.0 to 1.3); it doesn't any more.

**The other side could keep a connection from closing.** `close()` on a TCP connection waited for
the lock of a write that was under way, and `close()` on a WebSocket for a `send`. When the other
side stopped reading, neither the write nor the close ended, and each held a thread; an async
write held one too. On Windows, closing also didn't end what others were waiting for without a
timeout: reads and writes on TLS connections, and reads on plain TCP ones. This affected every
system, up to 1.3, and any server that uses these and that a hostile client could reach. `close()` now ends every read
and write on the connection, blocking and async, and waits for none of them. A WebSocket sends its
close frame first, behind sends that are under way, but gives up when nothing has moved for a
second, and after ten seconds in all.

**A silent peer could hold up a TLS handshake for ever.** On Linux the socket's timeout arrived as
OpenSSL's "wants to read", and the loop went on. A server that accepted a connection and said
nothing held up every kind of TLS client (`TlsConnection`, `Http`, `wss://`, databases), whatever
timeout it had. On Linux and macOS servers each silent client held a thread for good: 1,024 of them
stopped an HTTPS server for everybody. macOS clients had the same loop with servers that speak only
TLS 1.2. On Windows and in Nova's own TLS 1.3 client the timeout counted for each read, so a byte
now and then was enough. Android's engine was right already. Everywhere, `TlsListener.accept()` did
the handshake itself, so one slow client held up all others, and a failed handshake was an error
that ended a server written with `accept()!!`. This affected every system, up to 1.3.

Handshakes now run on sockets that don't block, with one point in time at which all waiting ends:
the timeout of the client, or 10 seconds on a server. The same holds for a client's QUIC handshake
with Nova's HTTP/3 server, for HTTP/2's greeting, and for the first line and headers of a request
(30 seconds). `accept()` runs up to 200 handshakes side by side, so more than 200 silent clients can
hold up a good one for about ten seconds; a client whose handshake fails is
a connection that has ended already. What the limits don't do: a client that keeps opening new
connections still takes up to 1,024 threads of an HTTPS server, each for up to 10 seconds, and a
client may send a request's body as slowly as it likes, as long as something comes every 15 seconds.

**The plain HTTP server waited for ever for clients that don't read.** Writing an answer had no time
limit without TLS. A client that asked for something larger than the system's buffers and never read
it held a thread for good, and 1,024 such connections stopped the server for everybody. This
affected `HttpServer` on every system, up to 1.3. The server now gives up when nothing has moved
for 30 seconds: neither has the system taken more of the answer, nor the client more of what the
system holds (Windows tells only the first). There is no limit for the whole answer, so slow
clients get theirs; a hostile one that takes a little every few seconds keeps its thread. A client
that reads slowly out of a large, full buffer can look for a while as if it took nothing, because
its system asks for more only when a good part of the buffer is free. So the 30 seconds become up to
120 for a client whose system has taken much already: one second more for each 40 KB. In
measurements that is enough for a client on Linux with a buffer of 32 MB, the largest tried, from about
20 KB a second on, and on macOS at 10 KB a second, the slowest tried. HTTPS connections had a limit of 15 seconds that slow readers ran
into, and follow the same rule now.

**An HTTP/2 client could hold many threads with one connection.** In HTTP/2 the client says how much of
each answer it has room for. A server thread that had an answer and no room waited without end, for as
long as the connection lived, and a ping every two minutes kept it alive. One connection could hold a
thread for each of 100 requests, and nothing kept a client to these 100. The threads weren't counted in the
server's limit of 1,024 either. This affected HTTPS servers on every system up to 1.3, as HTTP/2 is on by
default. An answer that gets no room for 30 seconds is now given up, and its stream reset. The time grows by
the rule above to 120 seconds at most, counted by what the client has taken on the whole connection, as it
may have to read the data of other answers first. That is the bound for an answer without room: neither
pings nor other answers that move can extend it. It also hits an honest client that opens a very large
window, reads slowly, and makes no new room for two minutes. A connection on which nothing moves ends in the
same time, and one that is idle, with no request running, after about 120 seconds. A server runs at most 1,024 requests over HTTP/2 at once. When it is full,
each connection may still run two, so that a few hostile clients can't shut out the others; the rest are
refused in the way that tells a client to ask again. What stays: a client that opens its room by a few
bytes now and then keeps its threads, as a slow reader does. One connection can hold 200 of them this
way, so six can fill the limit; other clients over HTTP/2 then get two requests at a time.

**Redirects took credentials to other servers.** The HTTP client sent all headers of a request again
wherever a redirect led: `Authorization` and `Cookie` went to other hosts and ports, and from
https:// to http:// without encryption. Whoever runs a server that a program sends a token to, or
finds a page there that redirects to an address of their choice, could collect the token; on the
way to an http:// address everyone in between could. This affected every program that sends such
headers with `Http`, on every system and over HTTP/1.1, HTTP/2 and HTTP/3, up to 1.3. When the
scheme, host or port changes, `Authorization`, `Cookie` and `Proxy-Authorization` now stay behind
for the rest of the way, also when it leads back. A redirect from https:// to http:// is refused, as
is one to anything that isn't http or https, and one with control characters in the address, which could
have put lines into the next request. Headers with other names (`X-Api-Key`) still go along, because
Nova can't know what they mean, and the body goes along at 307 and 308, as the standard says.

**An empty server name turned off the host name check on Linux.** For OpenSSL an empty name means
"don't check the name", so `TlsOptions.serverName("")` accepted any certificate that the system
trusts, whoever it was for. This affected programs on Linux that pass on a name that can be empty,
up to 1.3. Empty names, names that start with a dot (OpenSSL takes those for any host below) and
names with spaces or control characters are refused now, on every system and before anything is sent.

**A long certificate chain could end an app on Android 7.** Each certificate left Java objects
behind until the check was over, and Android 7 ends an app that holds more than 512. The server
chooses the length before anyone trusts it. Chains are now limited to 16 certificates and the
objects are freed at once. This was found before Android support was released.

**Added in 1.1 and reviewed the same way:**

- **P-384 and P-521** use the same constant-time code as P-256. A test confirms each curve's
  constants: the base point is on the curve, and (n − 1)·G = −G. OpenSSL accepts Nova's
  signatures on both curves and agrees on ECDH secrets.
- **SEC1 keys** that carry their public key are refused if it doesn't match the private key.
- **Keys Nova encrypts** use PBKDF2-HMAC-SHA256 with 600,000 rounds (OWASP's advice) and
  AES-256-CBC. When reading, Nova accepts the rounds the file asks for (up to 16 million).
- **The older OpenSSL key format** derives its key with MD5 in one round. That is weak, and
  Nova reads it only so old files keep working.
- **Zip AES (AE-2)** checks the HMAC before decrypting, compared in constant time.
- **ZipCrypto** is read-only: it is broken, so Nova never writes it.

## What was checked and found sound

- **RSA signature checking** rebuilds the expected PKCS#1 v1.5 encoding and compares the whole
  block. It never parses the padding, so the "Bleichenbacher signature forgery" family of
  attacks doesn't apply. Signatures not below n are rejected.
- **RSA private operations** blind the input with a random r, use a constant-time 4-bit-window
  exponentiation, and check the result before releasing it.
- **ECDSA verification** rejects r or s outside [1, n−1], and public keys are checked to lie on
  the curve when they are created. ECDH therefore cannot be fed a point from another curve
  (an "invalid curve" attack). The point at infinity is rejected.
- **ECDSA nonces** follow RFC 6979: deterministic and secret, so a weak random number
  generator can't leak the key. The RFC's test vectors pass.
- **TLS 1.3** compares Finished messages in constant time, checks CertificateVerify against the
  leaf certificate's key, and refuses a server that leaves a message out. On macOS the system
  checks the certificate chain. Records over 16 KB plus 256 bytes are refused.
- **QUIC and HTTP/3** (added in 1.2): packet protection and header protection match the
  RFC 9001 test vectors (Initial keys, ChaCha20, Retry tags, key updates). The client checks
  the server's CertificateVerify and Finished, then the certificate chain with the system's
  verifier (OpenSSL's on Linux, CertGetCertificateChain on Windows, SecTrust on macOS), and
  that the server's transport parameters name the connection ids it really used. Before a
  client's address is confirmed, the server sends at most three times what it received (the
  RFC's amplification limit). Flow control limits what a peer can make Nova buffer: 4 MB per
  stream and 16 MB per connection, with at most 128 request streams open at once. TLS data
  waiting for reassembly is limited to 64 KB. HTTP/3 headers are limited to 256 KB, request
  bodies to the server's limit (bigger ones get 413 and a STOP_SENDING), and the server takes
  up to 10,000 connections. Nova turns QPACK's dynamic table off, so no compression state can
  be attacked. The fuzz tests cover datagrams, both sides of the handshake, every frame type
  and QPACK.
- **Randomness** comes only from the operating system: getrandom on Linux, getentropy on
  macOS and ProcessPrng on Windows. Failures stop the program rather than return weak bytes.
- **Network limits:** HTTP headers are limited to 64 KB, 100 lines and 30 seconds, bodies to the server's
  limit, WebSocket messages to their limit (fragments included), and HTTP/2 frames to the
  negotiated size. Decompression always has an output limit (a 50 MB bomb stops at 1 MB in the
  tests).
- **Zip archives** are only read into memory (Nova has no extract-to-folder function), so
  names like `../../etc/passwd` can't write outside a folder.

- **Databases.** Parameters always travel apart from the SQL (PostgreSQL's extended protocol,
  MySQL's prepared statements, SQL Server's `sp_executesql`, ODBC's bound parameters), so a
  value can't change the statement; `?` inside quotes and comments is left alone when it is
  rewritten. Every length and count from a server is checked before it's used, nesting is
  capped (Redis 64, BSON 100, SQL Server's sql_variant can't nest), and a reply that ends
  early, times out or doesn't parse retires that connection. A Redis error inside a larger
  reply is reported after the whole reply is read, so the next reply stays in step.
- **Database logins.** SCRAM checks the server's signature, and PostgreSQL refuses a login
  that skips it, so a server that doesn't know the password can't pretend the login worked.
  MySQL never sends the password in clear text without TLS, and fetches the server's RSA key
  over an unencrypted connection only when the URL says `allowPublicKeyRetrieval=true` (an
  impostor could hand over its own key); the RSA exchange uses OAEP. MySQL's
  `LOAD DATA LOCAL` request is refused. Errors name the database and quote the server's
  message; URLs in messages have their password hidden.
- **Database pools and transactions.** A connection given back to the pool with a
  transaction still open is rolled back first, or closed if that fails, so the next borrower
  never writes inside someone else's transaction. PostgreSQL's answer to COMMIT of an aborted
  transaction (`ROLLBACK`) is an error, not a success. A transaction inside a transaction is
  a savepoint.
- **Database TLS:** the default, `sslmode=prefer`, encrypts when the server offers it but
  doesn't check the certificate, like PostgreSQL's own default; `verify-full` (or SQL Server's
  `encrypt=true` without `trustServerCertificate`, MongoDB's `tls=true`) checks it against
  the system's store or `sslrootcert`.

- **Android: calls from Kotlin.** Every function that Java calls runs inside a guard that turns a
  Nova error into a Java exception, so an error doesn't end the app or run on through Java's code.
  After each call into Java, Nova looks for an exception before it uses the result. Text crosses
  as UTF-16 with its length, so emoji and embedded zero characters arrive whole, and a lone
  surrogate becomes U+FFFD. Threads that Nova starts are attached to Java when they need it and
  detached when they end. Three things still end the app: a stack that overflows (endless
  recursion), no memory left, and `Os.exit`. The Java tests run with `-Xcheck:jni`, which reports
  wrong use of JNI. The library doesn't check who calls it: all code in an app shares one process
  and one set of rights.
- **Android: TLS with a check.** HTTPS, `wss://`, databases with `sslmode=verify-full` and HTTP/3
  have the certificate checked by Android, against its own list and the app's network security
  settings (pins included). Certificates that the phone's user added don't count by default, as
  for every app; an app's network security settings can allow them. With `trust()` or
  `trustOnly()` Nova makes its own list for that connection: there the app's network security
  settings don't apply, and the user's certificates never count. Whatever goes wrong on the way to
  a check is an error, never a pass. Nova checks the host name once more itself, because Android
  7's `SSLEngine` leaves that check out without saying so.
- **Android: TLS without a check** (`acceptInvalidCertificates`, and the databases' default
  `sslmode=prefer`) uses Nova's own TLS 1.3 client. Doing it through Android would take a Java
  class that trusts everyone, which other code in the app could pick up by mistake and which
  Google Play rejects. There is no fallback to TLS 1.2: a server without TLS 1.3 gives an error that
  says to use `sslmode=verify-full`. As everywhere, an unchecked connection protects only against
  someone who listens, not against an impostor.
- **Android: SQLite's source.** The first build of a library that uses a database downloads one
  zip file from sqlite.org over checked HTTPS. Its SHA3-256 fingerprint, the one that sqlite.org
  publishes, is written into the compiler and compared before anything is written to the disk. A
  file put there by hand is compared in the same way, and only one file is read from the zip, by
  its name. The compiled library is kept with a fingerprint of its own, which notices damage. The
  download ends after five minutes or 20 MB, and follows no redirect without encryption. It
  doesn't protect against someone who can write to your cache folder, and who could change your
  other files too. SQLite is fixed at 3.54.0 and extensions can't be loaded; security fixes in
  SQLite reach an app only with a new version of Nova and a new build.

## How the checks keep running

- **Comparison with OpenSSL** (`tests/crypto_diff.py`, part of the normal test suite) runs on
  every push, in both directions:
  - Signatures: Nova signs and OpenSSL verifies, and the reverse, with random RSA keys of
    2048 to 4096 bits, P-256 keys and messages of 0 to 5000 bytes. Changed messages and
    signatures must be rejected.
  - OAEP and ECDH: Nova and OpenSSL each decrypt what the other encrypted, and derive the same
    shared secret.
  - Keys: keys Nova generates pass `openssl rsa -check` and `openssl pkey -check`. Hundreds of
    damaged keys must be refused without crashing.
- **Fuzz tests** (`runtime/src/fuzz.rs`) feed every parser listed above with thousands of
  damaged copies of valid input, plus random bytes. They must never panic. Deep-nesting and
  decompression-bomb cases are checked directly. Normal CI runs 2,000 inputs per parser. A
  weekly job (`.github/workflows/fuzz.yml`) runs 500,000 per parser and 60 rounds of the
  OpenSSL comparison.
- **Database drivers** are fuzzed against made-up servers: a local socket sends a damaged
  copy of a recorded conversation (login, a query and its rows) and the driver must fail
  cleanly. The `databases` CI job runs every driver against real servers (PostgreSQL 16,
  MySQL 8.4, MariaDB 11, SQL Server 2022, Redis 7, MongoDB 7, unixODBC), wrong passwords,
  TLS and a connection the server drops included. `tests/tds_fake.py` checks SQL Server's
  TLS-inside-TDS handshake (TLS 1.2, which TDS 7.4 uses) on every machine, with a
  server flight split over two messages and one TDS packet per TLS record.
- **Servers that misbehave in the handshake:** the unit tests act as a TLS 1.3 server, over TCP
  and in QUIC, that leaves out, repeats or reorders its messages. None of them may be accepted.
  Other tests change the trust settings between requests and expect a new check.
- **Android:** CI runs a test app on emulators with Android 14 and Android 7 against servers with
  good, expired, foreign and wrongly named certificates, a certificate authority that the phone's
  user added, a pinned host, chains of 16 and 121 certificates, and servers that fall silent. The
  JNI and TLS code is also tested on desktop Java on each push.
- **Known-answer tests:** RFC 6979 vectors for ECDSA, RFC 8032 for Ed25519, and the NIST and
  RFC vectors for the hashes, HMAC, HKDF, AES-GCM and ChaCha20-Poly1305, RFC 7677 for
  SCRAM-SHA-256 (runtime unit tests).

## Still open

- **No independent audit.** See the note at the top.
- **The bignum code is not constant-time in every step.** Secret exponents and scalars use
  constant-time loops. Some steps on blinded or random values still use general division,
  whose time depends on the values: RSA's CRT recombination, and converting values to
  Montgomery form. Blinding hides the link to the key, but a dedicated constant-time
  implementation would be stronger.
- **Regular expressions backtrack.** Patterns like `(a+)+$` take exponential time on some
  texts, as in Python, Java and JavaScript. Nova stops a match after 50 million steps with
  an error. To match untrusted text against untrusted patterns, limit both their lengths.
- **The TLS 1.3 client is only used on macOS** for HTTPS, and on Android for connections without a
  certificate check. Linux, Windows and Android's checked connections use the operating
  system's TLS, which gets the operating system's security updates. HTTP/3 always uses Nova's
  own TLS 1.3 (QUIC needs it), with the system checking certificates.
- **SQL Server VARCHAR text in the double-byte Asian code pages** (Japanese, Chinese,
  Korean collations) isn't converted yet; NVARCHAR is.
- **Database TLS isn't checked by default** (`sslmode=prefer`), the same trade-off as
  PostgreSQL's and MySQL's own clients: set `sslmode=verify-full` for servers on networks you
  don't trust.
- **Android on a real phone.** The ARM64 and ARMv7 libraries are built and checked in CI but
  haven't run on a phone yet; the tests run on x86-64 emulators.
- **HTTP/3 requests in 0-RTT can be replayed.** A client that has talked to a server before sends
  GET, HEAD and OPTIONS requests with its very first packet, and Nova's server runs them before
  the handshake proves anything. Someone who can record that packet can send it again, as often as
  they like, for about 10 seconds, and the handler runs each time. They can't read the answer or
  change the request. These methods are meant to change nothing; a GET handler that does (counts,
  buys, deletes) can be made to do it again. All other methods wait for the client's Finished,
  which a replay can't give. There is no setting that turns off only this: leave HTTP/3 off (the
  default), or use POST for whatever changes something.
- **HTTP/3 request handlers run on a thread each**, so a flood of requests is limited only by
  the stream and connection limits above.

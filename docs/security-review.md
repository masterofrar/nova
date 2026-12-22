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
- **TLS 1.3** compares Finished messages in constant time and checks CertificateVerify against
  the leaf certificate's key. On macOS the system checks the certificate chain. Records over
  16 KB plus 256 bytes are refused.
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
- **Network limits:** HTTP headers are limited to 64 KB and 100 lines, bodies to the server's
  limit, WebSocket messages to their limit (fragments included), and HTTP/2 frames to the
  negotiated size. Decompression always has an output limit (a 50 MB bomb stops at 1 MB in the
  tests).
- **Zip archives** are only read into memory (Nova has no extract-to-folder function), so
  names like `../../etc/passwd` can't write outside a folder.

- **Databases.** Parameters always travel apart from the SQL (PostgreSQL's extended protocol,
  MySQL's prepared statements, SQL Server's `sp_executesql`, ODBC's bound parameters), so a
  value can't change the statement; `?` inside quotes and comments is left alone when it is
  rewritten. Every length and count from a server is checked before it's used, nesting is
  capped (Redis 64, BSON 100), and a reply that ends early or times out retires that
  connection. Most malformed replies do too; a few (a PostgreSQL row with more values than
  columns, a MySQL column list without its end marker) are still reported as plain errors
  on a connection that stays open (see "Still open"). A Redis error inside a larger reply is
  reported after the whole reply is read, so the next reply stays in step.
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
- **The TLS 1.3 client is only used on macOS** for HTTPS. Linux and Windows use the operating
  system's TLS, which gets the operating system's security updates. HTTP/3 always uses Nova's
  own TLS 1.3 (QUIC needs it), with the system checking certificates.
- **Some malformed database replies leave the connection open** (listed above); a hostile
  server could then confuse later calls on that connection, though not other connections.
- **SQL Server VARCHAR text in the double-byte Asian code pages** (Japanese, Chinese,
  Korean collations) isn't converted yet; NVARCHAR is.
- **Database TLS isn't checked by default** (`sslmode=prefer`), the same trade-off as
  PostgreSQL's and MySQL's own clients: set `sslmode=verify-full` for servers on networks you
  don't trust.
- **HTTP/3 request handlers run on a thread each**, so a flood of requests is limited only by
  the stream and connection limits above.

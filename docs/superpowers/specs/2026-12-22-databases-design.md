# Databases beyond SQLite: design

## Intent

Nova programs should work with whatever database a company already runs. Today std.db has a
`Database` interface and a SQLite driver that loads the system's libsqlite3. This adds
PostgreSQL, MySQL/MariaDB, SQL Server, Redis and MongoDB with nothing extra to install, ODBC as
the catch-all for the rest (Oracle, DB2, ...), and the things real applications need on top:
one way to connect, transactions, a connection pool, and rows mapped to Nova classes.

## Goals

- Built into Nova's runtime, speaking each database's own network protocol (no client
  library to install), the same on Linux, macOS and Windows:
  - PostgreSQL (protocol 3; password, MD5 and SCRAM-SHA-256 sign-in; TLS when offered)
  - MySQL and MariaDB (client/server protocol; `caching_sha2_password` and
    `mysql_native_password`; TLS when offered)
  - SQL Server (TDS 7.4; SQL Server sign-in; TLS inside TDS as the server requires)
  - Redis (RESP2/RESP3; password and user sign-in; TLS with `rediss://`)
  - MongoDB (OP_MSG, BSON, SCRAM-SHA-256; TLS)
- ODBC (the system's driver manager: unixODBC/iODBC, or Windows' odbc32) for any database
  with an ODBC driver the user installed.
- One entry point: `Database.connect(url)`, where the URL's scheme picks the driver:
  `postgres://`, `postgresql://`, `mysql://`, `mariadb://`, `sqlserver://`, `mssql://`,
  `sqlite:` (and a plain path), `odbc:` with a connection string. `Redis.connect(url)` and
  `Mongo.connect(url)` for the two non-SQL stores.
- SQL databases share the existing `Database` interface (`execute`, `query`, `queryOne`,
  `executeScript`, `run`/`select` with `sql"..."`, `lastInsertId`), plus:
  - `transaction { db -> ... }`: commits when the block returns Ok, rolls back on Err or panic.
  - `query<T>(sql, ...)` / `queryOne<T>` turning rows into a `@Reflect`/`@derive(Json)` class.
  - a pool: `Database.pool(url, size)` hands connections to threads safely.
- `?` placeholders everywhere, as with SQLite; the driver rewrites them to `$1` (PostgreSQL)
  or `@p1` (SQL Server), never inside quoted text or comments.
- Values keep travelling as `Json` (Int, Float, String, Bool, null), with dates/times as ISO
  text, decimals as text, and binary data as Base64 — as SQLite does today.

## Non-goals

- An ORM, query builder or migrations tool.
- Oracle's own network protocol (not published): Oracle goes through ODBC.
- Async database calls (they block, like the rest of std.db today).
- MongoDB transactions, change streams and GridFS; Redis cluster mode and Sentinel.

## Anti-goals

- Programs that need a vendor client library installed for PostgreSQL, MySQL or SQL Server.
- A different API per SQL database for everyday queries.
- SQL injection paths: values never get pasted into SQL text.

## Constraints

- The runtime has no outside Rust crates: protocols, SCRAM, SHA, RSA (for MySQL's
  `caching_sha2_password` without TLS) and BSON are written in it, reusing stdcrypto/stdpk.
- TLS uses the existing `TlsStream` (the OS's TLS) with the system's trust store; URLs take
  `sslmode`/`encrypt`/`tls` options (`disable`, `prefer` (default), `require`,
  `verify-full`) and `trustServerCertificate` for SQL Server test servers.
- Tests: PostgreSQL and Redis run locally (their servers are on this machine). MySQL,
  SQL Server and MongoDB are tested in CI on Linux with GitHub's service containers; the
  same Nova test programs skip cleanly where a server isn't available. Protocol parsers get
  fuzz tests like the other network code.

## Approaches

1. **Native protocols in the runtime (chosen).** Nothing to install, one behaviour on every OS,
   in line with how HTTP/2, QUIC and TLS 1.3 were built. Costs the most code.
2. Load each vendor's client library (libpq, libmysqlclient, msodbcsql) at run time, as SQLite
   does. Less code, but every user installs and updates several native libraries, and Windows
   and macOS setups differ.
3. ODBC only. One driver interface for everything, but users install a driver per database
   and the experience varies. Kept as the catch-all for the long tail instead.

## Decided

- Built-in: PostgreSQL, MySQL/MariaDB, SQL Server, Redis, MongoDB. ODBC for the rest.
- `Database.connect(url)` with the scheme choosing the driver; TLS when the server offers it.
- `transaction { }`, a connection pool, rows by column name or as `@Reflect` classes.
- Redis and MongoDB get small APIs of their own (`get`/`set`/..., `find`/`insert`/...).

## Left to the builder

- Exact Redis and MongoDB method lists (the common commands; a raw `command(...)` for the rest).
- Type mapping details per database (which types come back as Int, Float, text).
- Pool behaviour details (how long to wait for a free connection, checking idle ones).

# Databases Beyond SQLite Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Nova programs talk to PostgreSQL, MySQL/MariaDB, SQL Server, Redis, MongoDB and any ODBC database with nothing extra to install (ODBC aside), through one connect call and the existing `Database` interface.

**Architecture:** Each protocol is written in the runtime crate (`runtime/src/`), on `std::net::TcpStream` plus the existing `TlsStream`, behind one Rust trait (`SqlDriver`) that a single native Nova class (`SqlConnection`) wraps. `stdlib/db.nv` adds `Db.connect`, `Db.pool`, and extension functions for transactions and typed rows on `Database`; Redis and MongoDB get their own native classes.

**Tech Stack:** Rust (no outside crates), Nova stdlib (`.nv`), Python test runner, GitHub Actions service containers.

**Spec:** `docs/superpowers/specs/2026-12-22-databases-design.md`

## Global Constraints

- No outside Rust crates; reuse `stdcrypto` (SHA-1/256, HMAC, PBKDF2, AES), `stdpk` (RSA OAEP), `stdtls::TlsStream`.
- Placeholders are `?` in Nova code for every SQL database; drivers rewrite to `$1…` (PostgreSQL) or `@p1…` (SQL Server).
- Values go in and come out as `Json`: Int, Float, String, Bool, null; dates/times as ISO-8601 text; decimals/numerics as text; binary as Base64 text.
- TLS options in URLs: `sslmode=disable|prefer|require|verify-full` (default `prefer`); SQL Server also `encrypt=` and `trustServerCertificate=true`.
- Every network call has a timeout (default 30 s, `connectTimeout=`/`timeout=` URL options, seconds).
- Errors are `Err(String)` naming the database and the server's own message; no panics on bad server data.
- Interfaces can't have companions in Nova, so the entry point is `object Db` (`Db.connect`), and typed rows are `queryAs<T>` (an overload of `query` by type parameter isn't possible).

## Review Focus

- `?` inside quoted strings, `--`/`/* */` comments and PostgreSQL `$$...$$` bodies must stay as written (Task 1 test `placeholders_skip_quotes`).
- Non-ASCII text (Arabic, emoji) must round-trip unchanged in every driver (each driver's Nova test inserts and reads `'سلام 👋'`).
- A wrong password or a closed port must return `Err` within the timeout, not hang or panic (each driver's Nova test has a bad-password case; Task 1 tests a closed port).
- SQL NULL, very large integers (PostgreSQL `numeric`, MySQL `BIGINT UNSIGNED`) and dates must map as the constraints say (each driver's type test).
- A connection the server dropped must be discarded by the pool, and the next `use` gets a fresh one (Task 1 pool test with SQLite simulates a broken connection; Task 2 kills a PostgreSQL backend with `pg_terminate_backend`).

---

## File Structure

- `runtime/src/stdsql.rs` — `SqlDriver` trait, URL parsing, placeholder rewriting, `NSqlConn` (the native class), `NDbPool`, the SQLite adapter.
- `runtime/src/stdpg.rs` — PostgreSQL protocol 3 + SCRAM-SHA-256.
- `runtime/src/stdmysql.rs` — MySQL/MariaDB protocol.
- `runtime/src/stdtds.rs` — SQL Server TDS 7.4.
- `runtime/src/stdredis.rs` — RESP2/3 client (`NRedis`).
- `runtime/src/stdmongo.rs` — BSON + OP_MSG + SCRAM (`NMongo`, `NMongoCollection`).
- `runtime/src/stdodbc.rs` — ODBC through the system driver manager, loaded at run time.
- `stdlib/db.nv` — `SqlConnection`, `SqlDatabase`, `Db`, `DbPool`, extensions, `Redis`, `Mongo`, `MongoCollection`.
- `tests/db/*.nv` + `.out` — one program per database, run when its `NOVA_TEST_<DB>` URL is set.
- `tests/db_servers.py` — starts local PostgreSQL and Redis in temp dirs when their binaries exist.
- `.github/workflows/ci.yml` — service containers on `linux-x64` for postgres, mysql, mssql, redis, mongo.

---

### Task 1: The common SQL layer

**Files:**
- Create: `runtime/src/stdsql.rs`
- Modify: `runtime/src/lib.rs`, `stdlib/db.nv`, `runtime/src/stdsqlite.rs` (implement `SqlDriver`)
- Test: `tests/run/db_common.nv` + `.out`, unit tests in `stdsql.rs`

**Interfaces:**
- Produces (Rust):
  - `pub trait SqlDriver: Send { fn execute(&mut self, sql: &str, p: &[NJson]) -> Result<i64, String>; fn query(&mut self, sql: &str, p: &[NJson]) -> Result<Vec<NJson>, String>; fn script(&mut self, sql: &str) -> Result<(), String>; fn last_insert_id(&self) -> i64; fn begin(&mut self) -> Result<(), String>; fn commit(&mut self) -> Result<(), String>; fn rollback(&mut self) -> Result<(), String>; fn alive(&mut self) -> bool; fn kind(&self) -> &'static str; }`
  - `pub struct DbUrl { pub scheme: String, pub user: String, pub password: String, pub host: String, pub port: Option<u16>, pub database: String, pub options: Vec<(String, String)> }` and `pub fn parse_db_url(url: &str) -> Result<DbUrl, String>` (percent-decoding user and password).
  - `pub fn rewrite_placeholders(sql: &str, style: Style) -> (String, usize)` with `pub enum Style { Question, Dollar, AtP }`.
  - `pub fn open_driver(url: &str) -> Result<Box<dyn SqlDriver>, String>` (registry by scheme; later tasks add arms).
  - `NSqlConn` native: `connect(url: Str) -> Result<NSqlConn, Str>`, `execute`, `query`, `queryOne`, `executeScript`, `lastInsertId`, `begin`, `commit`, `rollback`, `kind() -> Str`, `close()`.
  - `NDbPool` native: `new(url: Str, size: i64) -> Result<NDbPool, Str>`, `acquire() -> Result<NSqlConn, Str>`, `release(c: NSqlConn)`, `size()`, `idle()`.
- Produces (Nova, `stdlib/db.nv`):
  - `@native("NSqlConn") class SqlConnection` with the methods above.
  - `class SqlDatabase(private val conn: SqlConnection) : Database` (+ `begin()`, `commit()`, `rollback()`, `kind(): String`).
  - `object Db { fun connect(url: String): Result<SqlDatabase, String>; fun pool(url: String, size: Int = 10): Result<DbPool, String> }`
  - `@native("NDbPool") class DbPool { fun <R> use(block: (SqlDatabase) -> Result<R, String>): Result<R, String> }` (acquire, run, release; a connection whose `alive()` is false or whose block panicked is dropped).
  - `fun <R> SqlDatabase.transaction(block: (SqlDatabase) -> Result<R, String>): Result<R, String>` (begin; Ok → commit; Err or panic → rollback, then the Err / the panic message as Err).
  - `fun <T : Reflect> SqlDatabase.queryAs(sql: String, vararg params: Json): Result<List<T>, String>` and `queryOneAs`.

- [ ] **Step 1: Write the failing unit tests in `stdsql.rs`**

```rust
#[test] fn placeholders_skip_quotes() {
    let (s, n) = rewrite_placeholders("select '?', \"a?\", x from t where a = ? -- ?\n and b = ? /* ? */ and c = $$?$$", Style::Dollar);
    assert_eq!(s, "select '?', \"a?\", x from t where a = $1 -- ?\n and b = $2 /* ? */ and c = $$?$$");
    assert_eq!(n, 2);
    assert_eq!(rewrite_placeholders("a = ? and b = ?", Style::AtP).0, "a = @p1 and b = @p2");
}
#[test] fn urls() {
    let u = parse_db_url("postgres://ana:p%40ss@db.local:5433/shop?sslmode=require").unwrap();
    assert_eq!((u.scheme.as_str(), u.user.as_str(), u.password.as_str(), u.host.as_str(), u.port, u.database.as_str()),
               ("postgres", "ana", "p@ss", "db.local", Some(5433), "shop"));
    assert_eq!(u.options, vec![("sslmode".to_string(), "require".to_string())]);
    assert!(parse_db_url("nope").is_err());
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cd runtime && cargo test --release --lib --offline stdsql`
Expected: FAIL (module missing).

- [ ] **Step 3: Implement `stdsql.rs`, the SQLite `SqlDriver`, and the Nova side in `stdlib/db.nv`**

`open_driver("sqlite::memory:")`, `"sqlite:path"` and a plain path use SQLite. Begin/commit/rollback for SQLite run `BEGIN`/`COMMIT`/`ROLLBACK`. The pool keeps up to `size` idle connections in a `Mutex<Vec<_>>` with a `Condvar`, waits up to the connect timeout for one, and calls `alive()` before handing an idle one out. `SqlDatabase.transaction` catches panics with the existing catch-panic machinery used by `assertFails`.

- [ ] **Step 4: Write `tests/run/db_common.nv` (SQLite in memory) and its `.out`**

It checks, printing one line each:
- `Db.connect("sqlite::memory:")` works and `kind()` is `sqlite`;
- `transaction { }` commits on Ok (row count 1) and rolls back on Err and on `panic("x")` (row count stays 1, the Err text is printed);
- `queryAs<Item>` returns `[Item(id=1, name=a)]` for a `@derive(Json) data class Item(val id: Int, val name: String)`;
- a pool of 2 used from 8 `spawn`ed threads inserts 8 rows;
- `Db.connect("postgres://x@127.0.0.1:1/none?connectTimeout=2")` returns Err within 3 s (prints `closed port refused: true`);
- `Db.connect("oracle://x")` returns an Err naming the supported schemes.

- [ ] **Step 5: Run the tests and make sure they pass**

Run: `cd runtime && cargo test --release --lib --offline stdsql && cd .. && python3 tests/run_tests.py db_common`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add runtime/src/stdsql.rs runtime/src/lib.rs runtime/src/stdsqlite.rs stdlib/db.nv tests/run/db_common.*
git commit -m "std.db: Db.connect, connection pool, transactions, queryAs, placeholder rewriting"
```

---

### Task 2: PostgreSQL (and the database test harness)

**Files:**
- Create: `runtime/src/stdpg.rs`, `tests/db/postgres.nv` + `.out`, `tests/db_servers.py`
- Modify: `runtime/src/stdsql.rs` (scheme arms `postgres`, `postgresql`), `tests/run_tests.py`, `.github/workflows/ci.yml`, `runtime/src/fuzz.rs`

**Interfaces:**
- Consumes: `SqlDriver`, `DbUrl`, `rewrite_placeholders(.., Style::Dollar)` (Task 1).
- Produces: `pub fn connect_pg(u: &DbUrl) -> Result<Box<dyn SqlDriver>, String>`; `pub fn scram_client_proof(password: &str, salt: &[u8], iterations: u32, auth_message: &[u8]) -> (Vec<u8>, Vec<u8>)` (proof, server signature) in `stdsql.rs` for reuse by MongoDB; `tests/db_servers.py` exports `start() -> dict[str, str]` of `NOVA_TEST_*` URLs and `stop()`.

- [ ] **Step 1: Write the failing unit tests**

```rust
#[test] fn scram_rfc7677() {
    // RFC 7677 section 3: user "user", password "pencil"
    let salt = base64("W22ZaJ0SNY7soEsUEjb6gQ==");
    let auth = b"n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
    let (proof, sig) = scram_client_proof("pencil", &salt, 4096, auth);
    assert_eq!(b64(&proof), "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=");
    assert_eq!(b64(&sig), "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=");
}
#[test] fn pg_md5_password() {
    // md5(md5(password + user) + salt), as libpq computes it
    assert_eq!(pg_md5("secret", "ana", &[1, 2, 3, 4]), "md58f8b530763ed9afcdb2cb65189075c56");
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cd runtime && cargo test --release --lib --offline stdpg`
Expected: FAIL.

- [ ] **Step 3: Implement `stdpg.rs`**

StartupMessage (protocol 196608) after an optional SSLRequest (80877103) per `sslmode`; auth codes 0, 3 (cleartext), 5 (MD5), 10/11/12 (SASL SCRAM-SHA-256, `n,,` without channel binding); ParameterStatus/BackendKeyData/ReadyForQuery. Parameters use the extended protocol (Parse/Bind/Describe/Execute/Sync) with all parameters as text (`Json` rendered: strings as is, numbers, `true`/`false`, null as NULL) and type OID 0. Rows come back in text format and are converted by column type OID: int2/4/8 → Int, float4/8 → Float, bool → Bool, numeric and int8 beyond i64 → text, date/timestamp/timestamptz → ISO text, bytea (`\x…`) → Base64, json/jsonb → parsed `Json`, everything else → text. `execute` returns the count from CommandComplete; `last_insert_id` returns 0 (use `RETURNING`). ErrorResponse fields S, C, M make the message (`postgres: <M> (<C>)`). `script` uses the simple Query protocol. `alive()` sends Sync and waits for ReadyForQuery.

- [ ] **Step 4: Write `tests/db_servers.py`, hook a `db` group into `tests/run_tests.py`, and write `tests/db/postgres.nv`**

`db_servers.py` runs `initdb` (trust off, `--auth=scram-sha-256`, password `nova`) and `pg_ctl start -o "-p <free port> -k <tmp>"` when `/usr/lib/postgresql/*/bin/postgres` or `postgres` on PATH exists, and `redis-server --port <free> --requirepass nova --save ""` when `redis-server` exists. run_tests runs each `tests/db/<name>.nv` only when `NOVA_TEST_<NAME>` is set (from the environment or `db_servers.start()`), printing `skip  db/<name> (no server)` otherwise. `postgres.nv` reads its URL from `Os.env("NOVA_TEST_POSTGRES")` and prints, one per line:
- create a table with int, bigint, numeric(30,0), float8, bool, text, timestamptz, bytea, jsonb, a nullable column;
- insert with `?` params (including `'سلام 👋'` and `12345678901234567890123`) and read it back;
- a `transaction` that rolls back;
- `queryAs<Row>`;
- `execute` row counts for update/delete;
- a syntax error gives `Err` starting `postgres:`;
- a wrong password gives `Err` mentioning the password;
- a pool of 3 survives `select pg_terminate_backend(pid)` on one of its connections (next `use` works).

- [ ] **Step 5: Add a fuzz test and the CI service**

`fuzz_postgres`: feed mutated server byte streams (a recorded startup + query exchange) to the message parser; it must not panic. In `ci.yml`, on `linux-x64` only: a `postgres:16` service with `POSTGRES_PASSWORD: nova`, port 5432, and `NOVA_TEST_POSTGRES: postgres://postgres:nova@localhost:5432/postgres` in the test step's env.

- [ ] **Step 6: Run and check**

Run: `cd runtime && cargo test --release --lib --offline stdpg fuzz_postgres && cd .. && python3 tests/run_tests.py db/postgres`
Expected: PASS locally against the temp server.

- [ ] **Step 7: Commit**

```bash
git add runtime/src/stdpg.rs runtime/src/stdsql.rs runtime/src/fuzz.rs tests/db tests/db_servers.py tests/run_tests.py .github/workflows/ci.yml
git commit -m "std.db: PostgreSQL driver of Nova's own (SCRAM, TLS, extended protocol); database test harness"
```

---

### Task 3: MySQL and MariaDB

**Files:**
- Create: `runtime/src/stdmysql.rs`, `tests/db/mysql.nv` + `.out`
- Modify: `runtime/src/stdsql.rs` (arms `mysql`, `mariadb`), `runtime/src/fuzz.rs`, `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: Task 1 types; `crate::stdpk::RsaPub` OAEP (SHA-1) encrypt for the RSA path.
- Produces: `pub fn connect_mysql(u: &DbUrl) -> Result<Box<dyn SqlDriver>, String>`; `pub fn native_password(pw: &str, scramble: &[u8]) -> Vec<u8>`; `pub fn caching_sha2(pw: &str, scramble: &[u8]) -> Vec<u8>`.

- [ ] **Step 1: Write the failing unit tests**

```rust
#[test] fn mysql_scrambles() {
    let s = b"\x3d\x4c\x4c\x30\x7a\x4e\x2c\x1c\x23\x4b\x58\x3e\x0f\x27\x6b\x3a\x52\x1d\x6b\x6b";
    // SHA1(pw) XOR SHA1(scramble + SHA1(SHA1(pw))), and the SHA-256 form of caching_sha2_password
    assert_eq!(hex(&native_password("secret", s)), "c2ee8cea1448fe8a357accacda59a0468800af23");
    assert_eq!(hex(&caching_sha2("secret", s)), "1a456e10ae05a26190d21f01ec111e488003b72a8ed4eda03e9d1ba45620973d");
}
```

- [ ] **Step 2: Run to see it fail**

Run: `cd runtime && cargo test --release --lib --offline stdmysql`
Expected: FAIL.

- [ ] **Step 3: Implement `stdmysql.rs`**

Handshake v10; SSLRequest when the server has CLIENT_SSL and `sslmode` isn't `disable`; HandshakeResponse41 with CLIENT_PROTOCOL_41, SECURE_CONNECTION, PLUGIN_AUTH, CONNECT_WITH_DB, MULTI_RESULTS, utf8mb4 (collation 255) and `SET NAMES utf8mb4`; AuthSwitchRequest; `caching_sha2_password` fast path (0x03), full path: over TLS send the password plus NUL, otherwise request the public key (0x02) and send RSA-OAEP(password XOR scramble). Parameters via COM_STMT_PREPARE/EXECUTE (binary protocol; strings as MYSQL_TYPE_STRING, ints as LONGLONG, floats as DOUBLE, bools as TINY, null bitmap); rows decoded from the binary row format by column type (DECIMAL and BIGINT UNSIGNED above i64 → text, DATE/DATETIME/TIMESTAMP → ISO text, BLOB with the binary charset → Base64). Statements are closed after use. `last_insert_id` from the OK packet. `script` via COM_QUERY with multi-statements. ERR packets → `mysql: <message> (<code>)`.

- [ ] **Step 4: Write `tests/db/mysql.nv`**

Same checks as the PostgreSQL program, with MySQL types (INT, BIGINT UNSIGNED, DECIMAL(30,0), DOUBLE, BOOL, TEXT, DATETIME, BLOB, JSON), `lastInsertId()` after an AUTO_INCREMENT insert, and a wrong password.

- [ ] **Step 5: Fuzz test and CI services**

`fuzz_mysql` over a recorded handshake and result set. CI services on `linux-x64`: `mysql:8.4` (`MYSQL_ROOT_PASSWORD: nova`, port 3306) with `NOVA_TEST_MYSQL: mysql://root:nova@127.0.0.1:3306/mysql`, and `mariadb:11` (port 3307) with `NOVA_TEST_MARIADB` running the same checks (`tests/db/mariadb.nv` is a copy of `mysql.nv` that reads `NOVA_TEST_MARIADB`).

- [ ] **Step 6: Run and check, then commit**

Run: `cd runtime && cargo test --release --lib --offline stdmysql fuzz_mysql`
Expected: PASS locally; the Nova program passes in CI.

```bash
git add runtime/src/stdmysql.rs runtime/src/stdsql.rs runtime/src/fuzz.rs tests/db/mysql.* tests/db/mariadb.* .github/workflows/ci.yml
git commit -m "std.db: MySQL and MariaDB driver of Nova's own"
```

---

### Task 4: SQL Server

**Files:**
- Create: `runtime/src/stdtds.rs`, `tests/db/sqlserver.nv` + `.out`
- Modify: `runtime/src/stdsql.rs` (arms `sqlserver`, `mssql`), `runtime/src/fuzz.rs`, `.github/workflows/ci.yml`, `runtime/src/stdtls.rs` (a TLS engine over a caller-supplied byte transport, if `TlsStream` can't run over TDS packets as is)

**Interfaces:**
- Consumes: Task 1 types, `rewrite_placeholders(.., Style::AtP)`.
- Produces: `pub fn connect_tds(u: &DbUrl) -> Result<Box<dyn SqlDriver>, String>`; `pub fn tds_password(pw: &str) -> Vec<u8>` (UTF-16LE, each byte nibble-swapped and XOR 0xA5).

- [ ] **Step 1: Write the failing unit test**

```rust
#[test] fn tds_password_scramble() {
    assert_eq!(tds_password("ab"), vec![0xb3, 0xa5, 0x83, 0xa5]);   // 'a'=0x61 -> swap 0x16 ^ 0xA5 = 0xB3; 0x00 -> 0xA5; 'b' -> 0x26 ^ 0xA5
}
```

- [ ] **Step 2: Run to see it fail**

Run: `cd runtime && cargo test --release --lib --offline stdtds`
Expected: FAIL.

- [ ] **Step 3: Implement `stdtds.rs`**

PRELOGIN (version, ENCRYPTION per `encrypt=` (default: on if the server supports it), INSTOPT, THREADID, MARS off); the TLS handshake inside PRELOGIN packets (type 0x12), then TLS directly over TCP only for the LOGIN7 packet when encryption is off-but-supported (ENCRYPT_OFF), or for everything when on; `trustServerCertificate=true` maps to the insecure client option. LOGIN7 (TDS 7.4, UTF-16 fields, database, app name `nova`). Queries without parameters use SQL batch (0x01); with parameters, RPC `sp_executesql` (proc id 10) with an NVARCHAR statement, an NVARCHAR parameter declaration (`@p1 nvarchar(max), @p2 bigint, …` chosen from each Json value's type) and the values. Token stream: COLMETADATA, ROW, NBCROW, DONE/DONEPROC/DONEINPROC (row counts), ERROR/INFO, ENVCHANGE, LOGINACK, RETURNSTATUS, ORDER. Types: INTN/BIT/FLTN/MONEY, DECIMALN/NUMERICN → text, NVARCHAR/VARCHAR (with collation, UTF-16 or code page 1252 → UTF-8), PLP (max types), DATE/TIME/DATETIME2/DATETIMEOFFSET/DATETIME → ISO text, UNIQUEIDENTIFIER → text, VARBINARY → Base64. Begin/commit/rollback: `BEGIN TRANSACTION` / `COMMIT` / `ROLLBACK` batches. `last_insert_id` via `SELECT SCOPE_IDENTITY()`.

- [ ] **Step 4: Write `tests/db/sqlserver.nv`**

Same checks as PostgreSQL with SQL Server types (INT, BIGINT, DECIMAL(30,0), FLOAT, BIT, NVARCHAR(MAX), DATETIME2, VARBINARY(MAX), UNIQUEIDENTIFIER), the Unicode text, an IDENTITY column with `lastInsertId()`, and a wrong password.

- [ ] **Step 5: Fuzz test and CI service**

`fuzz_tds` over a recorded login and result set. CI: `mcr.microsoft.com/mssql/server:2022-latest` (`ACCEPT_EULA: Y`, `MSSQL_SA_PASSWORD: Nova-Test-1`, port 1433), `NOVA_TEST_SQLSERVER: sqlserver://sa:Nova-Test-1@localhost:1433/master?trustServerCertificate=true`, with a wait loop until it accepts connections.

- [ ] **Step 6: Run and check, then commit**

Run: `cd runtime && cargo test --release --lib --offline stdtds fuzz_tds`
Expected: PASS locally; the Nova program passes in CI.

```bash
git add runtime/src/stdtds.rs runtime/src/stdsql.rs runtime/src/stdtls.rs runtime/src/fuzz.rs tests/db/sqlserver.* .github/workflows/ci.yml
git commit -m "std.db: SQL Server driver of Nova's own (TDS 7.4, TLS inside TDS)"
```

---

### Task 5: Redis

**Files:**
- Create: `runtime/src/stdredis.rs`, `tests/db/redis.nv` + `.out`
- Modify: `stdlib/db.nv`, `runtime/src/lib.rs`, `runtime/src/fuzz.rs`, `.github/workflows/ci.yml`

**Interfaces:**
- Produces (Nova): `@native("NRedis") class Redis` with `get(key): Result<String?, String>`, `set(key, value, ttl: Duration? = null): Result<Unit, String>`, `delete(vararg keys: String): Result<Int, String>`, `exists(key): Result<Bool, String>`, `increment(key, by: Int = 1): Result<Int, String>`, `expire(key, ttl: Duration): Result<Bool, String>`, `hashGet(key, field)`, `hashSet(key, field, value)`, `hashGetAll(key): Result<Map<String, String>, String>`, `listPush(key, value)`, `listPop(key): Result<String?, String>`, `publish(channel, message): Result<Int, String>`, `command(args: List<String>): Result<Json, String>`, `close()`, and `companion { fun connect(url: String): Result<Redis, String> }` (`redis://[user:pass@]host:port/db`, `rediss://` for TLS).

- [ ] **Step 1: Write the failing RESP unit test** — `resp_parse` decodes `*3\r\n$3\r\nfoo\r\n:42\r\n_\r\n` to `["foo", 42, null]` as Json, and an `-ERR x` reply to `Err("redis: ERR x")`.
- [ ] **Step 2: Run to see it fail** — `cargo test --release --lib --offline stdredis` fails.
- [ ] **Step 3: Implement `stdredis.rs`** — RESP2 replies (+ RESP3 types `_`, `#`, `,`, `%`, `~` when the server sends them), `AUTH` (user/password), `SELECT db`, one connection guarded by a Mutex so a `Redis` value can be shared between threads.
- [ ] **Step 4: Write `tests/db/redis.nv`** — set/get with a TTL that expires (sleep 1.2 s), increment, hashes, lists, the Unicode value, `command(listOf("PING"))` → `"PONG"`, a wrong password Err.
- [ ] **Step 5: Fuzz test and CI** — `fuzz_redis` on reply streams; CI service `redis:7` with `NOVA_TEST_REDIS: redis://localhost:6379/0`; locally `db_servers.py` starts `redis-server` with `requirepass nova`.
- [ ] **Step 6: Run, check and commit** — `cargo test --release --lib --offline stdredis fuzz_redis && python3 tests/run_tests.py db/redis` pass.

```bash
git add runtime/src/stdredis.rs runtime/src/lib.rs runtime/src/fuzz.rs stdlib/db.nv tests/db/redis.* .github/workflows/ci.yml
git commit -m "std.db: Redis client"
```

---

### Task 6: MongoDB

**Files:**
- Create: `runtime/src/stdmongo.rs`, `tests/db/mongo.nv` + `.out`
- Modify: `stdlib/db.nv`, `runtime/src/lib.rs`, `runtime/src/fuzz.rs`, `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: `scram_client_proof` (Task 2).
- Produces: `pub fn json_to_bson(j: &NJson) -> Vec<u8>`, `pub fn bson_to_json(b: &[u8]) -> Result<NJson, String>`; Nova: `@native("NMongo") class Mongo { fun collection(db: String, name: String): MongoCollection; fun command(db: String, cmd: Json): Result<Json, String>; fun close(); companion { fun connect(url: String): Result<Mongo, String> } }` (`mongodb://user:pass@host:port/?authSource=admin&tls=true`), and `@native("NMongoCollection") class MongoCollection { fun insertOne(doc: Json): Result<Json, String>; fun insertMany(docs: List<Json>): Result<Int, String>; fun find(filter: Json, limit: Int = 0): Result<List<Json>, String>; fun findOne(filter: Json): Result<Json?, String>; fun updateOne(filter: Json, update: Json): Result<Int, String>; fun updateMany(...); fun deleteOne(filter: Json): Result<Int, String>; fun deleteMany(...); fun count(filter: Json): Result<Int, String> }`.

- [ ] **Step 1: Write the failing BSON unit test** — `{"a": 1, "b": [true, null], "c": {"d": "سلام"}, "e": 2.5}` → BSON → JSON gives back the same value, and a 2^40 integer survives as int64; ObjectId (`{"$oid": "..."}`) and dates (`{"$date": "..."}`) round-trip in extended-JSON form.
- [ ] **Step 2: Run to see it fail** — `cargo test --release --lib --offline stdmongo` fails.
- [ ] **Step 3: Implement `stdmongo.rs`** — OP_MSG (opcode 2013) with a kind-0 body and `$db`; `hello` on connect; SCRAM-SHA-256 via `saslStart`/`saslContinue` against `authSource` (default `admin`); `find` follows `cursor.id` with `getMore` until 0; errors from `ok: 0` → `mongo: <errmsg> (<code>)`; `insertOne` adds an `_id` ObjectId when missing and returns it.
- [ ] **Step 4: Write `tests/db/mongo.nv`** — insert, find with a filter and limit, update, delete, count, the Unicode value, a wrong password Err.
- [ ] **Step 5: Fuzz test and CI** — `fuzz_bson` on mutated documents; CI service `mongo:7` (`MONGO_INITDB_ROOT_USERNAME: nova`, `..._PASSWORD: nova`), `NOVA_TEST_MONGO: mongodb://nova:nova@localhost:27017/?authSource=admin`.
- [ ] **Step 6: Run, check and commit**

```bash
git add runtime/src/stdmongo.rs runtime/src/lib.rs runtime/src/fuzz.rs stdlib/db.nv tests/db/mongo.* .github/workflows/ci.yml
git commit -m "std.db: MongoDB client (BSON, OP_MSG, SCRAM)"
```

---

### Task 7: ODBC

**Files:**
- Create: `runtime/src/stdodbc.rs`, `tests/db/odbc.nv` + `.out`
- Modify: `runtime/src/stdsql.rs` (arm `odbc`), `.github/workflows/ci.yml`

**Interfaces:**
- Produces: `pub fn connect_odbc(conn_str: &str) -> Result<Box<dyn SqlDriver>, String>`; URL form `odbc:<connection string>` (e.g. `odbc:Driver={SQLite3};Database=:memory:` or `odbc:DSN=mydb;UID=u;PWD=p`).

- [ ] **Step 1: Write `tests/db/odbc.nv`** — runs when `NOVA_TEST_ODBC` is set; creates a table, inserts with `?` params, reads back, transaction rollback, Unicode text.
- [ ] **Step 2: Implement `stdodbc.rs`** — load `libodbc.so.2`/`libodbc.so` (Linux), `libiodbc.2.dylib`/`libodbc.2.dylib` (macOS), `odbc32.dll` (Windows) at run time like the OpenSSL loader in `stdtls.rs`; the W (UTF-16) functions: `SQLAllocHandle`, `SQLSetEnvAttr` (ODBC 3), `SQLDriverConnectW`, `SQLPrepareW`, `SQLBindParameter` (Json → SQL_C_WCHAR/SQL_C_SBIGINT/SQL_C_DOUBLE/SQL_C_BIT/NULL), `SQLExecute`, `SQLNumResultCols`, `SQLDescribeColW`, `SQLFetch`, `SQLGetData` (as SQL_C_WCHAR text, then by column type to Int/Float/Bool), `SQLRowCount`, `SQLEndTran` with autocommit off for transactions, `SQLGetDiagRecW` for errors (`odbc: <state> <message>`). No ODBC library → `Err("ODBC isn't installed (unixODBC on Linux, iODBC on macOS)")`.
- [ ] **Step 3: CI** — on `linux-x64`: `sudo apt-get install -y unixodbc odbcinst libsqliteodbc` and `NOVA_TEST_ODBC: odbc:Driver=SQLite3;Database=/tmp/nova-odbc.db`.
- [ ] **Step 4: Run and check** — `python3 tests/run_tests.py db/odbc` passes where the packages exist (CI).
- [ ] **Step 5: Commit**

```bash
git add runtime/src/stdodbc.rs runtime/src/stdsql.rs tests/db/odbc.* .github/workflows/ci.yml
git commit -m "std.db: ODBC for every other database"
```

---

### Task 8: Docs, release notes and the whole suite

**Files:**
- Modify: `README.md` (a Databases section: the connect URLs per database, transactions, pools, `queryAs`, Redis, MongoDB, ODBC, type mapping table, the limits), `CHANGELOG.md` (an "Unreleased" section), `docs/security-review.md` (the new protocol parsers, SCRAM, TLS options), `tools/gen_site.py` only if the API reference needs the new classes listed.

- [ ] **Step 1: Write the docs** — every code sample in the README section runs as written against SQLite or reads its URL from an environment variable.
- [ ] **Step 2: Run everything**

Run: `cd runtime && cargo test --release --lib --offline && cd .. && python3 tests/run_tests.py`
Expected: all pass locally (db/postgres and db/redis included; others skip).

- [ ] **Step 3: Push and check CI** — all jobs green, with `db/postgres`, `db/mysql`, `db/mariadb`, `db/sqlserver`, `db/redis`, `db/mongo` and `db/odbc` reported `ok` on `linux-x64`.
- [ ] **Step 4: Commit**

```bash
git add README.md CHANGELOG.md docs/security-review.md tools/gen_site.py
git commit -m "Docs: databases"
```

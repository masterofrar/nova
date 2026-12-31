package nova.app

import android.content.Context
import android.database.DatabaseUtils
import android.database.sqlite.SQLiteDatabase
import android.os.Build
import java.io.File
import java.security.KeyStore
import java.util.TimeZone
import kotlin.concurrent.thread
import nova._2nd_lib._2ndLib
import nova.androidlib.Androidlib
import nova.androidlib.NovaException
import org.json.JSONObject

/** The checks of tests/android/jvm/NovaJvmTest.java, through the generated Kotlin, and what only a phone has. */
object Checks {
    private val checks: Map<String, (Context) -> Unit> = linkedMapOf(
        check("jniStrings") {
            for (s in listOf("سلام 👋", "a\u0000b", "", "x".repeat(100_000))) same(s, Androidlib.echo(s))
            same("\uFFFD", Androidlib.echo("\uD83D"))
        },
        check("bytes") {
            val all = ByteArray(256) { it.toByte() }
            same(all.toList(), Androidlib.echoBytes(all).toList())
            same(0, Androidlib.echoBytes(ByteArray(0)).size)
        },
        check("nullable") {
            same(null, Androidlib.maybe(null))
            same("yes", Androidlib.maybe("yes"))
            same(null, Androidlib.maybeBytes(null))
            same(3, Androidlib.maybeBytes(ByteArray(3))?.size)
            for (n in listOf(null, Long.MIN_VALUE)) same(n, Androidlib.maybeInt(n))
            for (n in listOf(null, Int.MAX_VALUE)) same(n, Androidlib.maybeInt32(n))
            for (x in listOf(null, -0.25)) same(x, Androidlib.maybeFloat(x))
            for (b in listOf(null, false, true)) same(b, Androidlib.maybeBool(b))
            same(true, Androidlib.same(-7, -7.0, true))
            same(false, Androidlib.same(-7, -7.0, false))
        },
        check("resultThrows") { same("no such item 👋", errorOf { Androidlib.fail("no such item 👋") }) },
        check("panicThrows") { same("index 5 out of bounds for list of size 3", errorOf { Androidlib.crash() }) },
        check("afterPanic") { same(5L, Androidlib.add(2, 3)) },
        check("deinitErrors") {
            same("index 5 out of bounds for list of size 3", errorOf { Androidlib.crashInDeinit() })
            same("the first error", errorOf { Androidlib.failWithDeinit("the first error") })
            same(5L, Androidlib.add(2, 3))
        },
        check("tempDirBeforeInit") {
            same("call Androidlib.init(context) first", errorOf { Androidlib.tempDir() })
            same("call Androidlib.init(context) first", errorOf { Androidlib.homeDir() })
            repeat(2) {
                same("call Androidlib.init(context) first", errorOf { Androidlib.globalVal() })
                same("call Androidlib.init(context) first", errorOf { Androidlib.globalVar() })
            }
        },
        check("tempDirAfterInit") { context ->
            Androidlib.init(context)
            same(context.cacheDir.absolutePath, Androidlib.tempDir())
            same(context.filesDir.absolutePath, Androidlib.homeDir())
            same(context.cacheDir.absolutePath, Androidlib.globalVal())
            same(context.filesDir.absolutePath, Androidlib.globalVar())
        },
        check("manyThreads") {
            val failed = java.util.Collections.synchronizedList(mutableListOf<Throwable>())
            List(16) { id ->
                thread {
                    try {
                        for (i in 0 until 1000) {
                            same(id + i.toLong(), Androidlib.add(id.toLong(), i.toLong()))
                            same("t$i", Androidlib.echo("t$i"))
                            Androidlib.tempDir()
                        }
                    } catch (e: Throwable) {
                        failed += e
                    }
                }
            }.forEach { it.join() }
            failed.firstOrNull()?.let { throw it }
            same(50L, Androidlib.threads(50))       // Android stops an app whose threads end without detaching
        },
        check("secondLibrary") { same(42L, _2ndLib.`when`(_2ndLib.get_it())) },
        check("logcat") {                                          // both libraries print to it by now
            val long = "long " + "é".repeat(3000)                  // 6,005 bytes: more than one message holds
            Androidlib.say("printed by println 👋")
            Androidlib.say(long)
            Androidlib.logError("printed as an error")
            Androidlib.sayPart("printed without a newline")
            waitFor("println") { 'I' to "printed by println 👋" in logged() }
            waitFor("the error") { logged().any { it.first == 'E' && it.second.endsWith("printed as an error") } }
            waitFor("print") { 'I' to "printed without a newline" in logged() }
            waitFor("the long line") { long in logged().filter { it.first == 'I' }.joinToString("") { it.second } }
        },
        check("localZone") { same(TimeZone.getDefault().id, Androidlib.localZone()) },
        check("renamed") { same(false, NovaException::class.java.name == "nova.androidlib.NovaException") },
        check("tlsGood12") { same("TLSv1.2 sni=$SHOP alpn=$alpn", tls("good12")) },
        check("tlsGood13") {
            if (has13) same("TLSv1.3 sni=$SHOP alpn=$alpn", tls("good13"))
            else has("needs Android 10 or newer", errorOf { tls("good13") })
        },
        check("tlsServerName") {
            has("sni=a.wild.nova.test ", tls("good", "a.wild.nova.test"))
            has("sni=None ", tls("good", null))
            has("isn't a host name", errorOf { tls("good", "nova.test.") })
        },
        check("tlsUnknownCa") { has(UNKNOWN, errorOf { tls("good", roots = null) }) },
        check("tlsWrongHost") {
            for (server in listOf("good12", "good")) for (name in listOf("example.com", "nova.test", "a.b.wild.nova.test"))
                has(OTHER_NAME + name, errorOf { tls(server, name) })
            has(OTHER_NAME + HOST, errorOf { tls("other", null) })
        },
        check("tlsExpired") { has(EXPIRED, errorOf { tls("expired") }) },
        check("tlsExtraRoot") {
            has("sni=$SHOP", tls("good"))
            has(UNKNOWN, errorOf { tls("good", roots = null) })                    // it's for that call only
            has("no PEM certificate", errorOf { tls("good", roots = "not a certificate") })
        },
        check("tlsUserCa") {                                                       // added by user_ca.sh
            val store = KeyStore.getInstance("AndroidCAStore").apply { load(null, null) }
            same(true, store.aliases().toList().any { it.startsWith("user:") })
            has(UNKNOWN, errorOf { tls("public12", roots = null) })
            has(UNKNOWN, errorOf { tls("public12") })
        },
        check("tlsOnlyTheseRoots") {
            has("sni=$SHOP", tls("good", trust = "only"))
            has(UNKNOWN, errorOf { Androidlib.tls(PUBLIC, 443, null, servers.getString("ca"), "only") })
        },
        check("tlsInsecure13") { has("TLSv1.3 ", tls("expired", "example.com", null, "all")) },
        check("tlsInsecure12") { has("sslmode=verify-full", errorOf { tls("good12", roots = null, trust = "all") }) },
        check("tlsMax12") { context ->
            val ca = File(context.cacheDir, "ca.pem").apply { writeText(servers.getString("ca")) }
            same("{\"s\":\"tls TLSv1.2\"}", Androidlib.database(
                "sqlserver://sa:secret@$HOST:${port("sql")}/master?timeout=10&sslmode=verify-full&sslrootcert=${ca.path}"))
        },
        check("tlsBigBody") {
            for (server in listOf("good12", "good"))
                same(5_000_000L, Androidlib.tlsBigBody(HOST, port(server), servers.getString("ca"), 5_000_000))
        },
        check("tlsWriters") {
            val ca = servers.getString("ca")
            same("a=12000000 b=12000000", Androidlib.tlsTwoWriters(HOST, port("counts"), ca, 12_000_000))
            val said = Androidlib.tlsStalledWrite(HOST, port("stalls"), ca).split(" | ")
            has("timed out", said[0])
            has("stopped part-way", said[1])
            same("still here", said[2])
            val ms = Androidlib.tlsCloseDuringWrite(HOST, port("stalls"), ca)
            if (ms > 1000) throw AssertionError("closing took $ms ms")
        },
        check("tlsPeerCloses") {
            for (server in listOf("closes", "cuts"))
                same("${if (has13) "TLSv1.3" else "TLSv1.2"} sni=None alpn=$alpn\n0",
                    Androidlib.tlsReadAll(HOST, port(server), servers.getString("ca")))
            has("closed during the TLS handshake", errorOf { tls("drops") })
            has("didn't answer like a TLS server", errorOf { tls("plain") })
        },
        check("tlsSilentServer") {
            for (server in listOf("silent", "drips")) {
                val start = System.nanoTime()
                has("timed out", errorOf { tls(server) })
                val ms = (System.nanoTime() - start) / 1_000_000
                if (ms !in 1900..3000) throw AssertionError("$server took $ms ms")
            }
        },
        check("publicSites") {                     // with the certificates that Android has, and its own ALPN and HTTP/3
            has("HTTP/1.1 200 ", Androidlib.httpGet("https://$PUBLIC/robots.txt", 1))
            has(if (has13) "HTTP/2 200 " else "HTTP/1.1 200 ", Androidlib.httpGet("https://$PUBLIC/robots.txt", 2))
            has("HTTP/3 200 ", Androidlib.httpGet("https://$PUBLIC/robots.txt", 3))
        },
        check("networkSettings") {                 // res/xml/network_security.xml has the wrong key for this host
            for (version in 1L..3L)
                has("Pin verification failed", errorOf { Androidlib.httpGet("https://$WRONG_PIN/generate_204", version) })
        },
        check("https") {
            val web = "https://$HOST:${port("web")}/hello"
            has(UNKNOWN, errorOf { Androidlib.httpGet(web, 1) })
            has(UNKNOWN, errorOf { Androidlib.httpGet("https://$HOST:${port("webUdp")}/hello", 3) })
            Androidlib.trustForHttp(servers.getString("ca"))
            same("HTTP/1.1 200 hello 1", Androidlib.httpGet("$web?name=1", 1))
            same("HTTP/${if (has13) "2" else "1.1"} 200 hello 2", Androidlib.httpGet("$web?name=2", 2))
            has(OTHER_NAME + HOST, errorOf { Androidlib.httpGet("https://$HOST:${port("webOther")}/hello", 2) })
            has("HTTP/1.1 200 ", Androidlib.httpGet("https://$PUBLIC/robots.txt", 1))             // still trusted too
        },
        check("verifyChain") {
            same("HTTP/3 200 hello 3", Androidlib.httpGet("https://$HOST:${port("webUdp")}/hello?name=3", 3))
            has(OTHER_NAME + HOST, errorOf { Androidlib.httpGet("https://$HOST:${port("webOtherUdp")}/hello", 3) })
            has(EXPIRED, errorOf { Androidlib.httpGet("https://$HOST:${port("webExpiredUdp")}/hello", 3) })
            same("HTTP/3 200 hello ", Androidlib.httpGet("https://$HOST:${port("webChain16Udp")}/hello", 3))
            // unless it's refused by its length, this ends the app on Android 7
            has("a chain of 121 certificates", errorOf { Androidlib.httpGet("https://$HOST:${port("webChain121Udp")}/hello", 3) })
        },
        check("httpsServer") {
            val certificate = servers.getString("ca")
            same("HTTPS servers aren't supported on Android yet",
                errorOf { Androidlib.httpsServer(certificate, certificate.replace("CERTIFICATE", "PRIVATE KEY")) })
        },
        check("sqlite") { context ->
            val file = File(context.filesDir, "shop.db")
            same(context.filesDir.path, Androidlib.homeDir())
            SQLiteDatabase.deleteDatabase(file)
            val url = "sqlite:${Androidlib.homeDir()}/shop.db"
            same("{\"version\":\"3.54.0\"}", Androidlib.sql(url, "", "select sqlite_version() as version"))
            Androidlib.sql(url, "create table items (name text, price real); insert into items values ('tea 👋', 2.5)", "select 1")
            same("{\"name\":\"tea 👋\",\"price\":2.5}", Androidlib.sql(url, "", "select * from items"))
            has("no such table: orders", errorOf { Androidlib.sql(url, "", "select * from orders") })
            has("can't open database", errorOf { Androidlib.sql("sqlite:/no/such/folder/shop.db", "", "select 1") })
            same("{\"n\":1}", Androidlib.sqlPool(url))
            // the file is an ordinary one: Android's own SQLite, a second copy in this process, reads it
            SQLiteDatabase.openDatabase(file.path, null, SQLiteDatabase.OPEN_READONLY).use { db ->
                same("tea 👋", DatabaseUtils.stringForQuery(db, "select name from items", null))
            }
        },
        check("sqliteTemporaryFiles") { context ->     // 20 MB to sort: far more than SQLite's cache holds
            val file = File(context.filesDir, "big.db")
            SQLiteDatabase.deleteDatabase(file)
            val url = "sqlite:${file.path}"
            Androidlib.sql(url, """
                create table big (x text);
                insert into big with recursive n(i) as (select 1 union all select i + 1 from n where i < 100000)
                    select hex(randomblob(100)) from n""", "select 1")
            same("{\"n\":100000}", Androidlib.sql(url, "",
                "select count(*) as n from (select x, row_number() over (order by x) from big)"))
            Androidlib.sql(url, "create index by_x on big (x)", "select 1")
            val before = file.length()
            Androidlib.sql(url, "delete from big where rowid % 4 != 0; vacuum", "select 1")
            if (file.length() > before / 2) throw AssertionError("VACUUM left ${file.length()} of $before bytes")
            same("{\"n\":25000,\"ok\":\"ok\"}", Androidlib.sql(url, "",
                "select count(*) as n, (select integrity_check from pragma_integrity_check) as ok from big"))
            SQLiteDatabase.deleteDatabase(file)
        },
        check("odbc") {
            same("ODBC isn't available on Android", errorOf { Androidlib.sql("odbc:DSN=shop", "", "select 1") })
            same("ODBC isn't available on Android", errorOf { Androidlib.sqlPool("odbc:Driver={SQLite3};Database=shop.db") })
        },
        check("lookupFails") {                     // with the permission, that isn't the reason
            same(false, "INTERNET" in errorOf { Androidlib.lookup("no-such-host.invalid") }!!)
        },
    )

    /** What the app without the INTERNET permission checks: every error names it. */
    private val offline: Map<String, (Context) -> Unit> = linkedMapOf(
        check("noInternetPermission") { context ->
            Androidlib.init(context)
            has(NO_PERMISSION, errorOf { Androidlib.lookup(PUBLIC) })
            has(NO_PERMISSION, errorOf { Androidlib.sendUdp(HOST, 9) })
            for (host in listOf(PUBLIC, HOST)) for (version in listOf(1L, 3L))
                has(NO_PERMISSION, errorOf { Androidlib.httpGet("https://$host/", version) })
            for (host in listOf(PUBLIC, HOST))
                has(NO_PERMISSION, errorOf { Androidlib.database("postgres://$host/shop") })
        },
    )

    // a site with HTTP/1.1, 2 and 3 whose certificate Android 7 knows too, and one that the app has the wrong key for
    private const val PUBLIC = "www.google.com"
    private const val WRONG_PIN = "www.gstatic.com"

    // the servers of tests/android/tls_servers.py, on the machine that runs the emulator
    private const val HOST = "10.0.2.2"
    private const val SHOP = "shop.nova.test"
    private const val UNKNOWN = "the server's certificate isn't trusted: its issuer isn't known"
    private const val EXPIRED = "the server's certificate isn't trusted: it has expired"
    private const val OTHER_NAME = "the server's certificate isn't trusted: it isn't for the name "
    private const val NO_PERMISSION =
        "(add <uses-permission android:name=\"android.permission.INTERNET\"/> to AndroidManifest.xml)"

    private val servers by lazy { JSONObject(Androidlib.httpGet("http://$HOST:47100/", 1).substringAfter("200 ")) }
    private val has13 = Build.VERSION.SDK_INT >= 29           // TLS 1.3 and ALPN came with Android 10
    private val alpn = if (has13) "echo/1" else "None"

    private fun port(server: String) = servers.getLong(server)

    private fun tls(server: String, name: String? = SHOP, roots: String? = servers.getString("ca"), trust: String = "also") =
        Androidlib.tls(HOST, port(server), name, roots, trust)

    private fun check(name: String, f: (Context) -> Unit) = name to f

    private fun checks(context: Context) = if (context.packageName.endsWith(".offline")) offline else checks

    fun names(context: Context): List<String> = checks(context).keys.toList()

    fun run(name: String, context: Context) = checks(context).getValue(name)(context)

    private fun same(want: Any?, got: Any?) {
        if (want != got) throw AssertionError("wanted $want, got $got")
    }

    private fun has(part: String, text: String?) {
        if (text == null || part !in text) throw AssertionError("wanted $part in: $text")
    }

    private fun errorOf(f: () -> Unit): String? {
        try {
            f()
        } catch (e: NovaException) {
            return e.message
        }
        throw AssertionError("no exception")
    }

    private fun waitFor(what: String, ready: () -> Boolean) {
        repeat(50) {
            if (ready()) return
            Thread.sleep(200)
        }
        throw AssertionError("$what isn't in Logcat, which has:\n" + logged().joinToString("\n"))
    }

    /** This app's messages in Logcat under the tag Nova: the priority (I, E) and the text. */
    private fun logged(): List<Pair<Char, String>> {
        val line = Regex("([A-Z])/Nova *: (.*)")
        return ProcessBuilder("logcat", "-d", "-v", "tag", "Nova:V", "*:S").start().inputStream.bufferedReader()
            .readLines().mapNotNull(line::matchEntire).map { it.groupValues[1][0] to it.groupValues[2] }
    }
}

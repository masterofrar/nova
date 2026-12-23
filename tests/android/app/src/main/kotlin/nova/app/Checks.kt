package nova.app

import android.content.Context
import java.util.TimeZone
import kotlin.concurrent.thread
import nova._2nd_lib._2ndLib
import nova.androidlib.Androidlib
import nova.androidlib.NovaException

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
    )

    private fun check(name: String, f: (Context) -> Unit) = name to f

    fun names(): List<String> = checks.keys.toList()

    fun run(name: String, context: Context) = checks.getValue(name)(context)

    private fun same(want: Any?, got: Any?) {
        if (want != got) throw AssertionError("wanted $want, got $got")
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

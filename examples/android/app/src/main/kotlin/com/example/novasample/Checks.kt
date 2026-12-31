package com.example.novasample

import com.example.shop.NovaException
import com.example.shop.Shop
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/** Something to try: `run` gives a line about what it saw, or throws. It blocks, so not on the main thread. */
class Check(val name: String, val run: () -> String)

private const val PAGE = "https://example.com/"
private const val HTTP3_SITE = "www.google.com"          // old phones trust its certificate too

/** The checks, in the order in which they run. `filesDir` is the app's own folder. */
fun checks(filesDir: File): List<Check> {
    var page = "<p>There was no page to save.</p>"         // the database keeps what HTTPS fetched
    return listOf(
        Check("Calling Nova") {
            val total = Shop.total(price = 2.5, count = 12, member = true)
            same(27.0, total)
            "12 teas cost $total, says the ${Shop.target()} library"
        },
        Check("Arabic and emoji") {
            val hello = Shop.greet("سارة 🌙")
            same("أهلاً سارة 🌙 👋", hello)
            hello
        },
        Check("Errors") {
            same("index 9 out of bounds for list of size 3", errorOf { Shop.itemAt(9) })
            val error = errorOf { Shop.findPrice("cake") }
            same("there is no cake in this shop", error)
            "NovaException: $error"
        },
        Check("HTTPS") {
            page = Shop.fetchPage(PAGE, http3 = false)
            if ("<html" !in page) error("$PAGE sent something else: ${page.take(200)}")
            "$PAGE sent ${page.length} characters"
        },
        Check("HTTP/3") {
            val url = "https://$HTTP3_SITE/robots.txt"
            val rules = Shop.fetchPage(url, http3 = true)          // an error if the answer came over anything else
            if ("User-agent: *" !in rules.lines()) error("$url sent something else: ${rules.take(200)}")
            "$HTTP3_SITE answered over HTTP/3"
        },
        Check("SQLite") {
            val count = Shop.savePage(PAGE, page)
            same(page, Shop.lastPage())
            "shop.db has $count saved ${if (count == 1L) "page" else "pages"}"
        },
        Check("Threads") {
            val count = Shop.countTogether(threads = 8, times = 10_000)
            same(80_000L, count)
            "8 threads counted to $count together"
        },
        Check("Time zone") {
            val now = Date()
            val clock = Shop.clock(now.time)
            same(SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(now) + " " + TimeZone.getDefault().id, clock)
            clock
        },
        Check("Files") {
            val path = Shop.saveNote("tea", "قهوة ☕")
            same(File(filesDir, "note.txt").path, path)
            same("tea\nقهوة ☕\n", File(path).readText())      // Kotlin reads what Nova wrote,
            File(path).appendText("honey\n")                   // and the other way round
            same("tea\nقهوة ☕\nhoney\n", Shop.readNote())
            path
        },
    )
}

private fun same(want: Any?, got: Any?) {
    if (want != got) error("wanted $want, got $got")
}

private fun errorOf(call: () -> Unit): String? {
    try {
        call()
    } catch (e: NovaException) {
        return e.message
    }
    error("there was no NovaException")
}

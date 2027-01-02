package com.example.novasample

import android.app.Application
import android.content.Context
import android.util.Log
import androidx.core.content.edit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class Line(val name: String, val passed: Boolean, val text: String)

/** What the screen shows: the check that runs now, the ones that are done, and where the last run ended the app. */
data class State(val running: String? = null, val lines: List<Line> = emptyList(), val endedIn: String? = null)

/**
 * Runs the checks. There is one for the whole app (SampleApp has it), so a run goes on, and can't start twice, when
 * Android makes the screen again: because the phone was turned, or after Back, which ends the screen up to Android 11.
 */
class CheckRun(app: Application) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val checks = checks(app.filesDir)
    private val notes = app.getSharedPreferences("checks", Context.MODE_PRIVATE)
    private val current = MutableStateFlow(State())
    val state: StateFlow<State> = current
    val count = checks.size

    init {
        // A crash in native code ends the app at once, so the next start has to tell about it.
        scope.launch {
            val endedIn = withContext(Dispatchers.IO) { notes.getString("running", null) }
            if (current.value == State()) current.value = State(endedIn = endedIn)
        }
    }

    fun start() {
        if (current.value.running != null) return
        Log.i(TAG, "started")
        scope.launch {
            val lines = mutableListOf<Line>()
            for (check in checks) {
                current.value = State(check.name, lines.toList())
                lines += withContext(Dispatchers.IO) { run(check) }
            }
            withContext(Dispatchers.IO) { notes.edit(commit = true) { remove("running") } }
            current.value = State(lines = lines)
            Log.i(TAG, "${lines.count { it.passed }} of $count passed")
        }
    }

    /** Whatever happens in one check, the others still run. */
    private fun run(check: Check): Line {
        notes.edit(commit = true) { putString("running", check.name) }
        return try {
            SampleApp.startError?.let { throw it }
            val text = check.run()
            Log.i(TAG, "PASS ${check.name}: $text")
            Line(check.name, true, text)
        } catch (e: Throwable) {
            Log.e(TAG, "FAIL ${check.name}: ${e.message}", e)
            Line(check.name, false, e.message ?: e.toString())
        }
    }

    private companion object {
        const val TAG = "NovaSample"
    }
}

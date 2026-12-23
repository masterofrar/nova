package com.example.novasample

import android.os.Build
import android.os.Bundle
import android.system.Os
import android.system.OsConstants
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private val model: CheckModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_main)
        // Android 15 draws apps behind the system's bars and the camera, so the text has to keep away from them.
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.page)) { page, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            page.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsetsCompat.CONSUMED
        }
        findViewById<TextView>(R.id.phone).text = getString(
            R.string.phone, "${Build.MANUFACTURER} ${Build.MODEL}", Build.VERSION.RELEASE, "${Build.VERSION.SDK_INT}",
            Build.SUPPORTED_ABIS.first(), "${Os.sysconf(OsConstants._SC_PAGESIZE) / 1024}",
        )
        findViewById<Button>(R.id.start).setOnClickListener { model.start() }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) { model.state.collect(::show) }
        }
    }

    private fun show(state: State) {
        val passed = state.lines.count { it.passed }
        val summary = findViewById<TextView>(R.id.summary)
        summary.text = when {
            state.running != null -> getString(R.string.running, "${state.lines.size + 1}", "${model.count}", state.running)
            state.lines.isNotEmpty() -> getString(R.string.summary, "$passed", "${model.count}")
            state.endedIn != null -> getString(R.string.ended, state.endedIn)
            else -> getString(R.string.ready)
        }
        findViewById<Button>(R.id.start).isEnabled = state.running == null

        val lines = findViewById<ViewGroup>(R.id.lines)
        lines.removeAllViews()
        for (line in state.lines) {
            val view = layoutInflater.inflate(R.layout.line, lines, false)
            val name = view.findViewById<TextView>(R.id.name)
            name.text = getString(if (line.passed) R.string.passed else R.string.failed, line.name)
            name.setTextColor(getColor(if (line.passed) R.color.passed else R.color.failed))
            view.findViewById<TextView>(R.id.text).text = line.text
            lines.addView(view)
        }
    }
}

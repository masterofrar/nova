package nova.app

import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized

/** Runs each of the app's checks as a test, in their order: the library starts without `init`. */
@RunWith(Parameterized::class)
class NovaAppTest(private val name: String) {
    @Test
    fun check() = Checks.run(name, app)

    companion object {
        private val app get() = InstrumentationRegistry.getInstrumentation().targetContext

        @JvmStatic
        @Parameterized.Parameters(name = "{0}")
        fun names() = Checks.names(app)
    }
}

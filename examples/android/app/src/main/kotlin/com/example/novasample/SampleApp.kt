package com.example.novasample

import android.app.Application
import com.example.shop.Shop

/** Starts Nova once, before any screen: here, and not in an activity, which Android makes again and again. */
class SampleApp : Application() {
    val checkRun by lazy { CheckRun(this) }

    override fun onCreate() {
        super.onCreate()
        // Shop.init(this) alone is enough for an app. This one is there to show what goes wrong, also here.
        try {
            Shop.init(this)
        } catch (e: Throwable) {
            startError = e
        }
    }

    companion object {
        var startError: Throwable? = null
            private set
    }
}

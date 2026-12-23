# What the test, which is an app of its own, uses from this one: the checks, and Kotlin's library.
# Nothing here is about the Nova library: it has to survive without rules, as in anyone's app.
-keep class nova.app.Checks { public *; }
-keep class kotlin.** { *; }

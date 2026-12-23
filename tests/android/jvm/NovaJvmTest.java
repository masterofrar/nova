// Calls the Nova library built for this machine (`nova build androidlib.nv --lib --jvm`) the way
// the generated Kotlin does on Android. Prints "ok <name>" for each check. Run by tests/run_tests.py.
package nova.androidlib;

import java.io.File;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicReference;

/** Stands in for the generated Kotlin object: the same package, name and native functions. */
class Androidlib {
    static { System.loadLibrary("androidlib"); }

    native void n_init(Object context);
    native long n_add(long a, long b);
    native String n_echo(String s);
    native byte[] n_echoBytes(byte[] b);
    native String n_maybe(String s);
    native byte[] n_maybeBytes(byte[] b);
    native Long n_maybeInt(Long n);
    native Integer n_maybeInt32(Integer n);
    native Double n_maybeFloat(Double x);
    native Boolean n_maybeBool(Boolean b);
    native boolean n_same(int n, double x, boolean yes);
    native long n_fail(String msg);
    native long n_crash();
    native long n_crashInDeinit();
    native long n_failWithDeinit(String msg);
    native String n_globalVal();
    native String n_globalVar();
    native String n_tempDir();
    native String n_homeDir();
    native long n_threads(long n);
}

/** Stands in for android.content.Context. */
class StandInContext {
    public File getCacheDir() { return new File("/data/user/0/app/cache"); }
    public File getFilesDir() { return new File("/data/user/0/app/files"); }
}

public class NovaJvmTest {
    interface Check { void run() throws Exception; }

    static final Androidlib nova = new Androidlib();

    static void check(String name, Check c) {
        try {
            c.run();
            System.out.println("ok " + name);
        } catch (Throwable t) {
            System.out.println("FAIL " + name);
            t.printStackTrace(System.out);
        }
    }

    static void same(Object want, Object got) {
        if (!java.util.Objects.equals(want, got)) throw new AssertionError("wanted " + want + ", got " + got);
    }

    static String errorOf(Check c) throws Exception {
        try {
            c.run();
        } catch (RuntimeException e) {
            same(RuntimeException.class, e.getClass());
            return e.getMessage();
        }
        throw new AssertionError("no exception");
    }

    static int liveThreads() { return Thread.getAllStackTraces().size(); }

    public static void main(String[] args) {
        check("jniStrings", () -> {
            for (String s : new String[] {"سلام 👋", "a\u0000b", "", "x".repeat(100_000)}) same(s, nova.n_echo(s));
            same("\uFFFD", nova.n_echo("\uD83D"));
            same("a\uFFFDb", nova.n_echo("a\uDC4Bb"));
        });
        check("bytes", () -> {
            byte[] all = new byte[256];
            for (int i = 0; i < 256; i++) all[i] = (byte) i;
            if (!Arrays.equals(all, nova.n_echoBytes(all))) throw new AssertionError("the bytes changed");
            same(0, nova.n_echoBytes(new byte[0]).length);
        });
        check("nullable", () -> {
            same(null, nova.n_maybe(null));
            same("yes", nova.n_maybe("yes"));
            same(null, nova.n_maybeBytes(null));
            same(3, nova.n_maybeBytes(new byte[3]).length);
            same(null, nova.n_maybeInt(null));
            same(Long.MIN_VALUE, nova.n_maybeInt(Long.MIN_VALUE));
            same(null, nova.n_maybeInt32(null));
            same(Integer.MAX_VALUE, nova.n_maybeInt32(Integer.MAX_VALUE));
            same(null, nova.n_maybeFloat(null));
            same(-0.25, nova.n_maybeFloat(-0.25));
            same(null, nova.n_maybeBool(null));
            same(false, nova.n_maybeBool(false));
            same(true, nova.n_maybeBool(true));
            same(true, nova.n_same(-7, -7.0, true));
            same(false, nova.n_same(-7, -7.0, false));
        });
        check("resultThrows", () -> {
            same("no such item 👋", errorOf(() -> nova.n_fail("no such item 👋")));
            same("", errorOf(() -> nova.n_fail("")));
        });
        check("panicThrows", () -> same("index 5 out of bounds for list of size 3", errorOf(nova::n_crash)));
        check("afterPanic", () -> same(5L, nova.n_add(2, 3)));
        check("deinitErrors", () -> {
            same("index 5 out of bounds for list of size 3", errorOf(nova::n_crashInDeinit));
            same("the first error", errorOf(() -> nova.n_failWithDeinit("the first error")));
            same(5L, nova.n_add(2, 3));
        });
        check("tempDirBeforeInit", () -> {
            same("call Androidlib.init(context) first", errorOf(nova::n_tempDir));
            same("call Androidlib.init(context) first", errorOf(nova::n_homeDir));
            for (int i = 0; i < 2; i++) {
                same("call Androidlib.init(context) first", errorOf(nova::n_globalVal));
                same("call Androidlib.init(context) first", errorOf(nova::n_globalVar));
            }
        });
        check("tempDirAfterInit", () -> {
            nova.n_init(new StandInContext());
            same("/data/user/0/app/cache", nova.n_tempDir());
            same("/data/user/0/app/files", nova.n_homeDir());
            same("/data/user/0/app/cache", nova.n_globalVal());
            same("/data/user/0/app/files", nova.n_globalVar());
            nova.n_init(new StandInContext());                    // a second time changes nothing
            same("/data/user/0/app/cache", nova.n_tempDir());
        });
        check("manyThreads", () -> {
            AtomicReference<Throwable> failed = new AtomicReference<>();
            Thread[] threads = new Thread[16];
            for (int t = 0; t < threads.length; t++) {
                int id = t;
                threads[t] = new Thread(() -> {
                    try {
                        for (int i = 0; i < 1000; i++) {
                            same((long) id + i, nova.n_add(id, i));
                            same("t" + i, nova.n_echo("t" + i));
                            same("/data/user/0/app/cache", nova.n_tempDir());
                            if (i % 100 == 0) same("no", errorOf(() -> nova.n_fail("no")));
                        }
                    } catch (Throwable e) { failed.set(e); }
                });
            }
            for (Thread t : threads) t.start();
            for (Thread t : threads) t.join();
            if (failed.get() != null) throw new AssertionError(failed.get());
            int before = liveThreads();
            same(50L, nova.n_threads(50));
            for (int i = 0; i < 100 && liveThreads() > before; i++) Thread.sleep(50);      // each one detached
            if (liveThreads() > before) throw new AssertionError("Java still counts Nova's threads that ended");
        });
    }
}

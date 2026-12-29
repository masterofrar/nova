// Calls the Nova library built for this machine (`nova build androidlib.nv --lib --jvm`) the way
// the generated Kotlin does on Android. Prints "ok <name>" for each check. Run by tests/run_tests.py.
package nova.androidlib;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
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
    native String n_tls(String host, long port, String name, String roots, String trust);
    native String n_tlsReadAll(String host, long port, String roots);
    native long n_tlsBigBody(String host, long port, String roots, long size);
    native String n_tlsTwoWriters(String host, long port, String roots, long size);
    native String n_tlsStalledWrite(String host, long port, String roots);
    native long n_tlsCloseDuringWrite(String host, long port, String roots);
    native void n_trustForHttp(String roots);
    native String n_httpGet(String url, long version);
    native long n_httpsServer(String certificate, String key);
    native String n_database(String url);
    native long n_lookup(String host);
    native void n_sendUdp(String host, long port);
}

/** Stands in for android.content.Context. */
class StandInContext {
    private final String folder;
    StandInContext(String folder) { this.folder = folder; }
    public File getCacheDir() { return new File(folder, "cache"); }
    public File getFilesDir() { return new File(folder, "files"); }

    static volatile boolean internet = true;

    public int checkSelfPermission(String name) {
        return internet && name.equals("android.permission.INTERNET") ? 0 : -1;
    }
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

    static void has(String part, String text) {
        if (text == null || !text.contains(part)) throw new AssertionError("wanted " + part + " in: " + text);
    }

    static void hasNot(String part, String text) {
        if (text.contains(part)) throw new AssertionError("didn't want " + part + " in: " + text);
    }

    // the servers of tests/android/tls_servers.py, whose ports run_tests.py passes as properties
    static final String HERE = "127.0.0.1", SHOP = "shop.nova.test";
    static final String UNKNOWN = "the server's certificate isn't trusted: its issuer isn't known";
    static final String EXPIRED = "the server's certificate isn't trusted: it has expired";
    static final String OTHER_NAME = "the server's certificate isn't trusted: it isn't for the name ";
    static final String NO_PERMISSION =
        " (add <uses-permission android:name=\"android.permission.INTERNET\"/> to AndroidManifest.xml)";

    static int port(String server) { return Integer.getInteger("port." + server); }

    static String file(String name) throws Exception { return Files.readString(Path.of(System.getProperty("certificates"), name)); }

    static String tls(String server, String name, String roots, String trust) {
        return nova.n_tls(HERE, port(server), name, roots, trust);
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
            nova.n_init(new StandInContext("/data/user/0/app"));
            same("/data/user/0/app/cache", nova.n_tempDir());
            same("/data/user/0/app/files", nova.n_homeDir());
            same("/data/user/0/app/cache", nova.n_globalVal());
            same("/data/user/0/app/files", nova.n_globalVar());
            nova.n_init(new StandInContext("/data/user/0/other"));      // a second time changes nothing
            same("/data/user/0/app/cache", nova.n_tempDir());
            same("/data/user/0/app/files", nova.n_homeDir());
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
        // this machine's Java was told to trust the CA of the servers named public
        check("tlsGood12", () -> same("TLSv1.2 sni=shop.nova.test alpn=echo/1", tls("public12", SHOP, null, "also")));
        check("tlsGood13", () -> same("TLSv1.3 sni=shop.nova.test alpn=echo/1", tls("public13", SHOP, null, "also")));
        check("tlsServerName", () -> {
            String ca = file("ca.pem");
            for (String server : new String[] {"good12", "good13"}) {
                has("sni=a.wild.nova.test ", tls(server, "a.wild.nova.test", ca, "also"));
                has("sni=None ", tls(server, null, ca, "also"));                              // an address has no name
                has("sni=localhost ", nova.n_tls("localhost", port(server), null, ca, "also"));
            }
            has("a_b.nova.test", errorOf(() -> tls("good", "a_b.nova.test", ca, "also")));     // sent, but not in the certificate
            has("isn't a host name", errorOf(() -> tls("good", "nova.test.", ca, "also")));
        });
        check("tlsUnknownCa", () -> {
            for (String server : new String[] {"good12", "good13"}) has(UNKNOWN, errorOf(() -> tls(server, SHOP, null, "also")));
        });
        check("tlsWrongHost", () -> {
            String ca = file("ca.pem");
            for (String server : new String[] {"good12", "good13"}) {
                for (String name : new String[] {"example.com", "nova.test", "wild.nova.test", "a.b.wild.nova.test"})
                    has(OTHER_NAME + name, errorOf(() -> tls(server, name, ca, "also")));
            }
            has(OTHER_NAME + HERE, errorOf(() -> tls("other", null, ca, "also")));
        });
        check("tlsExpired", () -> has(EXPIRED, errorOf(() -> tls("expired", SHOP, file("ca.pem"), "also"))));
        check("tlsExtraRoot", () -> {
            String ca = file("ca.pem");
            for (int i = 0; i < 2; i++) {
                has("TLSv1.3 ", tls("good", SHOP, ca, "also"));
                has("TLSv1.3 ", tls("public13", SHOP, ca, "also"));                           // Java's own still count
                has(UNKNOWN, errorOf(() -> tls("good", SHOP, null, "also")));                 // and it's for that call only
            }
            has("no PEM certificate", errorOf(() -> tls("good", SHOP, "not a certificate", "also")));
        });
        check("tlsOnlyTheseRoots", () -> {
            String ca = file("ca.pem");
            has("TLSv1.3 ", tls("good", SHOP, ca, "only"));
            has(UNKNOWN, errorOf(() -> tls("public13", SHOP, ca, "only")));
            has("TLSv1.3 ", tls("public13", SHOP, file("system.pem"), "only"));
        });
        check("tlsInsecure13", () -> {
            has("TLSv1.3 ", tls("good13", SHOP, null, "all"));
            has("TLSv1.3 ", tls("expired", "example.com", null, "all"));
        });
        check("tlsInsecure12", () -> {
            String error = errorOf(() -> tls("good12", SHOP, null, "all"));
            has("sslmode=verify-full", error);
            has("sslrootcert=", error);
        });
        check("tlsMax12", () -> same("{\"s\":\"tls TLSv1.2\"}", nova.n_database("sqlserver://sa:secret@127.0.0.1:" + port("sql")
            + "/master?timeout=10&sslmode=verify-full&sslrootcert=" + System.getProperty("certificates") + "/ca.pem")));
        check("tlsBigBody", () -> {
            for (String server : new String[] {"good12", "good13"})
                same(5_000_000L, nova.n_tlsBigBody(HERE, port(server), file("ca.pem"), 5_000_000));
        });
        check("tlsWriters", () -> {
            String ca = file("ca.pem");
            same("a=12000000 b=12000000", nova.n_tlsTwoWriters(HERE, port("counts"), ca, 12_000_000));
            String[] said = nova.n_tlsStalledWrite(HERE, port("stalls"), ca).split(" \\| ");
            has("timed out", said[0]);
            has("stopped part-way", said[1]);
            same("still here", said[2]);
            long ms = nova.n_tlsCloseDuringWrite(HERE, port("stalls"), ca);
            if (ms > 1000) throw new AssertionError("closing took " + ms + " ms");
        });
        check("tlsPeerCloses", () -> {
            for (String server : new String[] {"closes", "cuts"})
                same("TLSv1.3 sni=None alpn=echo/1\n0", nova.n_tlsReadAll(HERE, port(server), file("ca.pem")));
            has("closed during the TLS handshake", errorOf(() -> tls("drops", SHOP, null, "also")));
            has("didn't answer like a TLS server", errorOf(() -> tls("plain", SHOP, null, "also")));
        });
        check("tlsSilentServer", () -> {
            for (String server : new String[] {"silent", "drips"}) {
                long start = System.nanoTime();
                has("timed out", errorOf(() -> tls(server, SHOP, null, "also")));
                long ms = (System.nanoTime() - start) / 1_000_000;
                if (ms < 1900 || ms > 3000) throw new AssertionError(server + " took " + ms + " ms");
            }
        });
        check("https", () -> {
            String web = "https://localhost:" + port("web");
            has(UNKNOWN, errorOf(() -> nova.n_httpGet(web + "/hello?name=1", 1)));
            has(UNKNOWN, errorOf(() -> nova.n_httpGet("https://localhost:" + port("webUdp") + "/hello", 3)));
            nova.n_trustForHttp(file("ca.pem"));
            same("HTTP/1.1 200 hello 1", nova.n_httpGet(web + "/hello?name=1", 1));
            same("HTTP/2 200 hello 2", nova.n_httpGet(web + "/hello?name=2", 2));
            has(OTHER_NAME + "localhost", errorOf(() -> nova.n_httpGet("https://localhost:" + port("webOther") + "/hello", 2)));
        });
        check("verifyChain", () -> {                   // HTTP/3: Nova's own TLS, with the certificate checked by Java
            for (String host : new String[] {"localhost", "127.0.0.1"})
                same("HTTP/3 200 hello 3", nova.n_httpGet("https://" + host + ":" + port("webUdp") + "/hello?name=3", 3));
            has(OTHER_NAME + "localhost", errorOf(() -> nova.n_httpGet("https://localhost:" + port("webOtherUdp") + "/hello", 3)));
            has(EXPIRED, errorOf(() -> nova.n_httpGet("https://localhost:" + port("webExpiredUdp") + "/hello", 3)));
            same("HTTP/3 200 hello ", nova.n_httpGet("https://localhost:" + port("webChain16Udp") + "/hello", 3));
            has("a chain of 121 certificates", errorOf(() -> nova.n_httpGet("https://localhost:" + port("webChain121Udp") + "/hello", 3)));
        });
        check("httpsServer", () -> same("HTTPS servers aren't supported on Android yet",
            errorOf(() -> nova.n_httpsServer(file("good.pem"), file("good.key")))));
        check("noInternetPermission", () -> {
            Check lookup = () -> nova.n_lookup("no-such-host.invalid"), udp = () -> nova.n_sendUdp("255.255.255.255", 9);
            hasNot(NO_PERMISSION, errorOf(lookup));
            hasNot(NO_PERMISSION, errorOf(udp));                                              // refused for another reason
            StandInContext.internet = false;
            has(NO_PERMISSION, errorOf(lookup));
            has(NO_PERMISSION, errorOf(udp));
            has(NO_PERMISSION, errorOf(() -> nova.n_httpGet("https://no-such-host.invalid/", 3)));
            has(NO_PERMISSION, errorOf(() -> nova.n_database("postgres://no-such-host.invalid/shop")));
            StandInContext.internet = true;
        });
        check("tlsManyThreads", () -> {
            String ca = file("ca.pem");
            AtomicReference<Throwable> failed = new AtomicReference<>();
            Thread[] threads = new Thread[8];
            for (int t = 0; t < threads.length; t++) {
                boolean bad = t % 2 == 1;
                threads[t] = new Thread(() -> {
                    try {
                        for (int i = 0; i < 10; i++) {
                            if (bad) has(UNKNOWN, errorOf(() -> tls("good", SHOP, null, "also")));
                            else has("TLSv1.3 ", tls("good", SHOP, ca, "also"));
                        }
                    } catch (Throwable e) { failed.set(e); }
                });
            }
            for (Thread t : threads) t.start();
            for (Thread t : threads) t.join();
            if (failed.get() != null) throw new AssertionError(failed.get());
        });
    }
}

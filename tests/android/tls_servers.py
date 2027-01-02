#!/usr/bin/env python3
"""TLS servers for the Android tests, good ones and bad ones, with certificates made on the spot.

    python tests/android/tls_servers.py

serves until it's stopped. http://127.0.0.1:47100/ (http://10.0.2.2:47100/ from the emulator) gives
the certificates to trust and each server's port as JSON. tests/run_tests.py starts them for the
test on this machine's Java; CI starts them for the app on the emulator.

Most servers say how the client connected, in a line like "TLSv1.3 sni=shop.nova.test alpn=echo/1",
and then send back what they get.
"""
import contextlib, json, os, selectors, socket, ssl, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "tests")]
import make_test_certs as certs
import tds_fake

INFO_PORT = 47100
V12, V13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3
NAMES = "DNS:shop.nova.test,DNS:*.wild.nova.test,DNS:localhost,IP:127.0.0.1,IP:10.0.2.2"


def make_certificates(d):
    certs.make_ca(d, "ca", "Nova Test CA")             # what the tests trust
    certs.make_ca(d, "system", "Nova Test System CA")  # what this machine's Java trusts from the start
    certs.make_server(d, "good", "ca", NAMES)
    certs.make_server(d, "expired", "ca", NAMES, expired=True)
    certs.make_server(d, "other", "ca", "DNS:other.nova.test", title="other.nova.test")
    certs.make_server(d, "public", "system", NAMES)
    # chains with the CA again and again: as long as Nova takes, and one that would fill the 512
    # places that Android 7 has for Java objects in native code
    good, ca = (open(os.path.join(d, name + ".pem")).read() for name in ("good", "ca"))
    for name, length in ("chain16", 16), ("chain121", 121):
        with open(os.path.join(d, name + ".pem"), "w") as f:
            f.write(good + ca * (length - 1))


def context(d, cert, lowest=V12, highest=V13):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(d, cert + ".pem"), os.path.join(d, cert + ".key"))
    ctx.minimum_version, ctx.maximum_version = lowest, highest
    ctx.set_alpn_protocols(["echo/1"])
    ctx.sni_callback = lambda sock, name, _: setattr(sock, "asked_for", name)
    return ctx


def listen(handle):
    """Runs `handle` on a thread for each connection. -> the port"""
    l = socket.create_server(("0.0.0.0", 0))

    def one(s):
        try:
            with s:
                s.settimeout(30)
                handle(s)
        except OSError:                                # the client went away, or refused the certificate
            pass

    def accept():
        while True:
            threading.Thread(target=one, args=(l.accept()[0],), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()
    return l.getsockname()[1]


def hello(t):
    t.sendall(f"{t.version()} sni={getattr(t, 'asked_for', None)} alpn={t.selected_alpn_protocol()}\n".encode())


def echo(ctx):
    def handle(s):
        with ctx.wrap_socket(s, server_side=True) as t:
            hello(t)
            while data := t.recv(65536):
                t.sendall(data)
            t.unwrap()
    return listen(handle)


def closes(ctx, politely):
    """Says one line and closes, with TLS's own goodbye or without."""
    def handle(s):
        with ctx.wrap_socket(s, server_side=True) as t:
            hello(t)
            if politely:
                t.unwrap()
    return listen(handle)


def counts(ctx):
    """Reads as many bytes as the first line says, and says how many there were of each letter."""
    def handle(s):
        with ctx.wrap_socket(s, server_side=True) as t:
            hello(t)
            lines, seen = t.makefile("rb"), {}
            left = int(lines.readline())
            while left > 0 and (data := lines.read(min(left, 65536))):
                left -= len(data)
                for letter in set(data):
                    seen[chr(letter)] = seen.get(chr(letter), 0) + data.count(letter)
            t.sendall((" ".join(f"{letter}={n}" for letter, n in sorted(seen.items())) + "\n").encode())
    return listen(handle)


def stalls(ctx):
    """Never reads; says one more line after two seconds."""
    def handle(s):
        with ctx.wrap_socket(s, server_side=True) as t:
            hello(t)
            time.sleep(2)
            t.sendall(b"still here\n")
            time.sleep(10)
    return listen(handle)


def silent(s):
    """Starts to answer the handshake, then says nothing more."""
    s.recv(65536)
    s.sendall(b"\x16\x03\x03\x00")
    s.recv(65536)


def drips(s):
    """Sends its answer a byte at a time, so slowly that it never gets there."""
    s.recv(65536)
    for byte in b"\x16\x03\x03\x10" + bytes(60):
        s.sendall(bytes([byte]))
        time.sleep(0.3)


def drops(s):
    """Closes in the middle of the handshake."""
    s.recv(65536)
    s.sendall(b"\x16\x03\x03\x00")


def plain(s):
    s.recv(65536)
    s.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")


def sql_server(d):
    """tests/tds_fake.py's SQL Server, which would speak TLS 1.3 if it were asked."""
    l = socket.create_server(("0.0.0.0", 0))
    cert = [os.path.join(d, "good" + ext) for ext in (".pem", ".key")]

    def serve():
        while True:
            tds_fake.serve(l, V12, V13, [], *cert)
    threading.Thread(target=serve, daemon=True).start()
    return l.getsockname()[1]


def udp_only(port):
    """A UDP port that leads to `port`, with nothing behind the same number in TCP: a client that
    gives up on HTTP/3 and tries TCP can't get an answer here. -> the port"""
    tcp = socket.socket()
    tcp.bind(("0.0.0.0", 0))                           # taken, but never listening
    front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    front.bind(("0.0.0.0", tcp.getsockname()[1]))
    ready = selectors.DefaultSelector()
    ready.register(front, selectors.EVENT_READ, None)
    clients = {}

    def relay():
        while True:
            for key, _ in ready.select():
                try:
                    data, client = key.fileobj.recvfrom(65536)
                    if key.fileobj is not front:
                        front.sendto(data, key.data)
                        continue
                    if client not in clients:
                        back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        back.connect(("127.0.0.1", port))
                        ready.register(back, selectors.EVENT_READ, client)
                        clients[client] = back
                    clients[client].send(data)
                except OSError:                        # one side went away
                    pass
    threading.Thread(target=relay, daemon=True).start()
    return front.getsockname()[1]


@contextlib.contextmanager
def running(d):
    """Makes the certificates in the folder `d` and starts every server. -> what the tests need to know"""
    make_certificates(d)
    file = lambda name: os.path.join(d, name)
    text = lambda name: open(file(name), encoding="ascii").read()
    good = context(d, "good")
    info = {
        "ca": text("ca.pem"), "systemCa": text("system.pem"),
        "good": echo(good), "good12": echo(context(d, "good", highest=V12)), "good13": echo(context(d, "good", lowest=V13)),
        "public12": echo(context(d, "public", highest=V12)), "public13": echo(context(d, "public", lowest=V13)),
        "expired": echo(context(d, "expired")), "other": echo(context(d, "other")),
        "closes": closes(good, True), "cuts": closes(good, False),
        "counts": counts(good), "stalls": stalls(good),
        "silent": listen(silent), "drips": listen(drips), "drops": listen(drops), "plain": listen(plain), "sql": sql_server(d),
    }
    exe = file("h3_server")
    subprocess.run([sys.executable, os.path.join(ROOT, "nova"), "build", os.path.join(HERE, "h3_server.nv"), "-o", exe],
                   check=True, stdout=subprocess.DEVNULL)
    webs = {"web": "good", "webOther": "other", "webExpired": "expired", "webChain16": "chain16", "webChain121": "chain121"}
    files = [f for cert in webs.values() for f in (file(cert + ".pem"), file(("good" if cert.startswith("chain") else cert) + ".key"))]
    web = subprocess.Popen([exe, "0.0.0.0", *files],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    for name in webs:
        info[name] = int(web.stdout.readline())
        info[name + "Udp"] = udp_only(info[name])
    try:
        yield info
    finally:
        web.communicate()                              # it ends when its stdin closes


def main():
    with tempfile.TemporaryDirectory() as d, running(d) as info:
        body = json.dumps(info).encode()
        l = socket.create_server(("0.0.0.0", INFO_PORT))
        print(f"TLS test servers are ready: http://127.0.0.1:{INFO_PORT}/", flush=True)
        while True:
            s, _ = l.accept()
            with s, contextlib.suppress(OSError):
                s.settimeout(5)
                s.recv(65536)
                s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))


if __name__ == "__main__":
    with contextlib.suppress(KeyboardInterrupt):
        main()

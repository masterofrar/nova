#!/usr/bin/env python3
"""SQL Server's TLS-inside-TDS, against a made-up server (Python's ssl module) on this machine:
PRELOGIN, the TLS handshake inside PRELOGIN packets, then LOGIN7 and a query over TLS. Run with
TLS 1.2, what SQL Server uses with TDS 7.4 (Nova asks for no more). Prints one summary line."""
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
NOVA = os.path.join(os.path.dirname(HERE), "nova")
CERT, KEY = os.path.join(HERE, "h3", "cert.pem"), os.path.join(HERE, "h3", "key.pem")


def pkt(ty, body):
    return bytes([ty, 1]) + struct.pack(">H", len(body) + 8) + b"\0\0\1\0" + body


def read_exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError
        b += c
    return b


def read_msg(s):
    out = b""
    while True:
        h = read_exact(s, 8)
        out += read_exact(s, struct.unpack(">H", h[2:4])[0] - 8)
        if h[1] & 1:
            return h[0], out


def done(n):
    return bytes([0xfd, 0x10, 0, 0xc1, 0]) + struct.pack("<Q", n)


def serve(l, lowest, highest, result, cert=CERT, key=KEY):
    """One connection on `l`, with these versions of TLS allowed."""
    try:
        s, _ = l.accept()
        s.settimeout(30)
        read_msg(s)
        s.sendall(pkt(4, bytes([0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff, 16, 0, 0, 0, 0, 0, 1])))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        ctx.minimum_version, ctx.maximum_version = lowest, highest
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = ctx.wrap_bio(inc, out, server_side=True)
        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                data = out.read()
                if data:
                    # one flight as two PRELOGIN messages: the client must not count on one per flight
                    half = len(data) // 2
                    s.sendall(pkt(0x12, data[:half]) + pkt(0x12, data[half:]) if half else pkt(0x12, data))
                ty, body = read_msg(s)
                assert ty == 0x12, f"expected a PRELOGIN packet during the handshake, got type {ty}"
                inc.write(body)
        data = out.read()
        if data:
            s.sendall(pkt(0x12, data))
        def recv_msg():
            # like SQL Server: each TLS record must hold exactly one TDS packet
            body = b""
            while True:
                try:
                    rec = tls.read(65536)
                except ssl.SSLWantReadError:
                    c = s.recv(65536)
                    if not c:
                        raise EOFError
                    inc.write(c)
                    continue
                n = struct.unpack(">H", rec[2:4])[0]
                assert len(rec) == n, f"a TLS record held {len(rec)} bytes, not one TDS packet of {n}"
                body += rec[8:]
                if rec[1] & 1:
                    return rec[0], body

        def send(b):
            tls.write(b)
            s.sendall(out.read())

        ty, login = recv_msg()
        assert ty == 0x10, f"expected LOGIN7, got type {ty}"
        send(pkt(4, bytes([0xad, 4, 0, 1, 2, 3, 4]) + done(0)))
        ty, req = recv_msg()
        assert ty == 3, f"expected an RPC request, got type {ty}"
        assert len(req) > 6000, "the request should be several packets long"
        text = f"tls {tls.version()}".encode("utf-16-le")
        rows = bytes([0x81, 1, 0, 0, 0, 0, 0, 0, 0, 0xe7, 0x40, 0x1f, 0x09, 0x04, 0xd0, 0x00, 0x34, 1]) + "s".encode("utf-16-le")
        rows += bytes([0xd1]) + struct.pack("<H", len(text)) + text + done(1)
        send(pkt(4, rows))
        result.append("served")
    except Exception as e:      # the client's output shows what went wrong
        result.append(f"server: {e!r}")


def main():
    lines = []
    for version in (ssl.TLSVersion.TLSv1_2,):
        l = socket.socket()
        l.bind(("127.0.0.1", 0))
        l.listen(1)
        result = []
        t = threading.Thread(target=serve, args=(l, version, version, result), daemon=True)
        t.start()
        url = f"sqlserver://sa:secret@127.0.0.1:{l.getsockname()[1]}/master?encrypt=true&trustServerCertificate=true&timeout=10"
        p = subprocess.run([sys.executable, NOVA, "run", os.path.join(HERE, "tds", "fake_tls.nv")], capture_output=True,
                           text=True, env=dict(os.environ, NOVA_FAKE_TDS=url), timeout=600)
        t.join(30)
        l.close()
        want = '{"s":"tls %s"}' % ("TLSv1.2" if version == ssl.TLSVersion.TLSv1_2 else "TLSv1.3")
        if p.returncode != 0 or p.stdout.strip() != want:
            print(f"FAIL with {version.name}: got {p.stdout.strip()!r}, want {want!r}\n{p.stderr[-2000:]}\n{result}")
            sys.exit(1)
        lines.append(version.name.replace("v1_", " 1."))
    print("TLS inside TDS packets, then a login and a query over " + " and ".join(lines))


if __name__ == "__main__":
    main()

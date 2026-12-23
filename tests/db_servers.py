"""Throwaway database servers for tests/db, started from binaries already on this machine.

start(names) starts the ones it can (PostgreSQL, Redis) in temporary folders on free ports and
returns {"NOVA_TEST_POSTGRES": url, ...}; stop() ends them. A database whose NOVA_TEST_* variable
is already set (CI's service containers) isn't started.
"""
import glob
import os
import shutil
import socket
import subprocess
import tempfile
import time

PASSWORD = "nova"
_procs = []      # (stop function)
_dirs = []


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def _pg_bin():
    for d in sorted(glob.glob("/usr/lib/postgresql/*/bin"), reverse=True):
        if os.path.exists(os.path.join(d, "postgres")):
            return d
    p = shutil.which("postgres")
    return os.path.dirname(p) if p else None


def _as_owner(cmd, owner):
    """Run as the `postgres` user when we're root (PostgreSQL refuses to run as root)."""
    if owner and shutil.which("runuser"):
        return ["runuser", "-u", owner, "--"] + cmd
    return cmd


def start_postgres():
    if os.name != "posix":
        return None
    bindir = _pg_bin()
    if bindir is None:
        return None
    owner = "postgres" if os.geteuid() == 0 else None
    d = tempfile.mkdtemp(prefix="nova-pg-")
    _dirs.append(d)
    data = os.path.join(d, "data")
    pw = os.path.join(d, "pw")
    with open(pw, "w") as f:
        f.write(PASSWORD + "\n")
    if owner:
        shutil.chown(d, owner)
        shutil.chown(pw, owner)
    r = subprocess.run(_as_owner([os.path.join(bindir, "initdb"), "-D", data, "-U", "nova", "--auth=scram-sha-256",
                                  f"--pwfile={pw}", "-E", "UTF8", "--locale=C"], owner),
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("  (couldn't start PostgreSQL: " + r.stderr.strip().splitlines()[-1] + ")" if r.stderr.strip() else "")
        return None
    # TLS with the test certificate, so sslmode=require can be tried
    here = os.path.dirname(os.path.abspath(__file__))
    for src, dst in ((os.path.join(here, "h3", "cert.pem"), "server.crt"), (os.path.join(here, "h3", "key.pem"), "server.key")):
        out = os.path.join(data, dst)
        shutil.copy(src, out)
        os.chmod(out, 0o600)
        if owner:
            shutil.chown(out, owner)
    with open(os.path.join(data, "postgresql.conf"), "a") as f:
        f.write("ssl = on\nmax_connections = 40\n")
    port = free_port()
    log = os.path.join(d, "log")
    if owner:
        open(log, "w").close()
        shutil.chown(log, owner)
    r = subprocess.run(_as_owner([os.path.join(bindir, "pg_ctl"), "-D", data, "-l", log, "-w", "-o",
                                  f"-p {port} -k {d} -c listen_addresses=127.0.0.1", "start"], owner),
                       capture_output=True, text=True)
    if r.returncode != 0 or not wait_port(port):
        return None
    _procs.append(lambda: subprocess.run(_as_owner([os.path.join(bindir, "pg_ctl"), "-D", data, "-m", "immediate", "stop"], owner),
                                         capture_output=True))
    return f"postgres://nova:{PASSWORD}@127.0.0.1:{port}/postgres"


def start_redis():
    exe = shutil.which("redis-server")
    if exe is None:
        return None
    d = tempfile.mkdtemp(prefix="nova-redis-")
    _dirs.append(d)
    port = free_port()
    p = subprocess.Popen([exe, "--port", str(port), "--bind", "127.0.0.1", "--requirepass", PASSWORD,
                          "--save", "", "--appendonly", "no", "--dir", d],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not wait_port(port):
        p.kill()
        return None
    _procs.append(p.kill)
    return f"redis://:{PASSWORD}@127.0.0.1:{port}/0"


STARTERS = {"POSTGRES": start_postgres, "REDIS": start_redis}


def start(names):
    """names: upper-case database names wanted, e.g. {"POSTGRES"}."""
    env = {}
    for n in sorted(names):
        if os.environ.get("NOVA_TEST_" + n) or n not in STARTERS:
            continue
        url = STARTERS[n]()
        if url:
            env["NOVA_TEST_" + n] = url
    return env


def stop():
    for f in reversed(_procs):
        try:
            f()
        except Exception:
            pass
    _procs.clear()
    for d in _dirs:
        shutil.rmtree(d, ignore_errors=True)
    _dirs.clear()

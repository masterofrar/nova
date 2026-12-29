"""SQLite for programs and libraries on Android, where apps can't load the system's copy: its source is
downloaded once from sqlite.org, checked against a fixed fingerprint, compiled with the NDK, and kept
in the cache folder (~/.cache/nova/sqlite)."""
import hashlib
import http.client
import io
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile

from . import targets as T

VERSION = "3540000"         # 3.54.0
SQLITE_URL = f"https://sqlite.org/2026/sqlite-amalgamation-{VERSION}.zip"
SQLITE_SHA3 = "7b670a62fdfbd672b75fef004cb703c8a3e87d3a5cc7d675b4a08337004a2d93"        # SHA3-256, as sqlite.org gives it
# TEMP_STORE=3: large sorts and VACUUM use memory instead of temporary files, which Android has no folder for
FLAGS = ["-O2", "-fPIC", "-DSQLITE_THREADSAFE=1", "-DSQLITE_OMIT_LOAD_EXTENSION", "-DSQLITE_TEMP_STORE=3"]
CACHE = os.path.join(os.path.abspath(os.environ.get("NOVA_BUILD_DIR") or os.path.join(os.path.expanduser("~"), ".cache", "nova")), "sqlite")
LARGEST = 20_000_000        # bytes of a download; the zip has about 3 million
PATIENCE = 300              # seconds for all of it


def zip_folder():
    """Where the download is kept, or put by hand."""
    return os.path.join(CACHE, VERSION)


def sha3(data):
    return hashlib.sha3_256(data).hexdigest()


def read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def put(data, path):
    """Write a file so that nobody ever sees a part of it, whoever else writes the same one."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(suffix=".tmp", dir=os.path.dirname(path))
    try:
        with open(fd, "wb") as f:
            f.write(data)
        for tries_left in reversed(range(50)):
            try:
                return os.replace(tmp, path)
            except PermissionError:             # Windows, while another build has the file open
                if read(path) == data:
                    return None
                if not tries_left:
                    raise
                time.sleep(0.1)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


class OnlyEncrypted(urllib.request.HTTPRedirectHandler):
    """Follows redirects, but none that leads from https to anything else."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.full_url.lower().startswith("https:") and not newurl.lower().startswith("https:"):
            raise urllib.error.URLError(f"it leads to {newurl}, which isn't encrypted")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url):
    """The bytes at url; OSError or HTTPException when that takes too long, is too much, or fails."""
    result = []

    def fetch():
        try:
            opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context()), OnlyEncrypted)
            with opener.open(url, timeout=60) as r:
                data = r.read(LARGEST + 1)
                if len(data) > LARGEST:
                    raise urllib.error.URLError(f"it is larger than {LARGEST // 1_000_000} MB, so it isn't SQLite's source")
                if r.length:                       # (read(n) says nothing about an end that came too early)
                    raise http.client.IncompleteRead(data, r.length)
                result.append(data)
        except Exception as ex:
            result.append(ex)
    # on a thread, so that a server that sends a byte now and then can't hold up the build for ever
    thread = threading.Thread(target=fetch, daemon=True)
    thread.start()
    thread.join(PATIENCE)
    if not result:
        raise urllib.error.URLError(f"it wasn't there after {PATIENCE} seconds")
    if isinstance(result[0], Exception):
        raise result[0]
    return result[0]


def source_zip():
    """The checked bytes of SQLite's source: from the cache, or downloaded."""
    path = os.path.join(zip_folder(), SQLITE_URL.rsplit("/", 1)[1])
    data = read(path)
    if data is not None and sha3(data) == SQLITE_SHA3:
        return data
    os.makedirs(zip_folder(), exist_ok=True)
    print("nova: downloading SQLite's source from sqlite.org (once)", file=sys.stderr, flush=True)
    try:
        new = download(SQLITE_URL)
    except (OSError, http.client.HTTPException) as ex:
        bad = f"{path} doesn't match its fingerprint, and " if data is not None else "a program that uses a database needs SQLite, and "
        raise T.TargetError(f"{bad}downloading it failed: {getattr(ex, 'reason', None) or ex}",
                            hint=f"try again when you're online, or download {SQLITE_URL} in another way "
                                 f"and put the zip in {zip_folder()}") from None
    if sha3(new) != SQLITE_SHA3:
        raise T.TargetError("the SQLite download doesn't match its fingerprint, so it wasn't used",
                            hint=f"something between here and {SQLITE_URL} may have changed it; try another network, "
                                 f"or download it in another way and put the zip in {zip_folder()}")
    put(new, path)
    return new


def compile_sqlite(abi, flags, env):
    """The bytes of libsqlite3.a."""
    with zipfile.ZipFile(io.BytesIO(source_zip())) as z:
        code = z.read(f"sqlite-amalgamation-{VERSION}/sqlite3.c")
    print(f"nova: compiling SQLite for {abi} (once)", file=sys.stderr, flush=True)
    clang = os.path.join(os.path.dirname(env["CC"]), "clang" + (".exe" if os.name == "nt" else ""))
    with tempfile.TemporaryDirectory() as tmp:
        c, o, a = (os.path.join(tmp, name) for name in ("sqlite3.c", "sqlite3.o", "libsqlite3.a"))
        with open(c, "wb") as f:
            f.write(code)
        # clang itself, not env["CC"]: on Windows that is a batch file, which trips over spaces in paths
        for cmd in ([clang, *flags, "-c", "-o", o, c], [env["AR"], "rcs", a, o]):
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
                problem = p.stderr[-2000:] if p.returncode != 0 else None
            except OSError as ex:
                problem = f"{cmd[0]}: {ex.strerror}"
            if problem is not None:
                raise T.TargetError(f"compiling SQLite for {abi} failed: {problem}",
                                    hint="update the Android NDK (Android Studio: SDK Manager > SDK Tools > NDK)")
        with open(a, "rb") as f:
            return f.read()


def ensure_sqlite(t, env):
    """The folder with libsqlite3.a for the Android target t; env is what targets.android_env gives."""
    abi = T.ANDROID_ABI[t.arch]
    flags = [f"--target={T.clang_target(t)}", *FLAGS]
    made_from = sha3("\n".join([SQLITE_SHA3, *flags]).encode())[:16]        # other flags or source: another folder
    folder = os.path.join(zip_folder(), abi, made_from)
    lib = os.path.join(folder, "libsqlite3.a")
    fingerprint = lib + ".sha3"
    try:
        data = read(lib)
        if data is None or read(fingerprint) != sha3(data).encode():
            data = compile_sqlite(abi, flags, env)
            put(data, lib)
            put(sha3(data).encode(), fingerprint)
    except OSError as ex:
        raise T.TargetError(f"can't keep SQLite in {zip_folder()}: {ex}") from None
    return folder

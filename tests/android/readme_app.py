#!/usr/bin/env python3
"""Follows the README's Android section like a reader, so that it is sure to work, and complete:

    python3 tests/android/readme_app.py new-folder           (then: cd new-folder && gradle assembleDebug)

It starts from a stand-in for the project that Android Studio makes, which has nothing that Nova needs.
The package, the files and their places, the lines for Gradle and the manifest, the commands and the
folders to copy all come from the README: what it leaves out is missing here too. (The other Gradle
files, and the versions of Android's plugins, are the sample app's.) A second argument is another README.
"""
import os
import re
import shlex
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SAMPLE = os.path.join(ROOT, "examples", "android")
GRADLE = "app/build.gradle.kts"
MANIFEST = "app/src/main/AndroidManifest.xml"


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def write(text, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def need(found, what):
    if not found:
        raise SystemExit(f"the README's Android section doesn't say {what}")
    return found


def new_project(app, package):
    """What Android Studio makes, as far as it matters here."""
    for name in ("settings.gradle.kts", "build.gradle.kts", "gradle.properties"):
        shutil.copy(os.path.join(SAMPLE, name), app)
    gradle = "".join(line for line in read(os.path.join(SAMPLE, GRADLE)).splitlines(True)
                     if "shop-android" not in line and "implementation(" not in line)
    write(gradle.replace("com.example.novasample", package), os.path.join(app, GRADLE))
    write("""<manifest xmlns:android="http://schemas.android.com/apk/res/android">

    <application
        android:label="My app">
        <activity
            android:name=".MainActivity"
            android:exported="true" />
    </application>
</manifest>
""", os.path.join(app, MANIFEST))
    write(f"package {package}\n\nthe activity that Android Studio made, which has to be replaced\n",
          os.path.join(app, "app/src/main/java", *package.split("."), "MainActivity.kt"))


def make(app, readme):
    """Everything but the commands. -> the commands, the files that they make, and the folders to copy"""
    os.makedirs(app)
    section = re.search(r"^### Android\n(.*?)^### ", read(readme), re.M | re.S)[1]
    blocks = re.findall(r"^```\w+\n(.*?)^```", section, re.M | re.S)
    package = need(re.search(r"Package name\W+`([\w.]+)`", section), "which package name the new project gets")[1]
    new_project(app, package)

    files = {}                                      # a block's first line says which file it is, or is for
    for block in blocks:
        head = re.match(r"(?://|<!--) (\S+?)(,[^\n]*?)?(?: -->)?\n", block)
        if head:
            files[head[1]] = block[head.end():] if head[2] else block
    folder = "app/src/main/java/" + package.replace(".", "/")
    for name in ("shop.nv", f"{folder}/ShopApp.kt", f"{folder}/MainActivity.kt"):
        text = need(files.get(name), f"what goes into {name}")
        write(text, os.path.join(app, name))
        if name.endswith(".kt"):
            need(f"package {package}\n" in text, f"in {name} that its package is {package}")

    def insert(name, after, lines):
        text = read(os.path.join(app, name))
        assert text.count(after) == 1, (name, after)
        write(text.replace(after, after + lines), os.path.join(app, name))

    lines = need(files.get(GRADLE), f"which lines {GRADLE} needs")
    for library in ("androidx.activity:activity-ktx:", "org.jetbrains.kotlinx:kotlinx-coroutines-android:"):
        need(f'implementation("{library}' in lines, f"that {GRADLE} needs {library[:-1]}")     # one can bring the other along
    insert(GRADLE, "\ndependencies {\n", lines)
    for line in need(files.get(MANIFEST), f"which lines {MANIFEST} needs").splitlines():
        if line.startswith("<uses-permission"):
            insert(MANIFEST, 'res/android">\n', line + "\n")
        elif line.strip().startswith("android:"):
            insert(MANIFEST, "    <application\n", line + "\n")
    need('android:name=".ShopApp"' in read(os.path.join(app, MANIFEST)), "that the manifest has to name ShopApp")

    commands = [line for b in blocks for line in b.splitlines() if line.startswith(("rustup ", "nova "))]
    need(len(commands) == 2, "the two commands")
    tree = need([b for b in blocks if b.startswith("shop-android/\n")], "what nova build makes")[0]
    made = ["shop-android/" + line.split()[0] for line in tree.splitlines()[1:]]
    copies = need(re.findall(r"^(shop-android/\S+) +-> +(app/\S+)$", section, re.M), "where the folders go")
    need("tea costs 2.5" in section, "what the screen shows")
    return commands, made, copies


def main():
    app = os.path.abspath(sys.argv[1])
    commands, made, copies = make(app, sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "README.md"))
    for command in commands:
        print("$ " + command, flush=True)
        words = shlex.split(command)
        if words[0] == "nova":
            words[:1] = [sys.executable, os.path.join(ROOT, "nova")]
        subprocess.run(words, cwd=app, check=True)
    for name in made:
        assert os.path.isfile(os.path.join(app, name)), name
    for source, to in copies:
        print(f"{source} -> {to}", flush=True)
        shutil.copytree(os.path.join(app, source), os.path.join(app, to), dirs_exist_ok=True)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Makes the app in the README's Android section from the code and the commands that are written there,
so that they are sure to work:

    python3 tests/android/readme_app.py new-folder           (then: cd new-folder && gradle assembleDebug)

The Gradle files are the sample app's (examples/android), without its two lines that find the library:
here it is copied into the app, as the README says.
"""
import os
import re
import shlex
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SAMPLE = os.path.join(ROOT, "examples", "android")


def read(*path):
    with open(os.path.join(*path), encoding="utf-8") as f:
        return f.read()


def write(text, *path):
    os.makedirs(os.path.dirname(os.path.join(*path)), exist_ok=True)
    with open(os.path.join(*path), "w", encoding="utf-8") as f:
        f.write(text)


def main():
    app = os.path.abspath(sys.argv[1])
    os.makedirs(app)
    section = re.search(r"^### Android\n(.*?)^### ", read(ROOT, "README.md"), re.M | re.S)[1]
    blocks = re.findall(r"^```\w+\n(.*?)^```", section, re.M | re.S)

    files = {re.match(r"// (\S+)\n", b)[1]: b for b in blocks if b.startswith("// ")}
    assert list(files) == ["shop.nv", "ShopApp.kt", "MainActivity.kt"], list(files)
    main_folder = os.path.join(app, "app", "src", "main")
    write(files.pop("shop.nv"), app, "shop.nv")
    for name, text in files.items():
        write(text, main_folder, "kotlin", "com", "example", "myapp", name)
    permission, = (b for b in blocks if b.startswith("<uses-permission"))
    write(f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android">
{permission}
<application android:name=".ShopApp" android:label="README">
<activity android:name=".MainActivity" android:exported="true" />
</application>
</manifest>
""", main_folder, "AndroidManifest.xml")
    for name in ("settings.gradle.kts", "build.gradle.kts", "gradle.properties"):
        shutil.copy(os.path.join(SAMPLE, name), app)
    gradle = "".join(line for line in read(SAMPLE, "app", "build.gradle.kts").splitlines(True) if "shop-android" not in line)
    write(gradle.replace("com.example.novasample", "com.example.myapp"), app, "app", "build.gradle.kts")

    commands = [line for b in blocks for line in b.splitlines() if line.startswith(("rustup ", "nova "))]
    assert len(commands) == 2, commands
    for command in commands:
        print("$ " + command, flush=True)
        words = shlex.split(command)
        if words[0] == "nova":
            words[:1] = [sys.executable, os.path.join(ROOT, "nova")]
        subprocess.run(words, cwd=app, check=True)
    tree, = (b for b in blocks if b.startswith("shop-android/\n"))
    for line in tree.splitlines()[1:]:
        assert os.path.isfile(os.path.join(app, "shop-android", line.split()[0])), line
    for folder in ("jniLibs", "kotlin"):
        shutil.copytree(os.path.join(app, "shop-android", folder), os.path.join(main_folder, folder), dirs_exist_ok=True)


if __name__ == "__main__":
    main()

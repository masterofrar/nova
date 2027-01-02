#!/usr/bin/env python3
"""Installs the sample app (examples/android) on the emulator that runs, presses its button as a person
would, and fails unless every line on the screen says PASS. Used by CI:

    python3 tests/android/run_sample.py nova-sample-debug.apk screens

It also turns the phone, takes the internet away and leaves the screen with Back during a run, changes the
time zone, ends the app in the middle of a run, and puts pictures of the screen in the folder. Needs ANDROID_HOME.
"""
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

APP = "com.example.novasample"
CHECKS = 9
ADB = os.path.join(os.environ["ANDROID_HOME"], "platform-tools", "adb")


def adb(*args, check=True):
    p = subprocess.run([ADB, *args], capture_output=True, timeout=300)
    if check and p.returncode != 0:
        raise SystemExit(f"adb {' '.join(args)}: {p.stdout.decode()}{p.stderr.decode()}")
    return p.stdout


def shell(command, check=True):
    return adb("shell", command, check=check).decode("utf-8", "replace").strip()


def wait_for(what, ready, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        found = ready()
        if found:
            return found
        time.sleep(0.5)
    raise SystemExit(f"{what}: not within {seconds} seconds\n{shell('logcat -d', check=False)[-20000:]}")


def on_screen(name):
    """What uiautomator says about the view with this id (its text, its bounds...), or None."""
    shell("uiautomator dump /data/local/tmp/screen.xml", check=False)
    try:
        tree = ET.fromstring(shell("cat /data/local/tmp/screen.xml", check=False))
    except ET.ParseError:                # the screen was still moving
        return None
    return next((node.attrib for node in tree.iter("node") if node.get("resource-id") == f"{APP}:id/{name}"), None)


def summary(text):
    """Waits until the line at the top of the screen has this in it."""
    def there():
        view = on_screen("summary")
        return view and text in view["text"]
    wait_for(f"'{text}' at the top of the screen", there, 60)


def runs():
    """What the app wrote to Logcat, one list of lines for each time that its checks started."""
    log = shell("logcat -d -v raw -s NovaSample:V")
    return [part.splitlines() for part in re.split(r"^started$", log, flags=re.M)[1:]]


def open_app():
    shell(f"am start -W -n {APP}/.MainActivity")


def button():
    """The command that taps the button."""
    view = wait_for("the button", lambda: on_screen("start"), 60)
    left, top, right, bottom = map(int, re.findall(r"\d+", view["bounds"]))
    return f"input tap {(left + right) // 2} {(top + bottom) // 2}"


def press():
    """Presses the button. -> how many runs there are then"""
    before = len(runs())
    shell(button())
    wait_for("the start of the checks", lambda: len(runs()) > before, 30)
    return before + 1


def finish(run, passed):
    """Waits until a run is over, prints its lines, and checks how many passed. -> its lines"""
    want = f"{passed} of {CHECKS} passed"
    wait_for("the end of the checks", lambda: runs()[run - 1][-1:] and runs()[run - 1][-1].endswith(" passed"), 180)
    lines = runs()[run - 1]
    print("\n".join(line for line in lines if line.startswith(("PASS", "FAIL")) or line.endswith(" passed")), flush=True)
    if len(runs()) != run or lines[-1] != want or sum(line.startswith("PASS") for line in lines) != passed:
        raise SystemExit(f"wanted one run with {want}")
    summary(want)
    return lines


def internet(on):
    for what in ("wifi", "data"):
        shell(f"su 0 svc {what} {'enable' if on else 'disable'}")         # Android 7 lets only root do it
    wait_for(f"internet {'on' if on else 'off'}",
             lambda: ("1 received" in shell("ping -c 1 -W 2 10.0.2.2", check=False)) == on, 60)


def turn(sideways):
    """Turns the phone, and waits until its screen has turned. (uiautomator lets it follow its sensors again.)"""
    shell(f"settings put system accelerometer_rotation 0; settings put system user_rotation {int(sideways)}")

    def turned():
        size = re.search(r"cur=(\d+)x(\d+)", shell("dumpsys window displays"))
        return size and (int(size[1]) > int(size[2])) == sideways
    wait_for("the turned screen", turned, 20)


def main():
    apk, folder = sys.argv[1:]
    os.makedirs(folder, exist_ok=True)
    version = shell("getprop ro.build.version.release")
    api = int(shell("getprop ro.build.version.sdk"))

    def picture(name):
        turn("turned" in name)
        time.sleep(2)                    # until the screen stands still
        with open(os.path.join(folder, f"android-{version}-{name}.png"), "wb") as f:
            f.write(adb("exec-out", "screencap", "-p"))

    adb("uninstall", APP, check=False)
    adb("install", apk)
    open_app()
    summary("Press the button")
    picture("start")

    print(f"Android {version}:", flush=True)
    finish(press(), CHECKS)
    picture("light")
    log = shell("logcat -d -s NovaSample Nova")          # as the sample's README says; Nova's println is there too
    if "9 of 9 passed" not in log or "saved https://example.com/" not in log:
        raise SystemExit("Logcat has something else:\n" + log)
    if api >= 29:                        # dark mode came with Android 10
        shell("cmd uimode night yes")
        summary(f"{CHECKS} of {CHECKS} passed")          # the screen was made again, and kept its results
        picture("dark")
        shell("cmd uimode night no")
    shell("wm size 720x1280; wm density 320; settings put system font_scale 1.3")
    summary(f"{CHECKS} of {CHECKS} passed")
    picture("small-phone-large-text")
    shell("wm size reset; wm density reset; settings put system font_scale 1.0")

    if api >= 29:                        # nothing sets the zone from outside on older ones
        print("After a flight:", flush=True)
        shell("cmd alarm set-timezone Asia/Tokyo")
        if not any(line.startswith("PASS Time zone") and "Asia/Tokyo" in line for line in finish(press(), CHECKS)):
            raise SystemExit("Nova should have the new time zone")
        shell("cmd alarm set-timezone Asia/Baghdad")

    print("Without internet, and turned during the run:", flush=True)
    internet(False)
    process = shell(f"pidof {APP}")
    run = press()
    turn(True)
    if runs()[-1][-1].endswith(" passed"):
        raise SystemExit("the run was over before the phone was turned")
    lines = finish(run, CHECKS - 2)
    for name, site in (("HTTPS", "https://example.com/"), ("HTTP/3", "https://www.google.com/")):
        if not any(line.startswith(f"FAIL {name}: {site}") for line in lines):
            raise SystemExit(f"{name} should fail and name {site}")
    if shell(f"pidof {APP}") != process:
        raise SystemExit("the app ended")
    picture("no-internet-turned")
    picture("no-internet")

    print("Left with Back during the run:", flush=True)
    tap = button()
    shell(tap)                           # (without internet a run takes at least eight seconds)
    wait_for("the start of the checks", lambda: len(runs()) > run, 30)
    shell("input keyevent BACK")
    open_app()
    shell(tap)                           # a run goes on, so this mustn't start another one
    if "ended during" in wait_for("the screen", lambda: on_screen("summary"), 30)["text"]:
        raise SystemExit("the app hasn't ended")
    finish(run + 1, CHECKS - 2)

    print("Ended during a run:", flush=True)
    press()
    wait_for("the third check", lambda: any(line.startswith("PASS Errors") for line in runs()[-1]), 30)
    shell(f"am force-stop {APP}")
    done = [line.split(":")[0][5:] for line in runs()[-1] if line.startswith(("PASS", "FAIL"))]
    if len(done) == CHECKS:
        raise SystemExit("the run was over before the app could be ended")
    open_app()
    ended = "The app ended during the last run, in this check: "
    summary(ended)
    check = wait_for("the screen", lambda: on_screen("summary"), 30)["text"].split(ended)[1]
    # the app notes a check just before it starts: so it's the one after the last that is done, or still that one
    if check != done[-1] and (check in done or not check):
        raise SystemExit(f"it says {check}, but these were done: {', '.join(done)}")
    print(f"it says {check}; done were {', '.join(done)}")
    internet(True)
    print("ok")


if __name__ == "__main__":
    main()

#!/bin/sh
# Adds the CA of tls_servers.py's servers named public to the emulator's certificates, as if its
# user had done so in Settings. Apps don't trust those by default, and the tests check that Nova
# doesn't either. Needs tls_servers.py running, and an emulator that allows `adb root`.
set -eu
PATH="$ANDROID_HOME/platform-tools:$PATH"
pem=$(mktemp)
curl -fsS http://127.0.0.1:47100/ | python3 -c 'import json, sys; print(json.load(sys.stdin)["systemCa"])' > "$pem"
folder=/data/misc/user/0/cacerts-added
file="$folder/$(openssl x509 -in "$pem" -noout -subject_hash_old).0"
adb root
adb wait-for-device
adb shell mkdir -p "$folder"
adb push "$pem" "$file"
adb shell "chown -R system:system $folder && chmod 755 $folder && chmod 644 $file && restorecon -R $folder && ls -lZ $folder"
adb unroot
adb wait-for-device
rm "$pem"

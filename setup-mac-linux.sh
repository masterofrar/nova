#!/bin/sh
# Nova setup for macOS and Linux, from this folder (for example an unzipped download).
# It runs install.sh with these files: Python, Rust and a C linker if missing, then Nova in
# ~/.nova with `nova` on your PATH, the VS Code extension, and a first test run.
#   sh setup-mac-linux.sh
cd "$(dirname "$0")" || exit 1
NOVA_SOURCE="$(pwd)" sh ./install.sh "$@" || { echo "Something went wrong. Copy the messages above and send them to Claude."; exit 1; }
echo
echo "=== Running hello.nv ==="
"${NOVA_HOME:-$HOME/.nova}/bin/nova" run examples/hello.nv

#!/bin/sh
# Nova setup for macOS and Linux: installs Rust if missing, checks Python, runs the examples.
# Run it from a terminal inside the nova folder:  sh setup-mac-linux.sh
cd "$(dirname "$0")"
echo "=== Nova setup ==="

if ! command -v python3 >/dev/null 2>&1; then
  if [ "$(uname)" = "Darwin" ]; then
    echo "Python 3 is missing. A window will ask to install the Command Line Tools; accept it, then run this script again."
    xcode-select --install
  else
    echo "Python 3 is missing. Install it with your package manager, e.g.: sudo apt install python3"
  fi
  exit 1
fi

if [ "$(uname)" = "Darwin" ] && ! xcode-select -p >/dev/null 2>&1; then
  echo "Rust needs Apple's Command Line Tools. Accept the window that opens, then run this script again."
  xcode-select --install
  exit 1
fi

export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v cargo >/dev/null 2>&1; then
  echo "Installing Rust..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y || { echo "Rust install failed."; exit 1; }
  . "$HOME/.cargo/env"
fi

python3 --version && cargo --version || exit 1
chmod +x nova
echo
echo "=== Running hello.nv (the first build takes about a minute) ==="
./nova run examples/hello.nv || { echo "Something went wrong. Copy the messages above and send them to Claude."; exit 1; }
echo
echo "=== Running shapes.nv ==="
./nova run examples/shapes.nv
if command -v code >/dev/null 2>&1; then
  echo
  echo "=== Installing the Nova extension for VS Code ==="
  code --install-extension editors/nova-lang-0.2.0.vsix --force
fi
echo
echo "Nova is ready. Run your own program with:  ./nova run yourfile.nv"
echo "In VS Code: File > Open Folder > choose this nova folder, then open any .nv file."

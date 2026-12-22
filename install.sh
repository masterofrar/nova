#!/bin/sh
# Nova installer for macOS and Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/masterofrar/nova/main/install.sh | sh
#
# It sets up what Nova needs (Python 3, Rust, a C linker), puts Nova in ~/.nova with a `nova`
# command on your PATH, compiles Nova's runtime once so your first build is quick, and adds the
# VS Code extension if VS Code is installed. Running it again updates Nova.
#
# Options (after `sh -s --` when piping):  --no-warmup  --no-vscode  --uninstall  --version vX.Y.Z
# Environment: NOVA_HOME (default ~/.nova), NOVA_SOURCE (a local folder or archive instead of
# downloading; used by Nova's own tests).
set -eu

REPO="masterofrar/nova"
NOVA_HOME="${NOVA_HOME:-$HOME/.nova}"
WARMUP=1
VSCODE=1
VERSION=""
UNINSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --no-warmup) WARMUP=0 ;;
    --no-vscode) VSCODE=0 ;;
    --uninstall) UNINSTALL=1 ;;
    --version) shift; VERSION="${1:-}" ;;
    -h|--help) sed -n '2,13p' "$0" 2>/dev/null || true; exit 0 ;;
    *) echo "nova install: unknown option $1" >&2; exit 2 ;;
  esac
  shift
done

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
fail() { printf 'nova install: %s\n' "$*" >&2; exit 1; }

MARK="# added by the Nova installer"
PROFILES="$HOME/.profile $HOME/.bashrc $HOME/.zshrc $HOME/.config/fish/config.fish"

if [ "$UNINSTALL" = 1 ]; then
  rm -rf "$NOVA_HOME"
  for f in $PROFILES; do
    [ -f "$f" ] || continue
    if grep -q "$MARK" "$f"; then
      grep -v "$MARK" "$f" > "$f.nova-tmp" && cat "$f.nova-tmp" > "$f" && rm -f "$f.nova-tmp"
    fi
  done
  command -v code >/dev/null 2>&1 && code --uninstall-extension nova.nova-lang >/dev/null 2>&1 || true
  say "Nova is uninstalled. (Rust and Python were left in place.)"
  exit 0
fi

OS="$(uname -s)"
say "Installing Nova into $NOVA_HOME"

# ---------------------------------------------------------------- package manager helper
SUDO=""
if [ "$(id -u)" != 0 ] && command -v sudo >/dev/null 2>&1; then SUDO="sudo"; fi
pkg_install() {   # pkg_install <apt names> <dnf names> <pacman names> <zypper names> <apk names>
  if command -v apt-get >/dev/null 2>&1; then $SUDO apt-get update -qq && $SUDO apt-get install -y $1
  elif command -v dnf >/dev/null 2>&1; then $SUDO dnf install -y $2
  elif command -v pacman >/dev/null 2>&1; then $SUDO pacman -S --noconfirm --needed $3
  elif command -v zypper >/dev/null 2>&1; then $SUDO zypper install -y $4
  elif command -v apk >/dev/null 2>&1; then $SUDO apk add $5
  else return 1
  fi
}

# ---------------------------------------------------------------- Python 3
step "Python 3"
if ! command -v python3 >/dev/null 2>&1; then
  if [ "$OS" = Darwin ]; then
    say "Python 3 comes with Apple's Command Line Tools. Accept the window that opens, then run this installer again."
    xcode-select --install 2>/dev/null || true
    exit 1
  fi
  say "Installing Python 3 with your package manager (it may ask for your password)..."
  pkg_install python3 python3 python python3 python3 || fail "please install Python 3.10 or newer, then run this again"
fi
python3 -c 'import sys; assert sys.version_info >= (3, 10)' 2>/dev/null \
  || fail "Nova needs Python 3.10 or newer (found $(python3 --version 2>&1))"
say "$(python3 --version)"

# ---------------------------------------------------------------- a C linker
step "C linker"
if [ "$OS" = Darwin ]; then
  if ! xcode-select -p >/dev/null 2>&1; then
    say "Rust needs Apple's Command Line Tools. Accept the window that opens, then run this installer again."
    xcode-select --install 2>/dev/null || true
    exit 1
  fi
  say "Command Line Tools: $(xcode-select -p)"
elif ! command -v cc >/dev/null 2>&1; then
  say "Installing a C compiler and linker (it may ask for your password)..."
  pkg_install build-essential "gcc glibc-devel" base-devel gcc build-base \
    || fail "please install gcc (or clang), then run this again"
else
  say "$(cc --version 2>&1 | head -n 1)"
fi

# ---------------------------------------------------------------- Rust
step "Rust"
CARGO_BIN="${CARGO_HOME:-$HOME/.cargo}/bin"
PATH="$CARGO_BIN:$PATH"
export PATH
if ! command -v cargo >/dev/null 2>&1; then
  say "Installing Rust with rustup..."
  command -v curl >/dev/null 2>&1 || fail "curl is needed to install Rust"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal \
    || fail "the Rust installer failed (see above)"
fi
say "$(cargo --version)"

# ---------------------------------------------------------------- Nova itself
step "Nova"
TMP="$(mktemp -d 2>/dev/null || mktemp -d -t nova)"
trap 'rm -rf "$TMP"' EXIT INT TERM
SRC=""
if [ -n "${NOVA_SOURCE:-}" ]; then
  if [ -d "$NOVA_SOURCE" ]; then
    SRC="$NOVA_SOURCE"
  else
    mkdir -p "$TMP/x" && tar -xzf "$NOVA_SOURCE" -C "$TMP/x" && SRC="$(find "$TMP/x" -maxdepth 2 -name nova -type f -path '*/nova' | head -n 1 | xargs dirname)"
  fi
else
  if [ -z "$VERSION" ]; then
    # the newest release, or the main branch while there is none
    VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null \
      | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)" || VERSION=""
  fi
  if [ -n "$VERSION" ]; then URL="https://github.com/$REPO/archive/refs/tags/$VERSION.tar.gz"
  else URL="https://github.com/$REPO/archive/refs/heads/main.tar.gz"; fi
  say "Downloading $URL"
  curl -fsSL "$URL" -o "$TMP/nova.tar.gz" || fail "the download failed"
  mkdir -p "$TMP/x" && tar -xzf "$TMP/nova.tar.gz" -C "$TMP/x"
  SRC="$(find "$TMP/x" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
fi
[ -n "$SRC" ] && [ -f "$SRC/compiler/driver.py" ] || fail "the Nova files weren't found in the download"

# replace the old copy but keep the build cache (it lives in ~/.cache/nova)
mkdir -p "$NOVA_HOME"
NEW="$NOVA_HOME/.new"
rm -rf "$NEW" && mkdir -p "$NEW"
(cd "$SRC" && tar -cf - --exclude=.git --exclude=__pycache__ --exclude='target' --exclude='site' .) | (cd "$NEW" && tar -xf -)
for item in "$NOVA_HOME"/* "$NOVA_HOME"/.[!.]*; do
  [ -e "$item" ] || continue
  case "$(basename "$item")" in .new|bin) ;; *) rm -rf "$item" ;; esac
done
(cd "$NEW" && tar -cf - .) | (cd "$NOVA_HOME" && tar -xf -)
rm -rf "$NEW"
chmod +x "$NOVA_HOME/nova"

mkdir -p "$NOVA_HOME/bin"
cat > "$NOVA_HOME/bin/nova" <<EOF
#!/bin/sh
exec python3 "$NOVA_HOME/nova" "\$@"
EOF
chmod +x "$NOVA_HOME/bin/nova"
say "$("$NOVA_HOME/bin/nova" version)"

# ---------------------------------------------------------------- PATH
step "PATH"
ADDED=0
add_line() {   # add_line <file> <line>
  [ -f "$1" ] || return 0
  grep -q "$MARK" "$1" && return 0
  printf '\n%s %s\n' "$2" "$MARK" >> "$1"
  ADDED=1
}
LINE="export PATH=\"$NOVA_HOME/bin:$CARGO_BIN:\$PATH\""
for f in "$HOME/.profile" "$HOME/.bashrc" "$HOME/.zshrc"; do add_line "$f" "$LINE"; done
[ -f "$HOME/.config/fish/config.fish" ] && add_line "$HOME/.config/fish/config.fish" "fish_add_path $NOVA_HOME/bin $CARGO_BIN"
if [ "$ADDED" = 0 ] && ! grep -qs "$MARK" "$HOME/.profile"; then
  printf '%s %s\n' "$LINE" "$MARK" >> "$HOME/.profile"
fi
say "nova is on your PATH in new terminals ($NOVA_HOME/bin)"

# ---------------------------------------------------------------- runtime warm-up
if [ "$WARMUP" = 1 ]; then
  step "Compiling Nova's runtime (once; about a minute)"
  "$NOVA_HOME/bin/nova" warmup || say "(the warm-up failed; your first build will do it instead)"
fi

# ---------------------------------------------------------------- VS Code
if [ "$VSCODE" = 1 ] && command -v code >/dev/null 2>&1; then
  step "VS Code extension"
  VSIX="$TMP/nova-lang.vsix"
  if python3 "$NOVA_HOME/tools/package_vscode.py" "$VSIX" >/dev/null 2>&1 && code --install-extension "$VSIX" --force >/dev/null 2>&1; then
    say "installed; Nova files get errors as you type, completion, formatting and F5 debugging"
  else
    say "(couldn't install it; in VS Code use Extensions > ... > Install from VSIX)"
  fi
fi

step "Done"
say "Open a new terminal, then try:"
say "  nova new hello && cd hello && nova run"

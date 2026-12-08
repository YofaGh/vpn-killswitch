#!/bin/sh
# VPN Kill Switch installer for Linux (x86-64): no root needed.
#
#   Install or update:  curl -fsSL https://github.com/YofaGh/vpn-killswitch/releases/latest/download/install.sh | sh
#   Uninstall:          curl -fsSL https://github.com/YofaGh/vpn-killswitch/releases/latest/download/install.sh | sh -s -- --uninstall
#   A given release:    ... | VKS_VERSION=v0.2.0 sh
#
# Puts the app in ~/.local/bin/vpn-killswitch (checked against its SHA-256 from the
# release) and adds it to the app menu. Settings are never touched.
set -eu

REPO="YofaGh/vpn-killswitch"
BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}"
BIN="$BIN_DIR/vpn-killswitch"
DESKTOP="$DATA_DIR/applications/vpn-killswitch.desktop"
ICON="$DATA_DIR/icons/hicolor/256x256/apps/vpn-killswitch.png"

say() { printf '%s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
    rm -f "$BIN" "$DESKTOP" "$ICON"
    say "VPN Kill Switch removed. Your settings are still in ${XDG_CONFIG_HOME:-$HOME/.config}/vpn-killswitch"
    exit 0
fi

[ "$(uname -s)" = "Linux" ] || die "this installer is for Linux; on Windows use install.ps1 or the MSI"
[ "$(uname -m)" = "x86_64" ] || die "only x86-64 builds are published; build from source for $(uname -m)"

if command -v curl >/dev/null 2>&1; then
    fetch() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
    fetch() { wget -q "$1" -O "$2"; }
else
    die "curl or wget is needed"
fi
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is needed"

if [ -n "${VKS_BASE_URL:-}" ]; then # for testing against a local copy
    BASE="$VKS_BASE_URL"
elif [ -n "${VKS_VERSION:-}" ]; then
    BASE="https://github.com/$REPO/releases/download/$VKS_VERSION"
else
    BASE="https://github.com/$REPO/releases/latest/download"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

say "Downloading VPN Kill Switch..."
fetch "$BASE/VPNKillSwitch" "$TMP/VPNKillSwitch"
fetch "$BASE/VPNKillSwitch.sha256" "$TMP/VPNKillSwitch.sha256"
fetch "$BASE/vpn-killswitch.png" "$TMP/vpn-killswitch.png"
(cd "$TMP" && sha256sum -c --quiet VPNKillSwitch.sha256) ||
    die "checksum mismatch, nothing was installed"

mkdir -p "$BIN_DIR" "$(dirname "$DESKTOP")" "$(dirname "$ICON")"
chmod 755 "$TMP/VPNKillSwitch"
# Move, don't copy: a running copy keeps its old file and the new one takes the name.
mv -f "$TMP/VPNKillSwitch" "$BIN"
mv -f "$TMP/vpn-killswitch.png" "$ICON"
cat > "$DESKTOP" <<EOF
[Desktop Entry]
Type=Application
Name=VPN Kill Switch
Comment=Closes chosen programs when the VPN drops
Exec=$BIN
Icon=vpn-killswitch
Categories=Network;Utility;
Terminal=false
EOF
command -v update-desktop-database >/dev/null 2>&1 &&
    update-desktop-database "$(dirname "$DESKTOP")" >/dev/null 2>&1 || true

say "Installed to $BIN"
say "Start it from your app menu: VPN Kill Switch."
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) say "Note: $BIN_DIR is not on your PATH, so typing vpn-killswitch in a terminal won't find it." ;;
esac
if command -v ldconfig >/dev/null 2>&1 && ! ldconfig -p | grep -q libxkbcommon-x11; then
    say "Note: libxkbcommon-x11 seems to be missing; install it (e.g. sudo apt install libxkbcommon-x11-0) if the window doesn't open."
fi

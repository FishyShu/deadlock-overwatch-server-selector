#!/usr/bin/env bash
# Installs svtoggle on Linux. Asks for the root password once (pkexec), for the system part only.
#   user part : ~/.local/bin/svtoggle{,-gui}, a menu entry and icon
#   root part : /usr/local/bin/svtoggle-nft (firewall helper), a polkit action that lets the active desktop
#               user run it with no password (like the Windows scheduled task), and svtoggle-restore.service
#               which reloads the blocks at boot.
# Re-run after every update.   --uninstall: remove everything, including all svtoggle blocks.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH" # rustup installs here, often not on PATH
repo=$(cd "$(dirname "$0")/.." && pwd)
self="$repo/scripts/install-linux.sh"
bin=~/.local/bin
app=~/.local/share/applications/svtoggle.desktop
icon=~/.local/share/icons/hicolor/256x256/apps/svtoggle.png
policy=/usr/share/polkit-1/actions/io.github.fishyshu.svtoggle.policy
unit=/etc/systemd/system/svtoggle-restore.service

root_install() { # runs as root via pkexec; $1 = built helper
    install -o root -g root -m 755 "$1" /usr/local/bin/svtoggle-nft
    cat > "$policy" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="io.github.fishyshu.svtoggle.nft">
    <description>Block or allow game server regions (svtoggle)</description>
    <message>svtoggle wants to change its firewall rules</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>yes</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/local/bin/svtoggle-nft</annotate>
  </action>
</policyconfig>
EOF
    cat > "$unit" <<'EOF'
[Unit]
Description=svtoggle: reload blocked game server regions
Wants=network-pre.target
Before=network-pre.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/svtoggle-nft restore

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable svtoggle-restore.service
    /usr/local/bin/svtoggle-nft restore # loads existing blocks (or an empty table) now
}

root_uninstall() {
    nft delete table ip svtoggle 2>/dev/null || true
    systemctl disable svtoggle-restore.service 2>/dev/null || true
    rm -f "$unit" "$policy" /usr/local/bin/svtoggle-nft
    rm -rf /var/lib/svtoggle
    systemctl daemon-reload
}

case "${1:-}" in
    --root-install) root_install "$2"; exit ;;
    --root-uninstall) root_uninstall; exit ;;
    --uninstall)
        pkexec bash "$self" --root-uninstall
        rm -f "$bin/svtoggle" "$bin/svtoggle-gui" "$app" "$icon"
        echo "svtoggle removed (blocks deleted; settings kept in ~/.config/svtoggle)"
        exit ;;
esac

echo "Revert: bash \"$self\" --uninstall"
cd "$repo"
cargo build --release
mkdir -p "$bin" "$(dirname "$app")" "$(dirname "$icon")"
install -m 755 target/release/svtoggle target/release/svtoggle-gui "$bin/"
tmp=$(mktemp -d)
cargo run -q --release -p svtoggle --example export_icon -- "$tmp"
# raw RGBA -> PNG with the Python stdlib (no ImageMagick needed)
python3 -I - "$tmp/icon-256.rgba" "$icon" <<'EOF'
import sys, zlib, struct
raw = open(sys.argv[1], 'rb').read(); n = 256
rows = b''.join(b'\0' + raw[y*n*4:(y+1)*n*4] for y in range(n))
chunk = lambda t, d: struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d))
open(sys.argv[2], 'wb').write(b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', n, n, 8, 6, 0, 0, 0))
                              + chunk(b'IDAT', zlib.compress(rows)) + chunk(b'IEND', b''))
EOF
rm -rf "$tmp"
cat > "$app" <<EOF
[Desktop Entry]
Type=Application
Name=svtoggle
GenericName=Game server region blocker
Comment=Block Overwatch and Deadlock server regions
Exec=$bin/svtoggle-gui
Icon=svtoggle
Categories=Game;Network;
EOF
pkexec bash "$self" --root-install "$repo/target/release/svtoggle-nft"
echo "svtoggle installed: run it from the app menu or $bin/svtoggle-gui"

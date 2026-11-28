#!/bin/sh
# Copyright 2026 Petri Koistinen
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Install the RefineID desktop GUI outside of .deb packaging: binary,
# freedesktop launcher, icon, and the browser setup that makes Firefox and
# Chromium offer the card for every user without touching either browser:
# a Firefox enterprise policy naming the PKCS#11 module, and a desktop
# autostart entry that gives each signed-in user's NSS database the module.
# Where CDE is installed, the GUI also gets a CDE action, icons and an
# Application Manager entry.
#
# Usage:
#   script/install-desktop.sh [--prefix /usr/local] [--openbox-menu]
#
# --openbox-menu also adds a "RefineID" item under Applications/Accessories
# in Openbox. Openbox ships a fully static example menu, so this creates a
# user-level override at ~/.config/openbox/menu.xml (package files are left
# untouched) and reconfigures a running Openbox when DISPLAY is set.
#
# Environment:
#   BIN      path to the built GUI binary (default: target/release/refineid-gui)
#   DESTDIR  staging root, empty for a live install

set -eu

cd "$(dirname "$0")/.."

PREFIX="/usr/local"
OPENBOX_MENU=0

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift 2 ;;
        --openbox-menu) OPENBOX_MENU=1; shift ;;
        *) echo "usage: $0 [--prefix DIR] [--openbox-menu]" >&2; exit 2 ;;
    esac
done

BIN="${BIN:-target/release/refineid-gui}"
DESTDIR="${DESTDIR:-}"

if [ ! -x "$BIN" ]; then
    echo "error: GUI binary not found or not executable: $BIN" >&2
    echo "build it first: cargo build --release -p refineid-gui" >&2
    exit 1
fi

install -d \
    "$DESTDIR$PREFIX/bin" \
    "$DESTDIR$PREFIX/share/applications" \
    "$DESTDIR$PREFIX/share/icons/hicolor/scalable/apps"

install -m 755 "$BIN" "$DESTDIR$PREFIX/bin/refineid-gui"
install -m 644 packaging/refineid.desktop \
    "$DESTDIR$PREFIX/share/applications/refineid.desktop"
install -m 644 crates/refineid-gui/assets/app-icon.svg \
    "$DESTDIR$PREFIX/share/icons/hicolor/scalable/apps/refineid.svg"
# Menus that do not rasterise SVG take the sizes the icon theme names.
if command -v rsvg-convert >/dev/null 2>&1; then
    for size in 16 22 24 32 48 64 128 256; do
        sized="$DESTDIR$PREFIX/share/icons/hicolor/${size}x${size}/apps"
        install -d "$sized"
        rsvg-convert -w "$size" -h "$size" -o "$sized/refineid.png" \
            crates/refineid-gui/assets/app-icon.svg
    done
fi

# CDE reads no freedesktop launchers. Where CDE is installed, the action,
# its icons and an Application Manager entry in the System group go to the
# local configuration tree, which dtappgather collects at the next login.
if [ -d /usr/dt ] || [ -d /usr/local/dt ]; then
    CDE_CONF="$DESTDIR/etc/dt/appconfig"
    install -d "$CDE_CONF/types/C" "$CDE_CONF/icons/C" \
        "$CDE_CONF/appmanager/C/System"
    sed "s|@EXEC@|$PREFIX/bin/refineid-gui|" packaging/cde/refineid.dt \
        > "$CDE_CONF/types/C/refineid.dt"
    chmod 644 "$CDE_CONF/types/C/refineid.dt"
    install -m 644 packaging/cde/RefineID.l.pm packaging/cde/RefineID.m.pm \
        packaging/cde/RefineID.t.pm "$CDE_CONF/icons/C"
    # An executable file named after the action is its icon in the group.
    install -m 755 /dev/null "$CDE_CONF/appmanager/C/System/RefineID"
    # CDE runs no freedesktop autostart entries; its Xsession sources the
    # executable scripts in Xsession.d at every login.
    CDE_SESSION="$DESTDIR/etc/dt/config/Xsession.d"
    install -d "$CDE_SESSION"
    printf '%s >/dev/null 2>&1 || true\n' \
        "$PREFIX/libexec/refineid/refineid-browser-token" \
        > "$CDE_SESSION/0100.refineid"
    chmod 755 "$CDE_SESSION/0100.refineid"
fi

# Browsers. Firefox reads a system policy, so every profile of every user
# loads the module; the policy goes where this Firefox looks for it.
# Chromium reads the user's NSS database only, so an autostart entry
# gives it the module at each desktop login.
MODULE="$PREFIX/lib/refineid/librefineid_pkcs11.so"
if [ -d "$DESTDIR$PREFIX/lib/firefox" ]; then
    POLICY_DIR="$DESTDIR$PREFIX/lib/firefox/distribution"
else
    POLICY_DIR="$DESTDIR/etc/firefox/policies"
fi
if [ -d "$DESTDIR$PREFIX/etc/xdg" ]; then
    AUTOSTART_DIR="$DESTDIR$PREFIX/etc/xdg/autostart"
else
    AUTOSTART_DIR="$DESTDIR/etc/xdg/autostart"
fi
install -d "$POLICY_DIR" "$DESTDIR$PREFIX/libexec/refineid" "$AUTOSTART_DIR"
write_firefox_policy() {
    policy_file="$1"
    module_path="$2"
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$policy_file" "$module_path" <<'PY'
import json, os, pathlib, sys, tempfile
path = pathlib.Path(sys.argv[1])
module = sys.argv[2]
data = {}
if path.exists():
    raw = path.read_text(encoding="utf-8")
    if raw.strip():
        loaded = json.loads(raw)
        if not isinstance(loaded, dict):
            sys.exit(f"{path}: expected top-level JSON object")
        data = loaded
policies = data.setdefault("policies", {})
if not isinstance(policies, dict):
    sys.exit(f"{path}: expected 'policies' to be a JSON object")
sec = policies.setdefault("SecurityDevices", {})
if not isinstance(sec, dict):
    sys.exit(f"{path}: expected 'SecurityDevices' to be a JSON object")
if isinstance(sec.get("Add"), dict):
    sec["Add"]["RefineID"] = module
else:
    sec["RefineID"] = module
exts = policies.setdefault("ExtensionSettings", {})
if not isinstance(exts, dict):
    sys.exit(f"{path}: expected 'ExtensionSettings' to be a JSON object")
exts.setdefault("{e68418bc-f2b0-4459-a9ea-3e72b6751b07}", {
    "installation_mode": "normal_installed",
    "install_url": "https://addons.mozilla.org/firefox/downloads/latest/web-eid-webextension/latest.xpi",
})
fd, tmp_name = tempfile.mkstemp(prefix=".policies.", dir=str(path.parent))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(data, indent=2) + "\n")
    os.chmod(tmp_name, 0o644)
    os.replace(tmp_name, path)
except Exception:
    try:
        os.unlink(tmp_name)
    except OSError:
        pass
    raise
PY
    else
        if [ -s "$policy_file" ]; then
            echo "install-desktop.sh: $policy_file already exists and python3 is unavailable to merge it safely" >&2
            exit 1
        fi
        case "$module_path" in
            *\"*|*\\*)
                echo "install-desktop.sh: unsupported characters in module path: $module_path" >&2
                exit 1
                ;;
        esac
        tmp_policy="${policy_file}.tmp.$$"
        cat > "$tmp_policy" <<EOF
{
  "policies": {
    "SecurityDevices": {
      "RefineID": "$module_path"
    },
    "ExtensionSettings": {
      "{e68418bc-f2b0-4459-a9ea-3e72b6751b07}": {
        "installation_mode": "normal_installed",
        "install_url": "https://addons.mozilla.org/firefox/downloads/latest/web-eid-webextension/latest.xpi"
      }
    }
  }
}
EOF
        chmod 644 "$tmp_policy"
        mv -f "$tmp_policy" "$policy_file"
    fi
}
write_firefox_policy "$POLICY_DIR/policies.json" "$MODULE"
# Native messaging host (`eu.webeid`) for the official Web eID browser extension.
# Installed as a symlink so `refineid-gui` detects `argv[0] == refineid-webeid`
# directly without spawning `/bin/sh`.
WEBEID_LINK="$DESTDIR$PREFIX/libexec/refineid/refineid-webeid"
ln -sfn "$PREFIX/bin/refineid-gui" "$WEBEID_LINK"
WEBEID_INSTALLED_PATH="$PREFIX/libexec/refineid/refineid-webeid"
case "$WEBEID_INSTALLED_PATH" in
    *\"*|*\\*)
        echo "install-desktop.sh: unsupported characters in host path: $WEBEID_INSTALLED_PATH" >&2
        exit 1
        ;;
esac
write_mozilla_nmh() {
    install -d "$1"
    tmp_nmh="$1/.eu.webeid.json.tmp.$$"
    cat > "$tmp_nmh" <<EOF
{
  "name": "eu.webeid",
  "description": "RefineID Web eID native application",
  "path": "$WEBEID_INSTALLED_PATH",
  "type": "stdio",
  "allowed_extensions": [ "{e68418bc-f2b0-4459-a9ea-3e72b6751b07}" ]
}
EOF
    chmod 644 "$tmp_nmh"
    mv -f "$tmp_nmh" "$1/eu.webeid.json"
}
write_chromium_nmh() {
    install -d "$1"
    tmp_nmh="$1/.eu.webeid.json.tmp.$$"
    cat > "$tmp_nmh" <<EOF
{
  "name": "eu.webeid",
  "description": "RefineID Web eID native application",
  "path": "$WEBEID_INSTALLED_PATH",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://gnmckgbandlkacikdndelhfghdejfido/",
    "chrome-extension://ncibgoaomkmdpilpocfeponihegamlic/"
  ]
}
EOF
    chmod 644 "$tmp_nmh"
    mv -f "$tmp_nmh" "$1/eu.webeid.json"
}
OS_NAME="$(uname -s)"
if [ "$OS_NAME" = "Linux" ]; then
    write_mozilla_nmh "$DESTDIR/usr/lib/mozilla/native-messaging-hosts"
    if [ -d "$DESTDIR/usr/lib64/mozilla" ] || { [ -z "$DESTDIR" ] && [ -d /usr/lib64/mozilla ]; }; then
        write_mozilla_nmh "$DESTDIR/usr/lib64/mozilla/native-messaging-hosts"
    fi
    write_chromium_nmh "$DESTDIR/etc/chromium/native-messaging-hosts"
    write_chromium_nmh "$DESTDIR/etc/opt/chrome/native-messaging-hosts"
else
    write_mozilla_nmh "$DESTDIR$PREFIX/lib/mozilla/native-messaging-hosts"
    write_chromium_nmh "$DESTDIR$PREFIX/etc/chromium/native-messaging-hosts"
fi
# OpenBSD confines both browsers with unveil(2); the module in the main
# process reads and locks the phone pairings under the user's
# configuration directory. Each browser spells that directory its own way.
unveil_pairings() {
    if [ -f "$1" ] && ! grep -qxF "$2" "$1"; then
        printf '%s\n' "$2" >> "$1"
    fi
}
unveil_pairings "$DESTDIR/etc/firefox/unveil.main" '$XDG_CONFIG_HOME/refineid rwc'
unveil_pairings "$DESTDIR/etc/chromium/unveil.main" '~/.config/refineid rwc'
sed "s|@MODULE@|$MODULE|" packaging/refineid-browser-token \
    > "$DESTDIR$PREFIX/libexec/refineid/refineid-browser-token"
chmod 755 "$DESTDIR$PREFIX/libexec/refineid/refineid-browser-token"
sed "s|@EXEC@|$PREFIX/libexec/refineid/refineid-browser-token|" \
    packaging/refineid-browser-token.desktop \
    > "$AUTOSTART_DIR/refineid-browser-token.desktop"

# Slint's font stack (fontique) finds no system fonts on NetBSD, so the GUI
# aborts in font fallback unless told where a default font lives. When the
# NetBSD base fonts are present, wrap the launch command accordingly; the
# variables are ignored anywhere else, and a missing file is skipped, so
# this is a no-op on systems with working font discovery.
GUI_EXEC="$DESTDIR$PREFIX/bin/refineid-gui"
if [ -f /usr/X11R7/lib/X11/fonts/TTF/LiberationSans-Regular.ttf ]; then
    GUI_EXEC="env SLINT_DEFAULT_FONT=/usr/X11R7/lib/X11/fonts/TTF/LiberationSans-Regular.ttf SLINT_FONT_PATH=/usr/X11R7/lib/X11/fonts/TTF $GUI_EXEC"
    if [ -z "$DESTDIR" ]; then
        sed "s|^Exec=.*|Exec=$GUI_EXEC|" \
            "$DESTDIR$PREFIX/share/applications/refineid.desktop" \
            > "$DESTDIR$PREFIX/share/applications/refineid.desktop.new" \
            && mv "$DESTDIR$PREFIX/share/applications/refineid.desktop.new" \
                   "$DESTDIR$PREFIX/share/applications/refineid.desktop"
    fi
fi

if [ -z "$DESTDIR" ]; then
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q "$PREFIX/share/applications" || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -q -t -f "$PREFIX/share/icons/hicolor" || true
    fi

    # Refresh running XFCE panels so in-memory menu caches pick up changes immediately.
    seen_uids=""
    for session_pid in $(pgrep -x xfce4-session 2>/dev/null || true); do
        case "$session_pid" in ""|*[!0-9]*) continue ;; esac
        [ -d "/proc/$session_pid" ] || continue
        [ -r "/proc/$session_pid/environ" ] || continue

        uid=$(stat -c '%u' "/proc/$session_pid" 2>/dev/null || stat -f '%u' "/proc/$session_pid" 2>/dev/null || true)
        case "$uid" in ""|*[!0-9]*) continue ;; esac
        [ "$uid" -ge 1000 ] || continue

        case "$seen_uids" in *" $uid "*) continue ;; esac

        user=$(id -nu "$uid" 2>/dev/null || true)
        case "$user" in
            *[!a-zA-Z0-9_.-]*) continue ;;
            [a-zA-Z]*) ;;
            *) continue ;;
        esac

        display=$(tr '\0' '\n' < "/proc/$session_pid/environ" 2>/dev/null | grep '^DISPLAY=' | head -n 1 | cut -d= -f2- || true)
        [ -n "$display" ] || continue
        [ "$(printf '%s\n' "$display" | wc -l)" -eq 1 ] || continue
        case "$display" in *[!0-9.:]*) continue ;; esac
        printf '%s\n' "$display" | grep -Eq '^:[0-9]+(\.[0-9]+)?$' || continue

        bus="/run/user/$uid/bus"
        [ -S "$bus" ] || [ -e "$bus" ] || continue

        # Verify the PID was not recycled between stat and environ read
        current_uid=$(stat -c '%u' "/proc/$session_pid" 2>/dev/null || stat -f '%u' "/proc/$session_pid" 2>/dev/null || true)
        [ "$current_uid" = "$uid" ] || continue

        seen_uids="$seen_uids $uid "

        cmd='pkill -u "$1" -x xfce4-panel 2>/dev/null || true; sleep 1; nohup xfce4-panel >/dev/null 2>&1 &'
        if [ "$(id -u)" -eq 0 ]; then
            if command -v runuser >/dev/null 2>&1; then
                runuser -u "$user" -- env DISPLAY="$display" DBUS_SESSION_BUS_ADDRESS="unix:path=$bus" \
                    sh -c "$cmd" _ "$user" 2>/dev/null || true
            else
                su - "$user" -c "DISPLAY='$display' DBUS_SESSION_BUS_ADDRESS='unix:path=$bus' pkill -u '$user' -x xfce4-panel 2>/dev/null || true; sleep 1; nohup xfce4-panel >/dev/null 2>&1 &" 2>/dev/null || true
            fi
        elif [ "$uid" -eq "$(id -u)" ]; then
            DISPLAY="$display" DBUS_SESSION_BUS_ADDRESS="unix:path=$bus" \
                sh -c "$cmd" _ "$user" 2>/dev/null || true
        fi
    done
fi

if [ "$OPENBOX_MENU" -eq 1 ]; then
    MENU_HOME="${HOME:-/root}/.config/openbox/menu.xml"
    if [ ! -f "$MENU_HOME" ]; then
        SRC=""
        for d in "$PREFIX/etc/xdg/openbox" /usr/pkg/etc/xdg/openbox \
                 /etc/xdg/openbox /usr/local/etc/xdg/openbox; do
            if [ -f "$d/menu.xml" ]; then SRC="$d/menu.xml"; break; fi
        done
        if [ -z "$SRC" ]; then
            echo "error: no system openbox menu.xml found" >&2
            exit 1
        fi
        install -d "$(dirname "$MENU_HOME")"
        cp "$SRC" "$MENU_HOME"
    fi
    if grep -q 'label="RefineID"' "$MENU_HOME"; then
        sed "/label=\"RefineID\"/,/<\/item>/ s|<command>.*</command>|<command>$GUI_EXEC</command>|" \
            "$MENU_HOME" > "$MENU_HOME.new" \
            && mv "$MENU_HOME.new" "$MENU_HOME"
        echo "menu: RefineID command refreshed in $MENU_HOME"
    else
        awk '/^<\/menu>$/ && !done {
                 print "  <item label=\"RefineID\">"
                 print "    <action name=\"Execute\">"
                 print "      <command>'"$GUI_EXEC"'</command>"
                 print "      <startupnotify>"
                 print "        <enabled>yes</enabled>"
                 print "      </startupnotify>"
                 print "    </action>"
                 print "  </item>"
                 done=1
             } {print}' "$MENU_HOME" > "$MENU_HOME.new" \
            && mv "$MENU_HOME.new" "$MENU_HOME"
        echo "menu: RefineID added under Accessories in $MENU_HOME"
    fi
    if [ -n "${DISPLAY:-}" ] && command -v openbox >/dev/null 2>&1; then
        openbox --reconfigure 2>/dev/null || true
    else
        echo "menu: set DISPLAY and run 'openbox --reconfigure' to reload"
    fi
fi

echo "installed refineid-gui to $DESTDIR$PREFIX/bin/refineid-gui"

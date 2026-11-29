# Installing RefineID on FreeBSD

This is the from-source installation. The `refineid` package
([packages.md](packages.md)) installs the same files and enables pcscd
in `/etc/rc.conf`; after installing it, run `service pcscd restart` and
`service devd restart` once as root, or reboot. Section 3 applies to it
as well.

Verified on FreeBSD 15.1-RELEASE amd64 with an ACS ACR39U USB reader and
an xfce desktop. Everything below runs as root unless the prompt says
otherwise.

## 1. Packages

```sh
pkg install pcsc-lite libccid pcsc-tools \
    avahi-app nss_mdns \
    rust git pkgconf cmake ninja evdev-proto \
    p11-kit nss firefox chromium
```

For a desktop: `pkg install xfce xorg lightdm lightdm-gtk-greeter dbus
xdg-desktop-portal-gtk` and the `drm-*-kmod` package for the GPU; enable `dbus` and `lightdm` in
`/etc/rc.conf`, set `greeter-session=lightdm-gtk-greeter` and
`user-session=xfce` under `[Seat:*]` in `/usr/local/etc/lightdm/lightdm.conf`,
and add the user to the `video` group. Without `xdg-desktop-portal-gtk`
the desktop portal has no file chooser and the GUI's file dialogs do not
open.

For KDE Plasma 6 or GNOME 47, install `plasma6-plasma` or `gnome` with
`gnome-terminal`, mount `procfs` and `fdescfs` in `/etc/fstab`
(`proc /proc procfs rw 0 0` and `fdesc /dev/fd fdescfs rw 0 0`), and leave
`user-session` unset in `lightdm.conf` so the greeter offers the session.

## 2. Smart-card daemon

```sh
sysrc pcscd_enable=YES
sysrc pcscd_flags="--disable-polkit"
service pcscd start
```

With polkit enabled, a client outside a logind seat gets "Service not
available"; FreeBSD has no logind, so polkit is disabled.

The generic CCID driver, libccid, serves the ACS ACR39U as it serves other
CCID readers; the ACS driver is not needed for it.

`pcsc_scan -r` lists the reader. If `service pcscd restart` answers
"already running?" after a crash, stop it, remove `/var/run/pcscd.pid`,
and start it again.

### A reader that does not appear

`pcscd` serves the reader table, so a stopped daemon makes `pcsc_scan
-r` print no readers even though the reader works. `service pcscd
status` shows whether it runs.

`usbconfig` needs root on FreeBSD; as a normal user it answers "No
device match or lack of permissions" for every device, which says
nothing about the reader. Run it as root, or skip it.

There is no `/dev/ccid*` node. libccid drives the reader as a `ugen`
device through libusb, so the absence of a CCID device node is expected
and is not evidence that the reader is missing.

## 3. Name resolution and mDNS

The phone's RAPP service is found over DNS-SD:

```sh
sysrc avahi_daemon_enable=YES
service avahi-daemon start
```

and in `/etc/nsswitch.conf`: `hosts: files mdns dns`. A phone advertises
`_refineid-stream._tcp` only while its remote access is on;
`avahi-browse -t -r _refineid-stream._tcp` shows it.

RefineID sends its own mDNS query and does not depend on Avahi for the
phone. A wireless network delivers multicast to a phone unreliably, so
the query also goes directly to the addresses the phone last answered
from, kept beside the pairing record in `~/.config/refineid/rapp-pairs`.

If local unbound forwards to a router that drops DNSSEC data, every
lookup answers SERVFAIL and pkg cannot resolve its mirrors; a file
`/var/unbound/conf.d/no-dnssec.conf` with `module-config: "iterator"`
and `service local_unbound restart` fixes it.

### Bluetooth

Without a shared network RefineID reaches the phone over Bluetooth Low
Energy ([ble-transport-plan.md](ble-transport-plan.md)). RefineID uses
the first USB adapter, `ubt0hci`. Install the adapter's firmware package,
which devd loads on attach: `iwmbt-firmware` for Intel, `rtlbt-firmware`
for Realtek.

The package's devd rule `/usr/local/etc/devd/refineid-bluetooth.conf`
runs, on every adapter attach (boot, resume, hot-plug), FreeBSD's
`service bluetooth quietstart ubtN` and then
`/usr/local/libexec/refineid/refineid-bluetooth-le ubtN`, which waits
until the adapter is initialized and enables LE as root. Installing the
package runs the script for adapters already attached; devd reads the
rule after `service devd restart` or a reboot. The script runs:

```sh
hccontrol -n ubt0hci write_le_host_support 1
hccontrol -n ubt0hci le_enable enable
```

`le_enable enable` sets the event masks; without it no advertising
reports arrive. A normal user cannot send either command, and an adapter
reset clears both. A from-source install copies the rule and the script
from `packaging/freebsd/` (replacing `@HOOK@` with the script's path) and
runs `service devd restart`, or runs the two commands as root after each
attach.

For automatic network link failover between wired Ethernet and Wi-Fi on
laptops or workstations, see [freebsd-network-failover.md](freebsd-network-failover.md).

## 4. Build

The sources need no change. FLTK's CMake has to find `linux/input.h`
from `evdev-proto`, so the build takes the environment below; the
libraries FLTK links on FreeBSD come from `crates/refineid-gui-fltk/build.rs`
and reach only binaries that link FLTK. As the user:

```sh
git clone https://github.com/refineid/refineid-unix.git
cd refineid-unix
export CFLAGS=-I/usr/local/include CXXFLAGS=-I/usr/local/include \
    CMAKE_INCLUDE_PATH=/usr/local/include
cargo build --release --workspace
cargo test --release --workspace
```

The workspace tests and `script/verify-push.sh` pass on FreeBSD. The
binaries are `target/release/refineid`, `target/release/refineid-gui`
and `target/release/librefineid_pkcs11.so`. `refineid card` reports the
card in the reader.

## 5. Desktop integration

`script/install-desktop.sh` installs the GUI binary, the freedesktop
launcher and the icon under the prefix, and refreshes the caches; the
CLI goes beside it:

```sh
sh script/install-desktop.sh --prefix /usr/local
install -m 755 target/release/refineid /usr/local/bin/
install -d /usr/local/share/man/man1 /usr/local/share/zsh/site-functions
install -m 444 crates/refineid-client/man/refineid.1 /usr/local/share/man/man1/
install -m 444 packaging/zsh/_refineid /usr/local/share/zsh/site-functions/
```

RefineID then appears in the xfce application menu. Reinstall after
every rebuild.

### XFCE (`xfwm4`) window placement

Upstream XFCE's `xfwm4` defaults to `/general/placement_mode` = `center`
and `/general/placement_ratio` = `20` (percent of monitor area). Any
window smaller than 20% of the screen bypasses smart non-overlapping
placement and is placed on the center of the monitor. Because RefineID's
main window and its peer `PIN Codes` window (each 560 px wide and a few
hundred px tall) are both well below 20% of a typical desktop display --
and GTK 4 provides no client-side window positioning -- `xfwm4` centers
both on the monitor so `PIN Codes` lands directly on top of the main
window.

Enable smart placement for windows of all sizes as the desktop user
inside the XFCE session (this is a per-user `xfwm4` preference affecting
small windows across all applications in the session):

```sh
xfconf-query -c xfwm4 -p /general/placement_ratio -n -t int -s 0
```

(Equivalently: **Settings -> Window Manager Tweaks -> Placement**, drag
the **Minimum size of windows to trigger smart placement** slider all
the way left to **Small (`0`)**.) `xfwm4` then places `PIN Codes` in
free screen space instead of centering it over the main window.

When applying this over SSH rather than from a terminal inside XFCE,
pass the live D-Bus socket that `xfwm4` is actually connected to
(`sockstat -u | grep xfwm4`), not an autolaunched
`~/.dbus/session-bus/*` file:

```sh
DBUS_SESSION_BUS_ADDRESS="unix:path=/tmp/dbus-..." \
    xfconf-query -c xfwm4 -p /general/placement_ratio -n -t int -s 0
```

Writing to a different bus spawns a separate `xfconfd` that the running
`xfwm4` ignores (and whose edits to `xfwm4.xml` the real `xfconfd` may
later overwrite).

## 6. Browsers

Neither browser is configured by the user. The module is installed on a
stable path, and `script/install-desktop.sh` (section 5) installs the
two things the browsers need: a Firefox enterprise policy naming the
module, and a desktop autostart entry that gives each signed-in user's
NSS database the module before any browser starts.

Install the module:

```sh
install -d /usr/local/lib/refineid
install -m 0755 target/release/librefineid_pkcs11.so /usr/local/lib/refineid/
```

Then `sh script/install-desktop.sh --prefix /usr/local` as root writes
`/usr/local/lib/firefox/distribution/policies.json`, which every Firefox
profile of every user reads, and
`/usr/local/etc/xdg/autostart/refineid-browser-token.desktop`, which runs
`/usr/local/libexec/refineid/refineid-browser-token` at each desktop
login: the script creates `~/.pki/nssdb` when it is missing and adds the
module to it when it is not there, in under a second, so a new user and
a wiped home directory are handled alike. Chromium and every other NSS
program reading that database then see the card. Reinstall the module
copy after every rebuild; the policy and the autostart entry need no
change.

In Firefox the module appears under "RefineID" in Settings > Privacy &
Security > Security Devices, with the reader as one slot and the paired
phone (section 7) as another, "RefineID Remote" with the phone's name.
A card in the reader shows the token "Basic PIN 1"; the paired phone
shows "Phone Basic PIN 1" while the module holds a session to it and the
phone reports its card. The phone's certificate comes from the pairing
record, read from the card once and cached, so the phone does nothing
for the slot but answer the session's pings; it is asked for one
thing, the signature. A card-login site asks for the certificate; PIN 1
is asked by the browser for the reader's card and by the phone for the
phone's card. Without a card nothing is offered and nothing is asked.
One program on the computer holds the phone session at a time: while a
browser holds it, `refineid card` and the desktop application report
the phone as in use.

OpenSSH and OpenSSL reach the module through p11-kit when it is
registered there, which the browsers no longer need:

```sh
cat > /usr/local/etc/pkcs11/modules/refineid.module <<'MODULE'
module: /usr/local/lib/refineid/librefineid_pkcs11.so
critical: no
MODULE
```

`ssh -I /usr/local/lib/p11-kit-proxy.so host` then uses the card.
`p11tool --provider p11-kit-proxy.so` answers "PKCS #11 initialization
error" because p11tool is itself a p11-kit client; `p11tool --list-tokens`
without a provider, or `p11-kit list-modules`, is the check.

The Debian package and the NixOS module install the same policy and
autostart entry under `/etc`.

## 7. Pairing a phone

Each pairing is one owner-only file (mode `0600` in a `0700` directory)
under `~/.config/refineid/rapp-pairs`, holding the pairing's private key
with its record, as `~/.ssh` holds a private key.

With remote access on in the phone's RefineID and the phone on the same
network:

```sh
./target/release/refineid phone pair
```

The command browses for the phone, the phone shows a six-character
code, and the code is typed at the prompt. `refineid phone` shows the
pairing and `refineid phone auth` uses the phone's card.

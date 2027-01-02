#!/usr/bin/env bash
# Smoke-test a locally built package without running maintainer scripts or a VPN.
set -euo pipefail
export LC_ALL=C
deb=${1:?Usage: tests/deb.sh PACKAGE.deb}
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT

package=$(dpkg-deb -f "$deb" Package)
case "$package" in
    dexgram-vpn) other=dexgram-vpn-cli ;;
    dexgram-vpn-cli) other=dexgram-vpn ;;
    *) echo "Unexpected Debian package: $package" >&2; exit 1 ;;
esac
[[ $(dpkg-deb -f "$deb" Conflicts) == "$other" ]]
[[ $(dpkg-deb -f "$deb" Replaces) == "$other" ]]
arch=$(dpkg --print-architecture)
[[ $(dpkg-deb -f "$deb" Architecture) == "$arch" ]]
version=$(dpkg-deb -f "$deb" Version)
[[ ${deb##*/} == "${package}_${version}_${arch}.deb" ]]
dpkg-deb --raw-extract "$deb" "$root"
(cd "$root" && md5sum --check --quiet DEBIAN/md5sums)
dpkg-deb --fsys-tarfile "$deb" | tar --numeric-owner -tvf - |
    awk '$2 != "0/0" || substr($1,6,1) == "w" || substr($1,9,1) == "w" { exit 1 }'
[[ ! -e $root/etc && ! -e $root/var && ! -e $root/usr/local ]]
for script in postinst prerm postrm; do
    [[ -x $root/DEBIAN/$script ]]
    sh -n "$root/DEBIAN/$script"
done

cli=$root/usr/bin/dexgram-vpn
upstream=${version%%[-~]*}
[[ $("$cli" --version) == "dexgram-vpn $upstream" ]]
[[ $("$cli-exclude" --version) == "dexgram-vpn-exclude $upstream" ]]
[[ ! -u $cli-exclude && ! -g $cli-exclude ]]
"$cli-exclude" --help | grep -F -- '--check' >/dev/null
"$cli-exclude" --help | grep -F 'without sudo' >/dev/null
"$cli-exclude" --help | grep -F 'net_cls' >/dev/null
"$cli" connect --help | grep -F -- '--system' >/dev/null
units=$root/usr/lib/systemd/system
grep -Fx 'ExecStart=/usr/bin/dexgram-vpn service' "$units/dexgram-vpn.service" >/dev/null
grep -Fx 'ExecStart=/usr/bin/dexgram-vpn firewall early-boot' "$units/dexgram-vpn-early.service" >/dev/null
grep -Fx 'Requires=dexgram-vpn-early.service' "$units/dexgram-vpn.service" >/dev/null
doc=$root/usr/share/doc/$package
launcher=$root/usr/share/applications/com.dexgram.VPN.desktop
icon=$root/usr/share/icons/hicolor/scalable/apps/com.dexgram.VPN.svg
deps=$(dpkg-deb -f "$deb" Depends)
if [[ $package == dexgram-vpn ]]; then
    [[ -x $cli-gui && ! -u $cli-gui && ! -g $cli-gui ]]
    grep -Fx 'Exec=dexgram-vpn-gui' "$launcher" >/dev/null
    [[ -s $icon && -s $doc/desktop.md && -s $doc/Unicode-LICENSE && -s $doc/flag-icons-LICENSE ]]
    grep -Fx 'ExecStart=/usr/bin/dexgram-vpn internal-desktop' "$units/dexgram-vpn-desktop@.service" >/dev/null
    grep -Fx 'SocketGroup=dexgram-vpn' "$units/dexgram-vpn-desktop.socket" >/dev/null
    grep -Fx 'SocketMode=0660' "$units/dexgram-vpn-desktop.socket" >/dev/null
    [[ $deps == *'systemd (>= 254)'* && $deps == *libwayland-client0* && $deps == *libx11-6* ]]
    dpkg-deb -f "$deb" Recommends | grep -F 'libpam-systemd' >/dev/null
else
    [[ ! -e $cli-gui && ! -e $launcher && ! -e $icon && ! -e $doc/desktop.md ]]
    [[ ! -e $units/dexgram-vpn-desktop.socket && ! -e $units/dexgram-vpn-desktop@.service ]]
    [[ $deps != *libwayland* && $deps != *libx11* && $deps != *libvulkan* && $deps != *libegl* ]]
    dpkg-deb -f "$deb" Suggests | grep -F 'libpam-systemd' >/dev/null
fi

libexec=$root/usr/libexec/dexgram-vpn
if [[ $version == *~external* ]]; then
    [[ -x $libexec/fetch-engine && ! -e $libexec/trusttunnel_client ]]
    sh -n "$libexec/fetch-engine"
else
    [[ -x $libexec/trusttunnel_client && -s $doc/TrustTunnel-LICENSE ]]
    [[ ! -e $libexec/fetch-engine ]]
    readelf -h "$libexec/trusttunnel_client" >/dev/null
    "$libexec/trusttunnel_client" --version | grep -E '^trusttunnel_client [0-9]+\.' >/dev/null
fi

mkdir -m700 "$root/profile"
profile=$root/profile/config.toml
sed 's/REPLACE_WITH_16_DIGITS/1234567890123456/' "$doc/examples/config.toml.example" >"$profile"
chmod 600 "$profile"
"$cli" service --config "$profile" --check-config
chmod 644 "$profile"
if "$cli" service --config "$profile" --check-config >/dev/null 2>&1; then
    echo "Insecure service profile unexpectedly accepted." >&2
    exit 1
fi
echo "Package smoke tests passed for $package $version."

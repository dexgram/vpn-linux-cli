#!/usr/bin/env bash
# Smoke-test a locally built package without running maintainer scripts or a VPN.
set -euo pipefail
export LC_ALL=C
deb=${1:?Usage: tests/deb.sh PACKAGE.deb}
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT

[[ $(dpkg-deb -f "$deb" Package) == dexgram-vpn ]]
[[ $(dpkg-deb -f "$deb" Architecture) == "$(dpkg --print-architecture)" ]]
version=$(dpkg-deb -f "$deb" Version)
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
dpkg-deb -f "$deb" Suggests | grep -F 'dbus-user-session' >/dev/null
dpkg-deb -f "$deb" Suggests | grep -F 'libpam-systemd' >/dev/null
"$cli-exclude" --help | grep -F -- '--check' >/dev/null
"$cli-exclude" --help | grep -F 'without sudo' >/dev/null
"$cli" connect --help | grep -F -- '--system' >/dev/null
units=$root/usr/lib/systemd/system
grep -Fx 'ExecStart=/usr/bin/dexgram-vpn service' "$units/dexgram-vpn.service" >/dev/null
grep -Fx 'ExecStart=/usr/bin/dexgram-vpn firewall early-boot' "$units/dexgram-vpn-early.service" >/dev/null
grep -Fx 'Requires=dexgram-vpn-early.service' "$units/dexgram-vpn.service" >/dev/null

libexec=$root/usr/libexec/dexgram-vpn
doc=$root/usr/share/doc/dexgram-vpn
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
echo "Package smoke tests passed for $version."

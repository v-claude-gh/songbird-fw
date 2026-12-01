#!/usr/bin/env bash
# Downloads the current Debian 13 (trixie) amd64 kernel package and unpacks it.
# Prints the path of vmlinuz; modules land in /usr/lib/modules/<release> on the
# host, which the virtme-ng guest shares (host root filesystem).
# Usage: fetch-debian-kernel.sh <workdir>   (needs sudo for /usr/lib/modules)
set -euo pipefail
work=${1:?workdir}
mirror=https://deb.debian.org/debian
mkdir -p "$work" && cd "$work"
curl -fsSL "$mirror/dists/trixie/main/binary-amd64/Packages.xz" | xz -d > Packages
# linux-image-amd64 is the metapackage; its Depends names the real image package.
pkg=$(awk -v RS= '/^Package: linux-image-amd64\n/' Packages | sed -n 's/^Depends: \(linux-image-[^ ,]*\).*/\1/p')
file=$(awk -v RS= -v p="Package: $pkg\n" 'index($0, p) == 1' Packages | sed -n 's/^Filename: //p')
[ -n "$pkg" ] && [ -n "$file" ] || { echo "cannot resolve the trixie kernel package" >&2; exit 1; }
echo "debian package: $pkg ($file)" >&2
curl -fsSLO "$mirror/$file"
rm -rf root && dpkg-deb -x "$(basename "$file")" root
rel=$(ls root/usr/lib/modules 2>/dev/null || ls root/lib/modules)
moddir=root/usr/lib/modules/$rel; [ -d "$moddir" ] || moddir=root/lib/modules/$rel
sudo rm -rf "/usr/lib/modules/$rel" && sudo cp -a "$moddir" "/usr/lib/modules/$rel"
sudo depmod "$rel" 2>/dev/null || true
echo "release: $rel" >&2
echo "$PWD/root/boot/vmlinuz-$rel"

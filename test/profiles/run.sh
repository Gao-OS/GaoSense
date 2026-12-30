#!/usr/bin/env bash
# Build a disposable Debian initramfs. No host daemon or interface is changed.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export TMPDIR="$root" MIX_BUILD_PATH="$root/build" MIX_HOME="$root/mix" ERL_CRASH_DUMP="$root/crash.dump"
guest=$root/guest
mkdir -p "$guest"/{bin,lib,lib64,etc/unbound,dev,run/kea,tmp,sys,proc,usr/sbin,var/lib/kea,var/lib/misc,var/run}
(cd "$here/../../configd" && MIX_ENV=test mix run --no-start "$here/render.exs" "$guest")

# PROFILE_ROOT also permits unpacking Debian packages without installing services.
prefix=${PROFILE_ROOT:-}
version=${PROFILE_KERNEL:-$(uname -r)}
export PATH="$prefix/usr/bin:$PATH"
if [[ -n $prefix ]]; then
  export LD_LIBRARY_PATH="$prefix/usr/lib/x86_64-linux-gnu"
fi
xzcat "$prefix/usr/lib/modules/$version/kernel/drivers/net/veth.ko.xz" > "$guest/veth.ko"
cp "$prefix/usr/bin/busybox" "$guest/bin/"
ln -s busybox "$guest/bin/sh"
cp "$prefix"/usr/sbin/{unbound,unbound-checkconf,unbound-control,dnsmasq,kea-dhcp4,kea-dhcp6,radvd} "$guest/bin/"
cp "$prefix/usr/sbin/kea-lfc" "$guest/usr/sbin/"
cp -L /lib64/ld-linux-x86-64.so.2 "$guest/lib64/"
ldd "$guest"/bin/{unbound,unbound-checkconf,unbound-control,dnsmasq,kea-dhcp4,kea-dhcp6,radvd} "$guest/usr/sbin/kea-lfc" |
  tee "$root/libraries" | awk '/=> \// {print $3}' | sort -u |
  while read -r lib; do cp -L "$lib" "$guest/lib/"; done
if grep -F 'not found' "$root/libraries"; then exit 1; fi

cc -O2 -static -Wall -Wextra -Werror "$here/check-ra.c" -o "$guest/bin/check-ra"
cp "$here/init.sh" "$guest/init"
chmod 755 "$guest/init"
(cd "$guest" && find . | cpio -o -H newc --owner=0:0 | gzip -1 > "$root/initramfs")
timeout 90 qemu-system-x86_64 -accel tcg,tb-size=12 -cpu max -m "${PROFILE_MEMORY:-384M}" -display none \
  -no-reboot -nodefaults -nic none -serial stdio -L "$prefix/usr/share/qemu" \
  -bios "$prefix/usr/share/seabios/bios-256k.bin" -kernel "$prefix/boot/vmlinuz-$version" \
  -initrd "$root/initramfs" -append "console=ttyS0 quiet panic=1 rootfstype=ramfs" |
  tr -d '\r' | tee "$root/serial.log"
grep -qx 'GaoSense profile packet trial passed' "$root/serial.log"

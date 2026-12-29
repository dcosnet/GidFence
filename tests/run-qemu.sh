#!/bin/sh
# Build a busybox initramfs with qemu-init.sh and boot KERNEL under QEMU.
#   run-qemu.sh BZIMAGE WORKDIR
# Needs a static busybox (with chpst, nc, timeout) and a C compiler for
# the static gftest helper. Results print as PASS/FAIL lines and a final
# "RESULT pass=N fail=N".
set -eu
kernel=$1; work=$2
here=$(cd "$(dirname "$0")" && pwd)
root="$work/initramfs"
mkdir -p "$root"
cd "$root"
mkdir -p bin sbin etc proc sys dev tmp srv/trusted mnt
cp "$(command -v busybox)" bin/busybox
for a in $(bin/busybox --list); do [ -e bin/"$a" ] || ln -s busybox bin/"$a"; done
cc -static -O2 -o bin/gftest "$here/gftest.c"
cp "$here/qemu-init.sh" init; chmod 755 init
cp "$here/qemu-passwd" etc/passwd; cp "$here/qemu-group" etc/group
find . | cpio -o -H newc --quiet | gzip > "$work/initramfs.gz"
cd "$work"
exec qemu-system-x86_64 -m 1024 -smp 2 -nographic -no-reboot \
    $( [ -w /dev/kvm ] && echo -enable-kvm -cpu host ) \
    -kernel "$kernel" -initrd "$work/initramfs.gz" \
    -append "console=ttyS0 panic=-1 loglevel=4"

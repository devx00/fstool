#!/bin/sh
# Generate JFFS2 and UBIFS images written by a Linux kernel in a disposable
# Debian QEMU guest (TCG). Requires Docker, qemu-system-x86_64, and zstd.
# Run from the repository root: sh tests/kernel_mkfixtures.sh
# The guest uses mtdram; no host MTD, loop device, mount, or disk-image tools.
set -eu
repo=$(pwd)
[ -f "$repo/tests/kernel_mkfixtures.sh" ] || { echo 'run from repository root' >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null || { echo 'qemu-system-x86_64 is required' >&2; exit 1; }
command -v zstd >/dev/null || { echo 'zstd is required' >&2; exit 1; }
W="${W:-/Volumes/Data Stuff/fstool-work/agents/KernelFixtures}"
mkdir -p "$W"
work="$W/qemu-fixtures"
mkdir -p "$work"
trap 'rm -rf "$work"' EXIT HUP INT TERM
rm -f "$repo/tests/jffs2_kernel_history.img.zst" "$repo/tests/ubifs_kernel_unclean.img.zst"

docker run --rm -i --platform linux/amd64 -e DEBIAN_FRONTEND=noninteractive \
    debian:bookworm-slim sh -s >"$work/bundle.tar" <<'BUILD'
set -eu
apt-get update -qq
apt-get install -y -qq linux-image-amd64 busybox-static kmod mtd-utils cpio xz-utils zstd >/dev/null
mkdir -p /tmp/out
kernel=$(find /boot -maxdepth 1 -name 'vmlinuz-*' | sort -V | tail -1)
version=${kernel#/boot/vmlinuz-}
cp "$kernel" /tmp/out/vmlinuz
root=/tmp/out/root
mkdir -p "$root"/bin "$root"/sbin "$root"/dev "$root"/proc "$root"/sys "$root"/run "$root"/tmp "$root"/lib/modules
cp /bin/busybox "$root/bin/busybox"
for app in sh mount umount mkdir mknod cat cp dd sleep sync poweroff reboot rm mv; do
    ln -s busybox "$root/bin/$app"
done
cp -L "$(command -v modprobe)" "$root/sbin/modprobe"
cp -a "/lib/modules/$version" "$root/lib/modules/"
copy_bin() {
    src=$(command -v "$1")
    mkdir -p "$root$(dirname "$src")"
    cp -L "$src" "$root/bin/$1"
    ldd "$src" 2>/dev/null | awk '{ for (i=1;i<=NF;i++) if ($i ~ /^\//) print $i }' | sort -u | while read -r lib; do
        [ -n "$lib" ] || continue
        mkdir -p "$root$(dirname "$lib")"
        cp -L "$lib" "$root$lib"
    done
}
for app in modprobe ubiattach ubimkvol ubiupdatevol mkfs.ubifs xz zstd; do copy_bin "$app"; done
[ -x "$root/bin/ubiattach" ] || { echo 'ubiattach was not copied into initramfs' >&2; exit 1; }
cat > "$root/init" <<'INIT'
#!/bin/busybox sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
set -e
trap 'busybox dmesg; poweroff -f' EXIT
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev || true
modprobe virtio_pci
modprobe virtio_blk
modprobe mtdram total_size=32768 erase_size=128
modprobe mtdblock
modprobe jffs2
modprobe zlib_inflate
modprobe lzo_compress
modprobe lzo_decompress
modprobe zstd_compress
modprobe zstd_decompress
modprobe ubi
mkdir -p /mnt/jffs /mnt/ubi /dev
[ -e /dev/mtd0 ] || mknod /dev/mtd0 c 90 0
[ -e /dev/mtdblock0 ] || mknod /dev/mtdblock0 b 31 0
case "$(cat /proc/cmdline)" in
  *fixture=jffs*)
    mount -t jffs2 /dev/mtdblock0 /mnt/jffs
    printf 'first kernel-written version\n' >/mnt/jffs/history.txt
    sync
    printf 'second kernel-written version\n' >/mnt/jffs/history.txt
    sync
    mv /mnt/jffs/history.txt /mnt/jffs/renamed.txt
    sync
    printf 'new file after rename\n' >/mnt/jffs/after.txt
    sync
    rm /mnt/jffs/renamed.txt
    sync
    printf 'surviving kernel-written content\n' >/mnt/jffs/survivor.txt
    sync
    ;;
  *fixture=ubifs*)
    modprobe ubifs
    ubiattach -m 0 -d 0
    ubimkvol /dev/ubi0 -N fixture -s 20MiB
    mkfs.ubifs -m 8 -e 130944 -c 120 -x lzo -r /seed -o /tmp/base.ubifs
    ubiupdatevol /dev/ubi0_0 /tmp/base.ubifs
    mount -t ubifs ubi0:fixture /mnt/ubi
    printf 'stable base file\n' >/mnt/ubi/base.txt
    sync
    exec 9>/mnt/ubi/open-unlinked.txt
    printf 'written then unlinked while open\n' >&9
    rm /mnt/ubi/open-unlinked.txt
    mkdir /mnt/ubi/after
    printf 'unclean journal bytes\n' >/mnt/ubi/after/journal.txt
    sync
    ;;
esac
# Capture raw MTD while UBIFS remains mounted and its unlinked file stays open.
[ -e /dev/vda ] || mknod /dev/vda b 252 0
dd if=/dev/mtd0 of=/dev/vda bs=1M conv=fsync
sync
poweroff -f
INIT
chmod +x "$root/init"
mkdir -p "$root/seed"
printf 'seed volume\n' > "$root/seed/seed.txt"
(cd "$root" && find . -print0 | cpio --null -o -H newc 2>/dev/null | gzip -1 > /tmp/out/initrd.gz)
printf '%s\n' "$version" >/tmp/out/kernel-version
tar -C /tmp/out -cf - vmlinuz initrd.gz kernel-version
BUILD
tar -C "$work" -xf "$work/bundle.tar"
rm "$work/bundle.tar"

run_guest() {
    kind=$1
    raw="$work/$kind.raw"
    truncate -s 32M "$raw"
    timeout 180 qemu-system-x86_64 -machine accel=tcg -m 2048 -smp 1 \
        -kernel "$work/vmlinuz" -initrd "$work/initrd.gz" \
        -append "console=ttyS0 panic=-1 fixture=$kind" \
        -drive "file=$raw,format=raw,if=virtio,cache=unsafe" \
        -display none -serial stdio -monitor none </dev/null
    [ -s "$raw" ] || { echo "$kind guest produced no image" >&2; exit 1; }
    if [ "$kind" = ubifs ]; then
        signature=$(od -An -tx1 -N2 "$raw" | tr -d ' \n')
        [ "$signature" = 5542 ] || {
            echo "UBIFS guest produced an invalid UBI signature: $signature" >&2
            exit 1
        }
    fi
}
run_guest jffs
first_block=$(perl -0777 -ne '$i = index($_, "\x85\x19"); print $i < 0 ? "" : int($i / 131072)' "$work/jffs.raw")
[ -n "$first_block" ] || { echo 'JFFS2 guest wrote no nodes' >&2; exit 1; }
# JFFS2 uses the tail of a blank mtdram device first; discard only the
# untouched leading eraseblocks so the fixture starts at its first node.
dd if="$work/jffs.raw" of="$work/jffs.trimmed" bs=131072 skip="$first_block" 2>/dev/null
mv "$work/jffs.trimmed" "$work/jffs.raw"
zstd -q -19 -f "$work/jffs.raw" -o "$repo/tests/jffs2_kernel_history.img.zst"
run_guest ubifs
zstd -q -19 -f "$work/ubifs.raw" -o "$repo/tests/ubifs_kernel_unclean.img.zst"

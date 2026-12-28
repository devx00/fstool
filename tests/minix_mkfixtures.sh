#!/bin/sh
# Regenerates the tests/minix_*.img fixtures. Linux only; run as root in a
# throw-away privileged container, never on a development host:
#
#   docker run --rm --privileged -v "$PWD/tests:/t:ro" -v "$OUT:/out" \
#       ubuntu:24.04 sh /t/minix_mkfixtures.sh
#
# $OUT must be a host directory the docker VM shares; the images are
# written there as minix_*.img.
#
# Needs a `minix` kernel driver. When the running kernel does not have it
# loaded, minix.ko is taken from Ubuntu's linux-modules-extra-$(uname -r)
# package, inserted, and removed again on exit.
set -eu
[ "$(uname -s)" = Linux ] || { echo "Linux container only" >&2; exit 1; }
T=$(dirname "$(readlink -f "$0")")
OUT=${OUT:-/out}
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends python3 zstd kmod util-linux fdisk >/dev/null
mkfs.minix --version; fsck.minix --version; python3 --version; uname -r

LOADED=0
MNT=/mnt/minix
mkdir -p "$MNT" /work
cleanup() {
    umount "$MNT" 2>/dev/null || true
    [ "$LOADED" = 1 ] && rmmod minix || true
}
trap cleanup EXIT
if ! grep -qw minix /proc/filesystems; then
    mkdir -p /work/deb && cd /work/deb || exit 1
    apt-get download "linux-modules-extra-$(uname -r)" >/dev/null
    dpkg-deb --fsys-tarfile ./*.deb | tar -x --wildcards '*/fs/minix/minix.ko*'
    ko=$(find . -name 'minix.ko*')
    case "$ko" in *.zst) zstd -dq "$ko"; ko=${ko%.zst} ;; esac
    insmod "$ko"
    LOADED=1
    rm -f ./*.deb
fi
cd /work || exit 1

# 1. mkfs.minix + Linux driver: every version / name length.
kernel() { # name version namelen
    img="$OUT/minix_$1.img"
    rm -f "$img"; truncate -s 80K "$img"
    mkfs.minix "-$2" -n "$3" -i 128 "$img"
    mount -t minix -o loop "$img" "$MNT"
    python3 "$T/minix_mkimage.py" populate "$MNT" "$2" "$3" 1024 0
    stat -f -c "statfs $1: blocks=%b free=%f inodes=%c ifree=%d" "$MNT"
    umount "$MNT"
    fsck.minix -f "$img"
}
kernel v1n14 1 14
kernel v1n30 1 30
kernel v2n14 2 14
kernel v2n30 2 30
kernel v3 3 60

# 2. The hand-written writer, checked against the kernel driver and
#    fsck.minix on the configurations those accept.
selfcheck() { # version namelen blocksize
    rm -rf /work/tree; mkdir /work/tree
    python3 "$T/minix_mkimage.py" populate /work/tree "$1" "$2" "$3" 0
    python3 "$T/minix_mkimage.py" build /work/tree /work/check.img "$1" "$2" "$3" 0 le
    # fsck.minix 2.39.3 only understands 1024-byte blocks
    [ "$3" != 1024 ] || fsck.minix -f /work/check.img
    mount -t minix -o loop,ro /work/check.img "$MNT"
    # special files cannot be compared by content; the stat listing below
    # covers their type and device numbers
    diff -r --no-dereference /work/tree "$MNT" > /work/d || true
    if grep -v " while file " /work/d | grep .; then exit 1; fi
    (cd /work/tree && find . | sort | xargs -d '\n' stat -c '%n %f %u %g %h %s %t:%T %Y') > /work/a
    (cd "$MNT" && find . | sort | xargs -d '\n' stat -c '%n %f %u %g %h %s %t:%T %Y') > /work/b
    # directory sizes and link counts are filesystem specific
    grep -v ' 4[0-9a-f][0-9a-f][0-9a-f] ' /work/a > /work/a2
    grep -v ' 4[0-9a-f][0-9a-f][0-9a-f] ' /work/b > /work/b2
    diff /work/a2 /work/b2
    umount "$MNT"
}
selfcheck 1 14 1024
selfcheck 1 30 1024
selfcheck 2 14 1024
selfcheck 2 30 1024
selfcheck 3 60 1024
selfcheck 3 60 4096

# 3. V3 with 4096-byte blocks: empty volume from the writer (mkfs.minix
#    only makes 1024-byte blocks), populated by the Linux driver.
rm -rf /work/empty; mkdir /work/empty
img="$OUT/minix_v3_4k.img"
python3 "$T/minix_mkimage.py" build /work/empty "$img" 3 60 4096 0 le 128 48
mount -t minix -o loop "$img" "$MNT"
python3 "$T/minix_mkimage.py" populate "$MNT" 3 60 4096 0
stat -f -c "statfs v3_4k: blocks=%b free=%f inodes=%c ifree=%d" "$MNT"
umount "$MNT"

# 4. Hand-made: big-endian and/or s_log_zone_size != 0 (the Linux driver
#    refuses both).
hand() { # name version namelen blocksize logzone order
    rm -rf /work/tree; mkdir /work/tree
    python3 "$T/minix_mkimage.py" populate /work/tree "$2" "$3" "$4" "$5"
    python3 "$T/minix_mkimage.py" build /work/tree "$OUT/minix_$1.img" "$2" "$3" "$4" "$5" "$6"
}
hand be_v1 1 30 1024 0 be
hand be_v2z 2 14 1024 1 be
hand be_v3 3 60 1024 0 be
hand zone_v1 1 14 1024 1 le
hand zone_v3 3 60 2048 1 le
ls -l "$OUT"

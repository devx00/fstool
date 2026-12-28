#!/bin/sh
# Regenerates the tests/qnx4_* fixtures. Linux only; run as root in a
# throw-away privileged container, never on a development host:
#
#   docker run --rm --privileged -v "$PWD/tests:/t:ro" -v "$OUT:/out" \
#       ubuntu:24.04 sh /t/qnx4_mkfixtures.sh
#
# $OUT must be a host directory the docker VM shares. Written there:
#   qnx4_basic.pack        image hand-built by qnx4_mkimage.py
#   qnx4_kernel.manifest   what the Linux qnx4 driver shows for it
#
# Needs a `qnx4` kernel driver. When the running kernel does not have it
# loaded, qnx4.ko is taken from Ubuntu's linux-modules-extra-$(uname -r)
# package, inserted, and removed again on exit.
set -eu
[ "$(uname -s)" = Linux ] || { echo "Linux container only" >&2; exit 1; }
T=$(dirname "$(readlink -f "$0")")
OUT=${OUT:-/out}
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends python3 zstd kmod util-linux >/dev/null
python3 --version; uname -r

LOADED=0
MNT=/mnt/qnx4
mkdir -p "$MNT" /work/img
cleanup() {
    umount "$MNT" 2>/dev/null || true
    [ "$LOADED" = 1 ] && rmmod qnx4 || true
}
trap cleanup EXIT
if ! grep -qw qnx4 /proc/filesystems; then
    mkdir -p /work/deb && cd /work/deb || exit 1
    apt-get download "linux-modules-extra-$(uname -r)" >/dev/null
    dpkg-deb --fsys-tarfile ./*.deb | tar -x --wildcards '*/fs/qnx4/qnx4.ko*'
    ko=$(find . -name 'qnx4.ko*')
    case "$ko" in *.zst) zstd -dq "$ko"; ko=${ko%.zst} ;; esac
    insmod "$ko"
    LOADED=1
    rm -f ./*.deb
fi

cd /work/img || exit 1
python3 "$T/qnx4_mkimage.py" build .

M=$OUT/qnx4_kernel.manifest
mount -t qnx4 -o ro,loop basic.img "$MNT"
echo "# basic" > "$M"
python3 "$T/qnx4_mkimage.py" manifest "$MNT" >> "$M"
umount "$MNT"
python3 "$T/qnx4_mkimage.py" pack basic.img "$OUT/qnx4_basic.pack"
ls -l "$OUT"

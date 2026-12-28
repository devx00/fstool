#!/bin/sh
# Regenerates the tests/qnx6_* fixtures. Linux only; run as root in a
# throw-away privileged container, never on a development host:
#
#   docker run --rm --privileged -v "$PWD/tests:/t:ro" -v "$OUT:/out" \
#       ubuntu:24.04 sh /t/qnx6_mkfixtures.sh
#
# $OUT must be a host directory the docker VM shares. Written there:
#   qnx6_<name>.pack   images hand-built by qnx6_mkimage.py
#   qnx6_nfi.pack      image written by the real mkqnx6fs (see below)
#   qnx6_kernel.manifest   what the Linux qnx6 driver shows for each image
#                          it can mount, and what QNX showed for qnx6_nfi
#
# Needs a `qnx6` kernel driver. When the running kernel does not have it
# loaded, qnx6.ko is taken from Ubuntu's linux-modules-extra-$(uname -r)
# package, inserted, and removed again on exit.
set -eu
[ "$(uname -s)" = Linux ] || { echo "Linux container only" >&2; exit 1; }
T=$(dirname "$(readlink -f "$0")")
OUT=${OUT:-/out}
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends python3 zstd kmod util-linux ca-certificates curl >/dev/null
python3 --version; uname -r

LOADED=0
MNT=/mnt/qnx6
mkdir -p "$MNT" /work/img
cleanup() {
    umount "$MNT" 2>/dev/null || true
    [ "$LOADED" = 1 ] && rmmod qnx6 || true
}
trap cleanup EXIT
if ! grep -qw qnx6 /proc/filesystems; then
    mkdir -p /work/deb && cd /work/deb || exit 1
    apt-get download "linux-modules-extra-$(uname -r)" >/dev/null
    dpkg-deb --fsys-tarfile ./*.deb | tar -x --wildcards '*/fs/qnx6/qnx6.ko*'
    ko=$(find . -name 'qnx6.ko*')
    case "$ko" in *.zst) zstd -dq "$ko"; ko=${ko%.zst} ;; esac
    insmod "$ko"
    LOADED=1
    rm -f ./*.deb
fi

cd /work/img || exit 1
python3 "$T/qnx6_mkimage.py" build .

# The image the qnxmount project (Netherlands Forensic Institute,
# Apache-2.0) made with the real mkqnx6fs on QNX, and the tar archive it
# took of the mounted tree there; tests/qnx6/test_data/make_test_fs.sh in
# that repository lists the commands.
NFI=https://raw.githubusercontent.com/NetherlandsForensicInstitute/qnxmount/11c8a7f9ee9b945d584263743f6ea8524e8776d2/tests/qnx6/test_data
curl -fsSL --retry 8 --retry-all-errors -o nfi.img "$NFI/test_image.bin"
curl -fsSL --retry 8 --retry-all-errors -o /work/nfi.tar.gz "$NFI/test_image.tar.gz"

M=$OUT/qnx6_kernel.manifest
: > "$M"
for name in $(python3 "$T/qnx6_mkimage.py" mountable); do
    opts=ro,loop
    case "$name" in mmi*) opts=$opts,mmi_fs ;; esac
    mount -t qnx6 -o "$opts" "$name.img" "$MNT"
    echo "# $name" >> "$M"
    python3 "$T/qnx6_mkimage.py" manifest "$MNT" >> "$M"
    umount "$MNT"
done
# Not from the kernel: what QNX itself showed for its own image.
echo "# nfi" >> "$M"
python3 "$T/qnx6_mkimage.py" tar-manifest /work/nfi.tar.gz >> "$M"
for img in *.img; do
    python3 "$T/qnx6_mkimage.py" pack "$img" "$OUT/qnx6_${img%.img}.pack"
done
ls -l "$OUT"

#!/bin/sh
# Regenerate the UBI fixtures of tests/ubi.rs (tests/ubi_*.img.zst).
#
# Everything is produced by ubinize and mkfs.ubifs (mtd-utils 2.3.0,
# Debian trixie package 1:2.3.0-1) run as plain-file generators inside a
# throw-away container: no mounts, no kernel driver. The images are then
# compressed on the host with `zstd -19`.
#
#   sh tests/ubi_mkfixtures.sh            # from the repository root
#
# IMAGE may name a container image that already has mtd-utils installed;
# otherwise it is installed at run time.
set -eu
IMAGE=${IMAGE:-debian:trixie-slim}
root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/target/agents/ubi-fixtures"
mkdir -p "$out"

docker run --rm -i -v "$out:/out" "$IMAGE" sh -s <<'EOF'
set -eu
export LC_ALL=C
if ! command -v ubinize >/dev/null; then
    apt-get update -qq >/dev/null
    apt-get install -y -qq mtd-utils >/dev/null
fi
ubinize -V
rm -rf /work && mkdir -p /work && cd /work

# Pseudo-random bytes the test regenerates: x = x * 69069 + 1 (mod 2^32),
# one byte (bits 16..23) per step.
lcg() { # count seed
    awk -v n="$1" -v s="$2" 'BEGIN {
        for (i = 0; i < n; i++) { s = (s * 69069 + 1) % 4294967296; printf "%c", int(s / 65536) % 256 }
    }'
}

mkdir -p tree/d
printf 'hello ubifs\n' > tree/hello.txt
awk 'BEGIN { for (i = 0; i < 2000; i++) printf "line %06d of the big file\n", i }' > tree/d/text.txt
ln -s d/text.txt tree/link

lcg 40000 3 > kernel.bin
lcg 5000 4 > aligned.bin

# NAND with 512-byte pages and 256-byte sub-pages: the VID header sits in
# the second sub-page (offset 256), data starts at 512, LEBs are 15872
# bytes. Two UBIFS volumes (the second one empty of files), a static
# volume spanning three LEBs, a static volume with an alignment that
# leaves 872 padding bytes per LEB, and a dynamic volume without content.
mkfs.ubifs -m 512 -e 15872 -c 100 -x lzo -r tree -o rootfs.ubifs
mkdir empty && mkfs.ubifs -m 512 -e 15872 -c 100 -r empty -o second.ubifs
cat > nand.cfg <<'CFG'
[rootfs]
mode=ubi
image=rootfs.ubifs
vol_id=0
vol_type=dynamic
vol_name=rootfs
vol_size=600KiB
vol_flags=autoresize

[kernel]
mode=ubi
image=kernel.bin
vol_id=1
vol_type=static
vol_name=kernel

[aligned]
mode=ubi
image=aligned.bin
vol_id=4
vol_type=static
vol_name=aligned
vol_alignment=1000

[second]
mode=ubi
image=second.ubifs
vol_id=7
vol_type=dynamic
vol_name=second fs
vol_size=400KiB

[scratch]
mode=ubi
vol_id=9
vol_type=dynamic
vol_name=scratch
vol_size=64KiB
CFG
ubinize -o /out/ubi_nand.img -p 16KiB -m 512 -s 256 -Q 305419896 nand.cfg

# NOR flash: 1-byte I/O unit, so the VID header follows the EC header
# (offset 64) and data starts at 128. UBI version and erase counter set.
mkfs.ubifs -m 8 -e 65408 -c 60 -x zlib -r tree -o nor.ubifs
cat > nor.cfg <<'CFG'
[fs]
mode=ubi
image=nor.ubifs
vol_id=2
vol_type=dynamic
vol_name=nor-fs
vol_size=1MiB

[blob]
mode=ubi
image=aligned.bin
vol_id=3
vol_type=static
vol_name=blob
CFG
ubinize -o /out/ubi_nor.img -p 64KiB -m 1 -e 7 -Q 1 nor.cfg

# NAND with 2 KiB pages and no sub-pages: VID header at 2048, data at 4096.
mkfs.ubifs -m 2048 -e 126976 -c 60 -x zstd -r tree -o big.ubifs
cat > page.cfg <<'CFG'
[fs]
mode=ubi
image=big.ubifs
vol_id=0
vol_type=dynamic
vol_name=fs
vol_flags=autoresize
CFG
ubinize -o /out/ubi_2k.img -p 128KiB -m 2048 -O 2048 page.cfg
chmod a+rw /out/*.img
EOF

for f in "$out"/ubi_*.img; do
    zstd -q -19 -f "$f" -o "$root/tests/$(basename "$f").zst"
done
rm -rf "$out"

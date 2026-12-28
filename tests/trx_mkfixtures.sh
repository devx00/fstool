#!/bin/sh
# Regenerates tests/trx_*: Broadcom TRX images.
#
# Builders: `trx` and `otrx` from OpenWrt firmware-utils (commit ee373272),
# compiled with gcc inside a throw-away debian:trixie-slim container. They only
# write ordinary files; nothing is mounted. xz 5.x supplies the .lzma kernel.
#
# Usage: tests/trx_mkfixtures.sh <small-dir-shared-with-docker>
set -eu
T=$(cd "$(dirname "$0")" && pwd)
S=${1:?scratch directory visible to docker}
mkdir -p "$S"
cd "$S" || exit 1
REV=ee373272424c782fb2526ee94dd97a72b9c3ab38
for f in trx.c otrx.c; do
	[ -s "$f" ] || curl -sfL -o "$f" \
		"https://raw.githubusercontent.com/openwrt/firmware-utils/$REV/src/$f"
done
python3 - <<'EOF'
import hashlib
def rnd(tag, n):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(b"%s%d" % (tag, i)).digest()
        i += 1
    return out[:n]
open("loader.bin", "wb").write(rnd(b"loader", 700))
words = b"trx kernel mips cfe nvram switch wlan led button watchdog".split()
k = bytearray()
i = 0
while len(k) < 5000:
    k += words[(i * 5 + i // 3) % len(words)] + b" %d\n" % (i * 40503 % 7919)
    i += 1
open("kernel.bin", "wb").write(bytes(k[:5000]))
open("rootfs.bin", "wb").write(b"hsqs" + rnd(b"rootfs", 3001))
# TRXv2 fourth partition: a 32-byte "bin header" (bytes 22..30 are the
# CFE stable/try flags the CRC treats as 0xff) followed by payload.
open("binhdr.bin", "wb").write(bytes(range(1, 33)) + rnd(b"bin", 100))
open("jffsmark.bin", "wb").write(b"\xde\xad\xc0\xde" * 4)
EOF
cp loader.bin "$T/trx_in_loader.bin"
cp kernel.bin "$T/trx_in_kernel.bin"
cp rootfs.bin "$T/trx_in_rootfs.bin"
cp binhdr.bin "$T/trx_in_binhdr.bin"
xz --format=lzma -9 -c kernel.bin > kernel.lzma
gzip -n -9 -c kernel.bin > kernel.gz
docker run --rm -v "$S":/w -w /w debian:trixie-slim sh -euc '
	apt-get -qq update >/dev/null
	apt-get -qq install -y --no-install-recommends gcc libc6-dev >/dev/null 2>&1
	gcc -O1 -o /tmp/trx trx.c
	gcc -O1 -o /tmp/otrx otrx.c
	# v1, three partitions (loader, lzma kernel, rootfs), default alignment.
	/tmp/trx -o v1.trx -f loader.bin -f kernel.lzma -f rootfs.bin
	# v1, partitions aligned to 1 KiB, the last one moved to 0x3000.
	/tmp/trx -o v1_align.trx -f loader.bin -a 1024 -f kernel.gz -b 0x3000 -f rootfs.bin
	# v1, two partitions, data after the checksummed length (-F).
	/tmp/trx -o v1_fsmark.trx -f kernel.lzma -a 1024 -f rootfs.bin -a 0x1000 -F jffsmark.bin
	# v1, a single partition.
	/tmp/trx -o v1_single.trx -f rootfs.bin
	# v2, four partitions.
	/tmp/trx -2 -o v2.trx -f loader.bin -f kernel.lzma -f rootfs.bin -f binhdr.bin
	# otrx.
	/tmp/otrx create otrx.trx -f kernel.lzma -a 0x100 -f rootfs.bin -A loader.bin
	/tmp/otrx check otrx.trx
	/tmp/otrx check v1.trx
'
for f in v1 v1_align v1_fsmark v1_single v2 otrx; do
	cp "$f.trx" "$T/trx_$f.trx"
done
# A TRX embedded after a vendor header and followed by unrelated bytes is the
# caller's business; trailing bytes alone must be tolerated.
{ cat v1.trx; printf 'vendor trailer'; } > "$T/trx_v1_trailer.trx"
ls -l "$T"/trx_*

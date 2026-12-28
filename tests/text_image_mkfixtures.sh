#!/bin/sh
# Regenerates the tests/text_image_* fixtures. Userspace tools writing
# ordinary files only; runs on any host.
#   srec_cat 1.65.0 (SRecord), GNU objcopy (GNU Binutils) 2.45, perl 5
# Usage: tests/text_image_mkfixtures.sh [scratch-dir]
set -eu
SREC_CAT=${SREC_CAT:-/opt/homebrew/bin/srec_cat}
OBJCOPY=${OBJCOPY:-/opt/homebrew/opt/binutils/bin/objcopy}
here=$(cd "$(dirname "$0")" && pwd)
work=${1:-$(mktemp -d)}
mkdir -p "$work"
cd "$work" || exit 1

# Deterministic pseudo-random payloads (LCG), sizes chosen off record
# boundaries.
blob() {
    perl -e 'my ($n, $s) = @ARGV; binmode STDOUT;
        for (1..$n) { $s = ($s * 1103515245 + 12345) & 0x7fffffff; print chr(($s >> 16) & 0xff) }' "$1" "$2" > "$3"
}
blob 700 1 a.bin
blob 300 2 b.bin
blob 513 3 c.bin

A="a.bin -binary -offset"
B="b.bin -binary -offset"
C="c.bin -binary -offset"

# Intel HEX: I8HEX (16-bit), I16HEX (type 02/03, data crossing 64 KiB),
# I32HEX (type 04/05, above 1 MiB, CRLF).
"$SREC_CAT" $A 0x100 $B 0x2000 -o i8.hex -Intel -address-length=2
"$SREC_CAT" $A 0xFE00 $B 0x9F000 -execution-start-address=0x9F010 \
    -o i16.hex -Intel -address-length=3
"$SREC_CAT" $A 0x100 $B 0x12340 $C 0x08100000 -execution-start-address=0x08100001 \
    -o i32.hex -Intel -address-length=4 -line-termination=crlf

# Motorola S-record: S19, S28, S37, with header and S5 count records.
"$SREC_CAT" $A 0x100 $B 0x2000 -header=fstool-s19 -execution-start-address=0x2000 \
    -o s19.srec -Motorola -address-length=2
"$SREC_CAT" $A 0xFE00 $B 0x9F000 -header=fstool-s28 -execution-start-address=0x9F010 \
    -o s28.srec -Motorola -address-length=3
"$SREC_CAT" $A 0x100 $B 0x12340 $C 0x08100000 -header=fstool-s37 \
    -execution-start-address=0x08100001 -o s37.srec -Motorola -address-length=4 \
    -line-termination=crlf

# TI-TXT, sections above 64 KiB and 1 MiB.
"$SREC_CAT" $A 0x100 $B 0x12340 $C 0x08100000 -o ti.txt -Texas_Instruments_TeXT

# GNU objcopy writers: below 1 MiB it uses type 02/03 records, above type
# 04/05; srec width follows the highest address.
"$OBJCOPY" -I binary -O ihex --change-addresses 0x9F000 --set-start 0x9F010 a.bin objcopy_seg.hex
"$OBJCOPY" -I ihex -O ihex i32.hex objcopy_lin.hex
"$OBJCOPY" -I binary -O srec --change-addresses 0x100 --set-start 0x104 a.bin objcopy_s19.srec
"$OBJCOPY" -I ihex -O srec i32.hex objcopy_s37.srec

for f in a.bin b.bin c.bin i8.hex i16.hex i32.hex s19.srec s28.srec s37.srec ti.txt \
    objcopy_seg.hex objcopy_lin.hex objcopy_s19.srec objcopy_s37.srec; do
    cp "$f" "$here/text_image_$f"
done

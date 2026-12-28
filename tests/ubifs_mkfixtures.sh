#!/bin/sh
# Regenerate the UBIFS fixtures of tests/ubifs.rs (tests/ubifs_*.img.zst).
#
# Everything is produced by mkfs.ubifs (mtd-utils 2.3.0, Debian trixie
# package 1:2.3.0-1) run as a plain-file generator inside a throw-away
# container: no mounts, no kernel driver. The images are then compressed
# on the host with `zstd -19`.
#
#   sh tests/ubifs_mkfixtures.sh            # from the repository root
#
# IMAGE may name a container image that already has mtd-utils, openssl and
# attr installed; otherwise they are installed at run time.
set -eu
IMAGE=${IMAGE:-debian:trixie-slim}
root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/target/agents/ubifs-fixtures"
mkdir -p "$out"

docker run --rm -i -v "$out:/out" "$IMAGE" sh -s <<'EOF'
set -eu
export LC_ALL=C
if ! command -v mkfs.ubifs >/dev/null || ! command -v setfattr >/dev/null \
    || ! command -v openssl >/dev/null; then
    apt-get update -qq >/dev/null
    apt-get install -y -qq mtd-utils openssl attr >/dev/null
fi
mkfs.ubifs -V
rm -rf /work && mkdir -p /work && cd /work

# Pseudo-random bytes the test regenerates: x = x * 69069 + 1 (mod 2^32),
# one byte (bits 16..23) per step.
lcg() { # count seed
    awk -v n="$1" -v s="$2" 'BEGIN {
        for (i = 0; i < n; i++) { s = (s * 69069 + 1) % 4294967296; printf "%c", int(s / 65536) % 256 }
    }'
}

tree() { # directory
    mkdir -p "$1" && cd "$1"
    printf 'hello ubifs\n' > hello.txt
    : > empty
    awk 'BEGIN { for (i = 0; i < 12000; i++) printf "line %06d of the big file\n", i }' > big.txt
    lcg 10000 1 > random.bin
    { head -c 4096 /dev/zero | tr '\0' A; head -c 12288 /dev/zero; printf tail; } > sparse.bin
    truncate -s 1048576 holey.bin && printf end >> holey.bin
    mkdir -p dir/sub/deep && printf 'deep\n' > dir/sub/deep/file
    mkdir many
    i=0
    while [ $i -lt 300 ]; do
        printf 'file %d\n' $i > "many/$(printf 'f%03d' $i)"
        i=$((i + 1))
    done
    printf 'long\n' > "$(printf 'L%.0s' $(seq 255))"
    # Two pairs of names with equal r5 hashes (0x0896923b, 0x0b667a01).
    mkdir coll
    for n in c-vwouoge c-ecn9i6s c-mp6iwx5 c-97zrogw; do printf '%s\n' "$n" > "coll/$n"; done
    # Names that collide under the "test" key hash (first four bytes).
    for n in sameA sameB sameC; do printf '%s\n' "$n" > "coll/$n"; done
    ln -s hello.txt link
    ln -s "$(printf 'x%.0s' $(seq 200))" longlink
    mknod chr c 4 5
    mknod blk b 8 300
    mkfifo fifo
    perl -e 'use Socket; socket(my $s, PF_UNIX, SOCK_STREAM, 0) or die; bind($s, sockaddr_un("sock")) or die'
    printf 'hard\n' > hard1 && ln hard1 hard2
    printf 'utf8\n' > 'naïve ☃.txt'
    printf 'raw\n' > "$(printf 'bad\377name')"
    chown 1000:100 hello.txt
    chmod 4755 big.txt
    chmod 700 dir
    touch -d @1000000000 hello.txt
    setfattr -n user.comment -v 'a comment' hello.txt
    setfattr -n user.bin -v 0x000102ff hello.txt
    setfattr -n user.dirattr -v d dir
    cd /work
}

small() { # directory
    mkdir -p "$1/d" && cd "$1"
    printf 'hello ubifs\n' > hello.txt
    awk 'BEGIN { for (i = 0; i < 2000; i++) printf "line %06d of the big file\n", i }' > d/text.txt
    lcg 9000 2 > d/random.bin
    for n in sameA sameB sameC; do printf '%s\n' "$n" > "d/$n"; done
    ln -s d/text.txt link
    printf 'long\n' > "$(printf 'N%.0s' $(seq 200))"
    cd /work
}

tree /work/full
small /work/small

G="-m 512 -e 15872 -c 400"
for x in none lzo zlib zstd; do
    mkfs.ubifs $G -x $x -r /work/full -o /out/ubifs_$x.img
done
# "test" key hash, space fixup flag, per-node choice between LZO and zlib,
# NAND geometry with 2 KiB pages, larger fanout.
mkfs.ubifs -m 2048 -e 126976 -c 300 -k test -F -x favor_lzo -X 5 -f 16 \
    -r /work/small -o /out/ubifs_test.img
# The largest LEB UBIFS allows on a 2 MiB eraseblock with 4 KiB pages.
mkfs.ubifs -m 4096 -e 2088960 -c 400 -x lzo -r /work/small -o /out/ubifs_bigleb.img
# Enough small LEBs that the LEB properties tree takes the "big" layout.
mkfs.ubifs -m 512 -e 15872 -c 8000 -x lzo -r /work/small -o /out/ubifs_biglpt.img

# fscrypt: a v1 policy, the master key named by its descriptor.
awk 'BEGIN { for (i = 0; i < 64; i++) printf "%c", i + 1 }' > /work/key
mkfs.ubifs $G -x lzo --cipher AES-256-XTS --key /work/key --key-descriptor 0123456789abcdef \
    -r /work/full -o /out/ubifs_enc_xts.img
mkfs.ubifs $G -x zstd --cipher AES-128-CBC --padding 32 --key /work/key \
    --key-descriptor fedcba9876543210 -r /work/small -o /out/ubifs_enc_cbc.img

# Authenticated (offline-signed) images.
openssl req -new -x509 -newkey rsa:2048 -nodes -keyout /work/key.pem -out /work/cert.pem \
    -subj /CN=fstool -days 36500 2>/dev/null
for h in sha256 sha512; do
    mkfs.ubifs $G -x lzo --hash-algo $h --auth-key /work/key.pem --auth-cert /work/cert.pem \
        -r /work/small -o /out/ubifs_auth_$h.img
done
chmod a+rw /out/*.img
EOF

for f in "$out"/ubifs_*.img; do
    zstd -q -19 -f "$f" -o "$root/tests/$(basename "$f").zst"
done
rm -rf "$out"

#!/bin/sh
# Build the makefs-made fixtures of tests/ufs.rs. Run as root inside a
# Linux container, never on the host:
#
#   docker run --rm -v "$PWD/tests:/out" debian:trixie-slim \
#       sh /out/ufs_mkfixtures.sh /out
#
# Tools: makefs 20190105-3+b1 (Debian trixie, the MirBSD/NetBSD makefs),
# zstd 1.5.7.
set -eu
out=${1:?output directory}
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends makefs zstd perl >/dev/null

work=$(mktemp -d)
cd "$work" || exit 1

# ---- the tree every small image holds --------------------------------
mkdir -p tree && cd tree || exit 1
printf 'hello ufs\n' > hello.txt
: > empty
printf x > tiny
# One full block and a two-fragment tail (bsize 4096, fsize 512).
awk 'BEGIN{for(i=0;i<625;i++) printf "%07d\n", i}' > frag.bin
# 12 direct blocks hold 49152 bytes: this one needs the single indirect.
awk 'BEGIN{for(i=0;i<6400;i++) printf "%07d\n", i}' > indirect.bin
mkdir -p dir/sub/deep emptydir many dev
printf 'deep file\n' > dir/sub/deep/leaf.txt
i=0
while [ $i -lt 100 ]; do
    printf '%d\n' $i > "many/file-with-a-rather-long-name-to-fill-blocks-$(printf %03d $i)"
    i=$((i + 1))
done
LONG=$(head -c 255 /dev/zero | tr '\0' 'L')
printf 'long name\n' > "$LONG"
ln -s hello.txt short-link
ln -s "$(head -c 59 /dev/zero | tr '\0' 'a')" sym59
ln -s "$(head -c 60 /dev/zero | tr '\0' 'b')" sym60
ln -s "$(head -c 119 /dev/zero | tr '\0' 'c')" sym119
ln -s "$(head -c 120 /dev/zero | tr '\0' 'd')" sym120
ln -s "/long/$(head -c 394 /dev/zero | tr '\0' 'e')" long-link
printf 'linked\n' > hard1
ln hard1 hard2
ln hard1 dir/hard3
mknod dev/null c 1 3
mknod dev/sda b 8 0
mknod dev/big c 200 513
mkfifo dev/fifo
printf 'owned\n' > owned
chown 1000:2000 owned
chmod 4750 owned
printf 'wide ids\n' > wide
chown 100000:200000 wide
chmod 600 wide
chmod 1777 emptydir
touch -d '2001-02-03 04:05:06 UTC' hello.txt
touch -h -d '2010-10-10 10:10:10 UTC' short-link
cd ..

# ---- one file reaching the double indirect block ---------------------
# Every 4096-byte block starts with its own index; the rest is zero so
# the image compresses. UFS1 (1024 pointers per block) needs more than
# 1036 blocks, UFS2 (512) more than 524.
mkdir big
perl -e 'for $i (0..1099) { print pack("a16 x4080", sprintf("block %08d\n", $i)) }' \
    > big/double.bin
printf 'beside\n' > big/small.txt

for v in 1 2; do
    for e in le be; do
        makefs -t ffs -B $e -o version=$v,bsize=4096,fsize=512,density=1024 -s 224k \
            "ufs_v${v}_${e}.img" tree
        makefs -t ffs -B $e -o version=$v,bsize=4096,fsize=512 \
            "big_v${v}_${e}.img" big
        zstd -q -19 -f "big_v${v}_${e}.img" -o "$out/ufs_big_v${v}_${e}.img.zst"
        cp "ufs_v${v}_${e}.img" "$out/"
    done
done
# 8 KiB blocks with 1 KiB fragments, the classic FFS geometry.
makefs -t ffs -B le -o version=1,bsize=8192,fsize=1024,density=2048 -s 288k "$out/ufs_v1_8k.img" tree
ls -l "$out"/ufs_*
cd / && rm -rf "$work"

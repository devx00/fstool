#!/bin/sh
# Regenerates tests/btrfs_*.pack.zst. Runs ONLY inside a privileged Linux
# container (never on a macOS host):
#
#   docker run --rm --privileged -v /lib/modules:/lib/modules:ro -v /dev:/dev \
#       -v "$PWD/tests:/out" IMAGE sh /out/btrfs_mkfixtures.sh
#
# IMAGE = debian:trixie-slim + btrfs-progs attr python3 python3-zstandard
# kmod util-linux. Used: btrfs-progs v6.14, kernel 6.8.0-100-generic.
set -eu
[ "$(uname -s)" = Linux ] || exit 1
modprobe btrfs 2>/dev/null || true
W=/work-btrfs-fixtures
M=/mnt/fx
mkdir -p "$W" "$M"
cd "$W" || exit 1

cat > gen.py <<'PY'
import sys
def text(seed, n):
    out = bytearray()
    i = 0
    while len(out) < n:
        out += b"seed %05d line %09d the quick brown fox jumps over the dog.\n" % (seed, i)
        i += 1
    return bytes(out[:n])
def noise(seed, n):
    x = (seed * 0x9E3779B97F4A7C15 + 1) & 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while len(out) < n:
        x ^= (x << 13) & 0xFFFFFFFFFFFFFFFF
        x ^= x >> 7
        x ^= (x << 17) & 0xFFFFFFFFFFFFFFFF
        out += x.to_bytes(8, "little")
    return bytes(out[:n])
def mixed(seed, n):
    out = bytearray()
    r = noise(seed, (n // 64 + 1) * 4)
    i = 0
    while len(out) < n:
        out += b"mixed %05d %s row %09d lorem ipsum dolor sit amet consectetur\n" % (seed, r[i*4:i*4+4].hex().encode(), i)
        i += 1
    return bytes(out[:n])
if __name__ == "__main__":
    kind, seed, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    sys.stdout.buffer.write({"text": text, "noise": noise, "mixed": mixed}[kind](seed, n))
PY
cat > pack.py <<'PY'
import sys, struct, zstandard
out, devs = sys.argv[1], sys.argv[2:]
raw = bytearray(b"FSTPACK1" + struct.pack("<I", len(devs)))
zero = bytes(4096)
for path in devs:
    blocks = []
    with open(path, "rb") as f:
        f.seek(0, 2); size = f.tell(); f.seek(0)
        off = 0
        while True:
            b = f.read(4096)
            if not b: break
            if b != zero[:len(b)]:
                blocks.append((off, b.ljust(4096, b"\0")))
            off += len(b)
    raw += struct.pack("<QI", size, len(blocks))
    for off, b in blocks:
        raw += struct.pack("<Q", off) + b
open(out, "wb").write(zstandard.ZstdCompressor(level=19).compress(bytes(raw)))
print(out, len(raw), "->", len(open(out, "rb").read()))
PY
g() { python3 gen.py "$@"; }
pack() { name=$1; shift; python3 pack.py "/out/btrfs_$name.pack.zst" "$@"; }
LOOPS=""
attach() { L=$(losetup -f --show "$1"); LOOPS="$LOOPS $L"; }
detach() { for l in $LOOPS; do losetup -d "$l" || true; done; LOOPS=""; }
trap 'umount "$M" 2>/dev/null || true; detach' EXIT

# Files common to most volumes.
populate() {
    d=$1
    mkdir -p "$d/dir/sub"
    g text 1 448000 > "$d/big.txt"
    g noise 2 20000 > "$d/noise.bin"
    g text 3 900 > "$d/dir/small.txt"
    printf 'hello\n' > "$d/dir/sub/hello"
    ln -s dir/small.txt "$d/link"
}

# ---- codecs: zlib, LZO, zstd; inline, regular, partial, prealloc, holes,
# ---- special files, attributes, xattrs.
truncate -s 256M codecs.img
mkfs.btrfs -q -L codecs codecs.img
attach codecs.img
mount -o compress-force=zlib "$L" "$M"
for c in zlib lzo zstd; do
    mount -o remount,compress-force=$c "$M"
    mkdir "$M/$c"
    g text 10 1000 > "$M/$c/inline.txt"
    g text 11 300000 > "$M/$c/big.txt"
    g mixed 12 200000 > "$M/$c/mixed.txt"
    g noise 13 20000 > "$M/$c/noise.bin"
    # Partially referenced compressed extents: rewrite the middle.
    g text 14 262144 > "$M/$c/partial.txt"
    sync
    g text 15 8192 | dd of="$M/$c/partial.txt" bs=4096 seek=10 conv=notrunc status=none
    sync
done
mount -o remount,compress=no "$M"
mkdir "$M/plain"
g noise 20 100000 > "$M/plain/noise.bin"
g text 21 131072 > "$M/plain/partial.txt"
sync
g text 22 4096 | dd of="$M/plain/partial.txt" bs=4096 seek=7 conv=notrunc status=none
# Preallocated extent with 10000 written bytes at 100000.
fallocate -l 1048576 "$M/plain/prealloc.bin"
sync
g text 23 10000 | dd of="$M/plain/prealloc.bin" bs=1 seek=100000 conv=notrunc status=none
# Holes: data, 1 MiB hole, data, then a truncated tail.
g text 24 8192 > "$M/plain/sparse.bin"
g text 25 8192 | dd of="$M/plain/sparse.bin" bs=4096 seek=258 conv=notrunc status=none
truncate -s 1500000 "$M/plain/sparse.bin"
: > "$M/plain/empty"
ln -s plain/noise.bin "$M/link"
ln -s "$(printf 'x%.0s' $(seq 1 200))/target" "$M/longlink"
ln "$M/plain/noise.bin" "$M/hardlink"
mkfifo "$M/fifo"
mknod "$M/chr" c 7 5
mknod "$M/blk" b 259 70000
python3 -c "import socket; socket.socket(socket.AF_UNIX).bind('$M/sock')"
g text 26 100 > "$M/$(printf 'n%.0s' $(seq 1 255))"
g text 27 5000 > "$M/attrs.txt"
chown 1234:4321 "$M/attrs.txt"
chmod 4751 "$M/attrs.txt"
touch -a -d @1500000000 "$M/attrs.txt"
touch -m -d @1600000000 "$M/attrs.txt"
setfattr -n user.one -v first "$M/attrs.txt"
setfattr -n user.big -v "$(g text 28 3000 | tr '\n' '|')" "$M/attrs.txt"
setfattr -n user.dir -v on-a-directory "$M/plain"
stat -c '%n ino=%i mode=%a uid=%u gid=%g nlink=%h size=%s rdev=%t,%T atime=%X mtime=%Y ctime=%Z' \
    "$M" "$M/attrs.txt" "$M/chr" "$M/blk" "$M/hardlink" "$M/fifo" "$M/sock" "$M/link" "$M/plain"
umount "$M"; detach
btrfs check codecs.img >/dev/null 2>&1
btrfs inspect-internal dump-super codecs.img | grep -E 'incompat_flags|csum_type|nodesize'
pack codecs codecs.img

# ---- small: xxhash, 4 KiB nodes, explicit hole extents, no skinny
# ---- metadata, no free-space-tree; three-level fs tree; fragmented file.
truncate -s 256M small.img
mkfs.btrfs -q -L small -n 4096 -m single -d single --csum xxhash \
    -O ^no-holes,^skinny-metadata,^free-space-tree small.img
attach small.img
mount "$L" "$M"
mkdir "$M/bigdir"
i=0
while [ $i -lt 2500 ]; do : > "$M/bigdir/file-$i"; i=$((i + 1)); done
g text 30 77 > "$M/bigdir/file-1234"
# 300 extents, written back to front so that none merge.
g text 31 1228800 > frag.src
python3 - "$M/frag.bin" <<'PY'
import os, sys
src = open("frag.src", "rb").read()
fd = os.open(sys.argv[1], os.O_CREAT | os.O_WRONLY)
for i in reversed(range(0, 300, 2)):
    os.pwrite(fd, src[i * 4096:(i + 1) * 4096], i * 4096)
    os.fsync(fd)
os.close(fd)
PY
truncate -s 1228800 "$M/frag.bin"
g text 32 8192 > "$M/sparse.bin"
g text 33 8192 | dd of="$M/sparse.bin" bs=4096 seek=100 conv=notrunc status=none
umount "$M"; detach
btrfs check small.img >/dev/null 2>&1
btrfs inspect-internal dump-super small.img | grep -E 'incompat_flags|csum_type|nodesize'
btrfs inspect-internal dump-tree -t 5 small.img | grep -m1 -E '^(node|leaf) '
pack small small.img

# ---- rootdir volumes straight from mkfs.btrfs --rootdir (never mounted).
mkdir src
populate src
mkfs.btrfs -q -L mixed -M --csum sha256 --rootdir src --shrink mixed.img
btrfs inspect-internal dump-super mixed.img | grep -E 'incompat_flags|csum_type|nodesize'
pack mixed mixed.img
mkfs.btrfs -q -L blake -n 65536 --csum blake2 -O block-group-tree --compress zstd \
    --rootdir src --shrink blake.img
btrfs inspect-internal dump-super blake.img | grep -E 'incompat_flags|compat_ro_flags|csum_type|nodesize'
pack blake blake.img

# ---- subvolumes, snapshots, a non-top-level default subvolume.
truncate -s 256M subvol.img
mkfs.btrfs -q -L subvol subvol.img
attach subvol.img
mount "$L" "$M"
g text 40 500 > "$M/top.txt"
btrfs subvolume create "$M/sv1"
mkdir -p "$M/sv1/d" "$M/snaps/deep"
g text 41 70000 > "$M/sv1/a.txt"
g text 42 300 > "$M/sv1/d/b.txt"
btrfs subvolume create "$M/sv1/d/nested"
g text 43 400 > "$M/sv1/d/nested/n.txt"
sync
btrfs subvolume snapshot -r "$M/sv1" "$M/snaps/sv1-ro"
btrfs subvolume snapshot "$M/sv1" "$M/snaps/deep/sv1-rw"
g text 44 60000 > "$M/sv1/a.txt"
g text 45 200 > "$M/sv1/new.txt"
g text 46 100 > "$M/snaps/deep/sv1-rw/only-in-rw.txt"
btrfs subvolume create "$M/other"
g text 47 100 > "$M/other/o.txt"
btrfs subvolume set-default "$M/sv1"
sync
btrfs subvolume list -a -p -u -q "$M"
btrfs subvolume get-default "$M"
umount "$M"; detach
pack subvol subvol.img

# ---- unreplayed tree log: the image is copied while mounted, right
# ---- after an fsync and before the next transaction commit.
truncate -s 256M log.img
mkfs.btrfs -q -L log log.img
attach log.img
mount "$L" "$M"
g text 50 5000 > "$M/committed.txt"
sync
python3 - "$M/fsynced.txt" <<'PY'
import os, sys
fd = os.open(sys.argv[1], os.O_CREAT | os.O_WRONLY)
os.write(fd, b"only in the log\n")
os.fsync(fd)
os.close(fd)
PY
cp --sparse=always log.img logcopy.img
umount "$M"; detach
btrfs inspect-internal dump-super logcopy.img | grep -E '^log_root\s'
pack log logcopy.img

# ---- multi-device profiles.
multi() {
    name=$1; n=$2; shift 2
    devs=""; loops=""
    i=1
    while [ $i -le "$n" ]; do
        truncate -s 256M "$name-$i.img"
        devs="$devs $name-$i.img"
        attach "$name-$i.img"; loops="$loops $L"
        i=$((i + 1))
    done
    # shellcheck disable=SC2086
    mkfs.btrfs -q -f -L "$name" "$@" $loops
    opts=""
    for l in $loops; do btrfs device scan "$l" >/dev/null; opts="$opts,device=$l"; done
    mount -o "${opts#,}" "$L" "$M"
    populate "$M"
    umount "$M"; detach
    btrfs inspect-internal dump-tree -t 3 "$name-1.img" | grep -E 'type (DATA|METADATA|SYSTEM)' | sort | uniq -c
    # shellcheck disable=SC2086
    pack "$name" $devs
}
multi dup 1 -d dup -m dup
multi raid0 3 -d raid0 -m raid0
multi raid1 2 -d raid1 -m raid1
multi raid1c3 3 -d raid1c3 -m raid1c3
multi raid1c4 4 -d raid1c4 -m raid1c4
multi raid10 4 -d raid10 -m raid10
multi raid5 3 -d raid5 -m raid5
multi raid6 4 -d raid6 -m raid6
ls -l /out/btrfs_*.pack.zst

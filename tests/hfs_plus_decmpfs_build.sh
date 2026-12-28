#!/bin/sh
# Builds tests/hfs_plus_decmpfs_volume.simg, the fixture of
# tests/hfs_plus_decmpfs.rs. Linux only; run as root INSIDE a privileged
# container or VM, never on a macOS host:
#
#   docker run --rm --privileged -v "$PWD/tests:/t" IMAGE sh /t/hfs_plus_decmpfs_build.sh /t
#
# IMAGE needs: hfsprogs (mkfs.hfsplus), attr (setfattr), python3, gcc,
# make, git, android-sdk-libsparse-utils (img2simg), and a kernel with the
# hfsplus driver (`modprobe hfsplus`, or `insmod` of the hfsplus.ko from
# the linux-modules-extra package matching the running kernel).
#
# What makes the volume:
#   * mkfs.hfsplus (hfsprogs) formats it; the Linux hfsplus driver creates
#     every file, the attributes B-tree and each `com.apple.decmpfs`
#     record (written as the xattr `osx.com.apple.decmpfs`).
#   * hfs_plus_decmpfs_pack.c produces the attribute and resource-fork
#     bytes, with the LZFSE reference implementation as the compressor.
#   * Linux can neither write a resource fork nor set UF_COMPRESSED
#     (ownerFlags 0x20). The resource-fork bytes are therefore written
#     by the driver as the file's DATA fork, and the python step at the
#     end walks the catalog B-tree of the unmounted image and, in the
#     record of each compressed file, swaps the two 80-byte fork
#     descriptors (the data fork becomes the resource fork, the data
#     fork is left empty) and sets the UF_COMPRESSED bit. Allocation
#     bitmap, B-trees and counters stay exactly as the driver wrote
#     them; fsck.hfsplus checks the result.
#   * img2simg turns the 4 MiB image into an Android sparse image.
set -eu
out=$1
work=$(mktemp -d)
cd "$work" || exit 1

LZFSE_REV=e634ca58b4821d9f3d560cdc6df5dec02ffc93fd
if [ ! -d /opt/lzfse ]; then
    git clone -q https://github.com/lzfse/lzfse /opt/lzfse
fi
git -C /opt/lzfse checkout -q "$LZFSE_REV"
make -s -C /opt/lzfse
gcc -O1 -Wall -I/opt/lzfse/src -o pack "$out/hfs_plus_decmpfs_pack.c" /opt/lzfse/build/bin/liblzfse.a

# The file contents; tests/hfs_plus_decmpfs.rs regenerates the same bytes.
mkdir src
python3 - <<'EOF'
def text(n):
    out = bytearray()
    i = 0
    while len(out) < n:
        out += b"%07d decmpfs fixture line; the quick brown fox jumps over the lazy dog\n" % i
        i += 1
    return bytes(out[:n])

def cyc(n):
    return bytes(i % 251 for i in range(n))

def noise(n, seed):
    x, out = seed, bytearray()
    for _ in range(n):
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        out.append((x >> 8) & 0xFF)
    return bytes(out)

files = {
    "empty": b"",
    "inline_text": text(700),
    "inline_raw": noise(300, 1),
    "inline_big": cyc(60000),
    "rsrc_one": text(20000),
    "rsrc_64k": text(65536),
    "rsrc_64k1": text(65537),
    "rsrc_128k": text(131072),
    "rsrc_multi": text(65536) + noise(65536, 2) + cyc(65536) + text(3392),
    "rsrc_rawtail": cyc(65536) + noise(1500, 3),
    "plain.txt": text(5000),
}
for name, data in files.items():
    open("src/" + name, "wb").write(data)
EOF

truncate -s 4M volume.img
mkfs.hfsplus -b 512 -v decmpfs volume.img
mkdir mnt
mount -t hfsplus -o loop volume.img mnt

: > cnids
for codec in lzvn lzfse; do
    mkdir "mnt/$codec"
    for name in empty empty_bare empty_rsrc inline_text inline_raw inline_big \
        rsrc_one rsrc_64k rsrc_64k1 rsrc_128k rsrc_multi rsrc_rawtail; do
        case $name in
            empty_bare) kind=bare src=empty ;;
            empty_rsrc) kind=rsrc src=empty ;;
            rsrc_*) kind=rsrc src=$name ;;
            *) kind=inline src=$name ;;
        esac
        echo "$codec/$name"
        ./pack "$codec" "$kind" "src/$src" xattr rsrc
        f="mnt/$codec/$name"
        : > "$f"
        setfattr -n osx.com.apple.decmpfs -v "0x$(od -An -v -tx1 xattr | tr -d ' \n')" "$f"
        if [ -s rsrc ]; then
            cat rsrc > "$f" # becomes the resource fork below
        fi
        stat -c %i "$f" >> cnids
    done
done
cp src/plain.txt mnt/plain.txt
ln -s plain.txt mnt/link
# Attributes to assert on.
chown 501:20 mnt/lzvn/rsrc_multi mnt/lzfse/inline_text
chmod 0640 mnt/lzvn/rsrc_multi
chmod 0755 mnt/lzfse/inline_text
touch -d '2021-03-04 05:06:07 UTC' mnt/lzvn/rsrc_multi mnt/lzfse/inline_text
setfattr -n user.note -v 'kept beside decmpfs' mnt/lzvn/rsrc_multi
sync
umount mnt

python3 - <<'EOF'
import struct

cnids = {int(l) for l in open("cnids")}
img = bytearray(open("volume.img", "rb").read())
vh = 1024
assert img[vh:vh + 2] == b"H+"
block_size = struct.unpack_from(">I", img, vh + 40)[0]
# Catalog fork: logicalSize, clumpSize, totalBlocks, 8 x (start, count).
fork = vh + 272
total = struct.unpack_from(">I", img, fork + 12)[0]
spans, have = [], 0
for i in range(8):
    start, count = struct.unpack_from(">II", img, fork + 16 + 8 * i)
    spans.append((start * block_size, count * block_size))
    have += count
assert have == total, "catalog needs the extents overflow file"

def at(off):
    """Image offset of byte `off` of the catalog file."""
    for base, length in spans:
        if off < length:
            return base + off
        off -= length
    raise ValueError(off)

node_size = struct.unpack_from(">H", img, at(14 + 18))[0]
node = struct.unpack_from(">I", img, at(14 + 10))[0]  # firstLeafNode
patched = set()
while node:
    raw = bytes(img[at(node * node_size + i)] for i in range(node_size))
    flink, _, kind, _, nrecs = struct.unpack_from(">IIbBH", raw, 0)
    assert kind == -1, "not a leaf node"
    for r in range(nrecs):
        rec = struct.unpack_from(">H", raw, node_size - 2 * (r + 1))[0]
        key_len = struct.unpack_from(">H", raw, rec)[0]
        data = rec + 2 + key_len + (key_len & 1)
        if struct.unpack_from(">H", raw, data)[0] != 2:  # kHFSPlusFileRecord
            continue
        cnid = struct.unpack_from(">I", raw, data + 8)[0]
        if cnid in cnids:
            # HFSPlusBSDInfo at +32: ownerID, groupID, adminFlags, ownerFlags.
            img[at(node * node_size + data + 41)] |= 0x20  # UF_COMPRESSED
            # dataFork at +88, resourceFork at +168, 80 bytes each.
            forks = raw[data + 88:data + 248]
            assert forks[80:] == bytes(80), "already has a resource fork"
            blocks = struct.unpack_from(">I", forks, 12)[0]
            inline = sum(struct.unpack_from(">I", forks, 20 + 8 * i)[0] for i in range(8))
            assert blocks == inline, "fork needs the extents overflow file"
            for i, b in enumerate(forks[80:] + forks[:80]):
                img[at(node * node_size + data + 88 + i)] = b
            patched.add(cnid)
    node = flink
assert patched == cnids, (patched, cnids)
open("volume.img", "wb").write(img)
print("UF_COMPRESSED set on", len(patched), "files")
EOF

fsck.hfsplus -n volume.img || echo "fsck.hfsplus exit $?"
img2simg volume.img "$out/hfs_plus_decmpfs_volume.simg"
ls -l "$out/hfs_plus_decmpfs_volume.simg"
cd / && rm -rf "$work"

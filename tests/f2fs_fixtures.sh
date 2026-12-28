#!/bin/sh
# Builds the F2FS read fixtures `tests/f2fs_*.img.zst` and the expectation
# files next to them. Runs INSIDE a privileged Linux container whose kernel
# has f2fs with compression + encryption (never on a macOS host):
#
#   docker run --rm -i --privileged -v /lib/modules:/lib/modules:ro IMAGE \
#       sh -s < tests/f2fs_fixtures.sh > f2fs_fixtures.tar
#
# IMAGE: ubuntu:24.04 + f2fs-tools 1.16.0 (mkfs.f2fs, fsck.f2fs), fscryptctl
# v1.2.0 (built from github.com/google/fscryptctl), python3, zstd, attr, acl,
# f2fs.ko from linux-modules-extra-6.8.0-100-generic under /f2fsmod (the
# colima VM kernel ships without the module), and /usr/local/bin/sload-comp:
# fsck.f2fs of f2fs-tools v1.16.0 built from git.kernel.org with liblzo2 and
# liblz4 (Ubuntu's sload.f2fs has no codec compiled in and silently stores
# files uncompressed). Kernel 6.8.0-100-generic,
# aarch64, 4 KiB pages.
#
# stdout is a tar of the results; progress goes to stderr.
set -e
exec 3>&1 1>&2

W=/tmp/f2fsfix
rm -rf "$W"
mkdir -p "$W/out" "$W/m"
cd "$W" || exit 1

if ! grep -qw f2fs /proc/filesystems; then
    modprobe lz4hc_compress || true
    zstd -dq /f2fsmod/f2fs.ko.zst -o "$W/f2fs.ko"
    insmod "$W/f2fs.ko"
fi
for m in adiantum hctr2 essiv cts xts sm4-generic sm4_generic; do modprobe "$m" 2>/dev/null || true; done

# ---------------------------------------------------------------------
# Deterministic file contents, mirrored by tests/f2fs.rs.
# ---------------------------------------------------------------------
cat > "$W/gen.py" <<'PY'
import os, struct, fcntl, socket, sys

def text(seed, n):
    out = bytearray(); i = 0
    while len(out) < n:
        out += b"%08d:%d:the quick brown fox jumps over the lazy dog\n" % (i, seed); i += 1
    return bytes(out[:n])

def noise(seed, n):
    x = (seed * 2654435761 + 1) & 0xFFFFFFFF
    out = bytearray()
    while len(out) < n:
        x ^= (x << 13) & 0xFFFFFFFF; x ^= x >> 17; x ^= (x << 5) & 0xFFFFFFFF
        out += struct.pack("<I", x)
    return bytes(out[:n])

_fill = {}
def blocky(seed, n):
    """4 KiB blocks: an 8-digit block counter, then a seed-dependent filler."""
    if seed not in _fill:
        _fill[seed] = bytes((j * 7 + seed) % 251 for j in range(4088))
    out = bytearray(); k = 0
    while len(out) < n:
        out += b"%08d" % k + _fill[seed]; k += 1
    return bytes(out[:n])

def zeroy(seed, n):
    """blocky() with zero runs: every third block all zero after its counter,
    the others zero over [1000, 3000)."""
    b = bytearray(blocky(seed, n))
    for k in range(0, (n + 4095) // 4096):
        s = k * 4096
        if k % 3 == 1:
            lo, hi = s + 8, s + 4096
        else:
            lo, hi = s + 1000, s + 3000
        hi = min(hi, n)
        if lo < hi:
            b[lo:hi] = bytes(hi - lo)
    return bytes(b)

def chunky(seed, n):
    """64 KiB chunks: a little-endian chunk counter, then text()."""
    body = text(seed, 65536 - 8)
    out = bytearray(); k = 0
    while len(out) < n:
        out += struct.pack("<Q", k) + body; k += 1
    return bytes(out[:n])

def put(path, data, mtime=None):
    with open(path, "wb") as f:
        f.write(data)
    if mtime is not None:
        os.utime(path, (mtime, mtime))

# ---- fscrypt ioctls -------------------------------------------------
FS_IOC_SET_ENCRYPTION_POLICY = 0x800C6613
FS_IOC_ADD_ENCRYPTION_KEY = 0xC0506617

def add_key(mnt, raw, descriptor=None):
    """Returns the 16-byte identifier for a v2 key."""
    if descriptor is None:
        spec = struct.pack("<II32s", 2, 0, b"")
    else:
        spec = struct.pack("<II32s", 1, 0, descriptor)
    arg = bytearray(spec + struct.pack("<II32s", len(raw), 0, b"") + raw)
    fd = os.open(mnt, os.O_RDONLY)
    try:
        fcntl.ioctl(fd, FS_IOC_ADD_ENCRYPTION_KEY, arg)
    finally:
        os.close(fd)
    return bytes(arg[8:24])

def set_policy(path, version, contents, filenames, flags, keyref):
    if version == 1:
        arg = struct.pack("<BBBB8s", 0, contents, filenames, flags, keyref)
    else:
        arg = struct.pack("<BBBB4s16s", 2, contents, filenames, flags, b"", keyref)
    fd = os.open(path, os.O_RDONLY)
    try:
        fcntl.ioctl(fd, FS_IOC_SET_ENCRYPTION_POLICY, arg)
    finally:
        os.close(fd)

def stat_line(root, rel):
    st = os.lstat(os.path.join(root, rel))
    return "stat|%s|%o|%d|%d|%d|%d|%d|%d|%d|%d|%d" % (
        rel, st.st_mode, st.st_uid, st.st_gid, st.st_nlink, st.st_size,
        int(st.st_mtime), os.major(st.st_rdev), os.minor(st.st_rdev), st.st_ino, st.st_blocks)

def xattr_lines(root, rel):
    p = os.path.join(root, rel)
    return ["xattr|%s|%s|%s" % (rel, n, os.getxattr(p, n, follow_symlinks=False).hex())
            for n in sorted(os.listxattr(p, follow_symlinks=False))]
PY

mnt() { # image, mount options
    mount -o "loop,$2" "$1" "$W/m"
}

# ---------------------------------------------------------------------
# 1. f2fs-tools only: mkfs.f2fs + sload.f2fs -c, one image per codec.
#    sload.f2fs 1.16.0 implements lzo and lz4 only ("Unknown compression
#    algorithm" for zstd and lzo-rle); those two come from the kernel below.
#    The tool picks its mode from argv[0], hence the symlink.
ln -s /usr/local/bin/sload-comp "$W/sload.f2fs"
# ---------------------------------------------------------------------
mkdir -p "$W/src/sub/deep" "$W/src/many"
python3 - <<PY
import sys; sys.path.insert(0, "$W")
from gen import *
s = "$W/src/"
put(s + "hello.txt", b"hello, f2fs\n")
put(s + "blocky.bin", blocky(11, 300000))
put(s + "text.bin", text(12, 70000))
put(s + "noise.bin", noise(13, 20000))
put(s + "tail.bin", blocky(14, 4096 * 9 + 123))
put(s + "sub/deep/leaf.txt", text(15, 5000))
put(s + "n" * 255, b"long name\n")
for i in range(40):
    put(s + "many/entry_%03d" % i, b"%d\n" % i)
os.symlink("hello.txt", s + "link")
os.symlink("sub/deep/leaf.txt", s + "sub/uplink")
PY
for cfg in "lzo 2 " "lz4 3 -r"; do
    set -- $cfg
    img="$W/sload_$1.img"
    truncate -s 96M "$img"
    mkfs.f2fs -q -f -l "sload-$1" -O extra_attr,inode_checksum,compression,encrypt,casefold -C utf8 "$img"
    "$W/sload.f2fs" -f "$W/src" -c -a "$1" -L "$2" $3 "$img" >/dev/null
    fsck.f2fs "$img" >/dev/null || echo "fsck sload_$1: $?"
    zstd -19 -q "$img" -o "$W/out/f2fs_sload_$1.img.zst"
done

# ---------------------------------------------------------------------
# 2. Kernel-written plain + compressed image.
# ---------------------------------------------------------------------
K="$W/kernel.img"
truncate -s 64M "$K"
mkfs.f2fs -q -f -l kernel -O extra_attr,inode_checksum,inode_crtime,flexible_inline_xattr,compression,encrypt,casefold -C utf8 "$K"

mnt "$K" "compress_algorithm=lzo,compress_log_size=2"
python3 - <<PY
import sys; sys.path.insert(0, "$W")
from gen import *
m = "$W/m/"
os.mkdir(m + "plain")
p = m + "plain/"
put(p + "hello.txt", b"hello, f2fs\n", 1234567890)
put(p + "empty", b"")
put(p + "direct.bin", text(2, 100000), 1500000000)
# Sparse file with data behind every level of the node tree: the inode's
# own addresses, a direct node, both indirect trees, the double-indirect tree.
with open(p + "sparse.bin", "wb") as f:
    for i, off in enumerate([0, 5 << 20, 20 << 20, 4300 << 20, 9000 << 20]):
        f.seek(off); f.write(text(20 + i, 8192))
    f.truncate((9000 << 20) + (1 << 20))
os.symlink("hello.txt", p + "link")
os.symlink("t/" * 1900 + "end", p + "longlink")
os.link(p + "hello.txt", p + "hard")
os.mkfifo(p + "fifo", 0o640)
os.mknod(p + "chr", 0o020600, os.makedev(4, 5))
os.mknod(p + "blk", 0o060660, os.makedev(8, 300))
s = socket.socket(socket.AF_UNIX); s.bind(p + "sock"); s.close()
put(p + "owned", b"owned\n", 1000000000)
os.chown(p + "owned", 1000, 2000); os.chmod(p + "owned", 0o4755)
put(p + "n" * 255, b"long name\n")
put(p + "xattr.txt", b"xattrs\n")
os.setxattr(p + "xattr.txt", "user.small", b"v")
os.setxattr(p + "xattr.txt", "user.big", noise(31, 3000))
os.setxattr(p + "xattr.txt", "trusted.t", b"trusted value")
os.setxattr(p + "xattr.txt", "security.fstool", b"sec")
os.mkdir(p + "many")
for i in range(400):
    put(p + "many/file_%04d" % i, b"")
os.mkdir(m + "cf")
PY
setfacl -m u:1234:rw-,g:4321:r-- "$W/m/plain/xattr.txt"
setfacl -d -m u:1234:rwx "$W/m/plain/many"
chattr +F "$W/m/cf"
python3 - <<PY
import sys; sys.path.insert(0, "$W")
from gen import *
put("$W/m/cf/MixedCase.TXT", b"casefolded\n")
put("$W/m/cf/lower", b"lower\n")
os.mkdir("$W/m/comp")
PY
chattr +c "$W/m/comp"
umount "$W/m"

# One file per (algorithm, cluster size, checksum) through mount options.
comp() { # name, mount options, generator, seed, size
    mnt "$K" "$2"
    python3 - <<PY
import sys; sys.path.insert(0, "$W")
from gen import *
put("$W/m/comp/$1", $3($4, $5))
PY
    sync
    umount "$W/m"
}
comp lzo_l2.bin      "compress_algorithm=lzo,compress_log_size=2"                    blocky 41 "4096*26+1500"
comp lz4_l3_chk.bin  "compress_algorithm=lz4,compress_log_size=3,compress_chksum"    blocky 42 "4096*40+7"
comp lz4hc_l4.bin    "compress_algorithm=lz4:9,compress_log_size=4"                  blocky 43 "4096*50"
comp zstd_l5_chk.bin "compress_algorithm=zstd:10,compress_log_size=5,compress_chksum" blocky 44 "4096*70+1"
comp lzorle_l6.bin   "compress_algorithm=lzo-rle,compress_log_size=6"                zeroy  45 "4096*150+99"
comp lzo_l7.bin      "compress_algorithm=lzo,compress_log_size=7"                    blocky 46 "4096*260"
comp zstd_l8.bin     "compress_algorithm=zstd,compress_log_size=8"                   blocky 47 "4096*520+4000"
comp lzorle_l2_chk.bin "compress_algorithm=lzo-rle,compress_log_size=2,compress_chksum" zeroy 48 "4096*21"
comp released.bin    "compress_algorithm=lz4,compress_log_size=2"                    blocky 49 "4096*16"

# Partially compressed files: an incompressible cluster (stored raw) and a
# block rewritten inside an already compressed cluster of lzo_l2.bin; then
# give back the reserved blocks of released.bin.
mnt "$K" "compress_algorithm=lzo,compress_log_size=2"
python3 - <<PY
import sys; sys.path.insert(0, "$W")
from gen import *
with open("$W/m/comp/lzo_l2.bin", "r+b") as f:
    f.seek(4096 * 8); f.write(noise(51, 4096 * 4))      # cluster 2 -> raw
    f.flush(); os.fsync(f.fileno())
with open("$W/m/comp/lzo_l2.bin", "r+b") as f:
    f.seek(4096 * 17 + 100); f.write(b"REWRITTEN" * 10)  # inside cluster 4
fd = os.open("$W/m/comp/released.bin", os.O_RDONLY)
buf = bytearray(8)
fcntl.ioctl(fd, 0x8008F512, buf)    # F2FS_IOC_RELEASE_COMPRESS_BLOCKS
os.close(fd)
sys.stderr.write("released blocks: %d\n" % struct.unpack("<Q", buf)[0])
PY
sync
umount "$W/m"

# Inode layouts other than the default 50 inline xattr slots
# (flexible_inline_xattr): a 120-slot area, and none at all.
mnt "$K" "inline_xattr_size=120"
python3 - <<PY
import sys; sys.path.insert(0, "$W")
from gen import *
f = "$W/m/flex/"
os.mkdir(f)
put(f + "wide.bin", blocky(52, 4096 * 800 + 17))
put(f + "small.txt", b"inline data next to a wide xattr area\n")
os.setxattr(f + "small.txt", "user.k", noise(53, 300))
os.mkdir(f + "dir")
for i in range(30):
    put(f + "dir/e_%02d" % i, b"")
PY
umount "$W/m"
mnt "$K" "noinline_xattr"
python3 - <<PY
import sys; sys.path.insert(0, "$W")
from gen import *
f = "$W/m/flex/"
put(f + "noxattr.bin", blocky(54, 4096 * 920 + 1))
os.setxattr(f + "noxattr.bin", "user.out", b"in the xattr node")
PY
umount "$W/m"

mnt "$K" "ro"
python3 - > "$W/out/f2fs_kernel_expect.txt" <<PY
import sys; sys.path.insert(0, "$W")
from gen import *
m = "$W/m"
for rel in ["plain", "plain/hello.txt", "plain/empty", "plain/direct.bin", "plain/sparse.bin",
            "plain/link", "plain/longlink", "plain/hard", "plain/fifo", "plain/chr", "plain/blk",
            "plain/sock", "plain/owned", "plain/xattr.txt", "plain/many", "plain/many/file_0399",
            "cf", "comp", "comp/lzo_l2.bin", "comp/zstd_l8.bin", "comp/released.bin",
            "flex", "flex/wide.bin", "flex/small.txt", "flex/dir", "flex/noxattr.bin"]:
    print(stat_line(m, rel))
for rel in ["plain/xattr.txt", "plain/many", "plain/hello.txt", "flex/small.txt", "flex/noxattr.bin"]:
    for l in xattr_lines(m, rel):
        print(l)
st = os.statvfs(m)
print("statfs|%d|%d|%d|%d|%d|%d|%d" % (st.f_bsize, st.f_blocks, st.f_bfree, st.f_bavail,
                                       st.f_files, st.f_ffree, st.f_namemax))
PY
umount "$W/m"
fsck.f2fs "$K" >/dev/null || echo "fsck kernel: $?"
zstd -19 -q "$K" -o "$W/out/f2fs_kernel.img.zst"

# ---------------------------------------------------------------------
# 3. Kernel-written fscrypt image.
#    v2 key: 64 bytes (i*3+1); v1 key: 64 bytes (i*5+7), descriptor
#    1122334455667788. The v2_default tree is made with fscryptctl, the
#    rest through the same ioctls from python (fscryptctl 1.x cannot set
#    v1 policies).
# ---------------------------------------------------------------------
E="$W/enc.img"
truncate -s 64M "$E"
mkfs.f2fs -q -f -l enc -O extra_attr,inode_checksum,compression,encrypt,casefold -C utf8 "$E"
mnt "$E" "compress_algorithm=lz4,compress_log_size=2"
mkdir "$W/m/enc" "$W/m/enc/v2_default"
python3 -c 'import sys; sys.stdout.buffer.write(bytes((i*3+1)&255 for i in range(64)))' > "$W/k2"
KEYID=$(fscryptctl add_key "$W/m" < "$W/k2")
echo "v2 key identifier: $KEYID"
fscryptctl set_policy --padding=16 "$KEYID" "$W/m/enc/v2_default"
fscryptctl get_policy "$W/m/enc/v2_default"
python3 - <<PY
import sys; sys.path.insert(0, "$W")
from gen import *
m = "$W/m"
k2 = bytes((i * 3 + 1) & 255 for i in range(64))
k1 = bytes((i * 5 + 7) & 255 for i in range(64))
desc = bytes.fromhex("1122334455667788")
ident = add_key(m, k2)
assert ident.hex() == "$KEYID", ident.hex()
add_key(m, k1, desc)
# name: (version, contents, filenames, flags)
policies = [
    ("v2_default",   None),
    ("v2_adiantum",  (2, 9, 9, 0x04 | 0x03)),
    ("v2_adiantum_perfile", (2, 9, 9, 0x03)),
    ("v2_lblk64",    (2, 1, 4, 0x08 | 0x02)),
    ("v2_lblk32",    (2, 1, 4, 0x10 | 0x02)),
    ("v2_aes128",    (2, 5, 6, 0x01)),
    ("v2_hctr2",     (2, 1, 10, 0x00)),
    ("v2_sm4",       (2, 7, 8, 0x02)),
    ("v1_default",   (1, 1, 4, 0x02)),
    ("v1_adiantum",  (1, 9, 9, 0x04 | 0x03)),
    ("v1_aes128",    (1, 5, 6, 0x00)),
]
made = []
for seed, (name, pol) in enumerate(policies, start=60):
    d = "%s/enc/%s" % (m, name)
    if pol is not None:
        os.mkdir(d)
        try:
            set_policy(d, pol[0], pol[1], pol[2], pol[3], desc if pol[0] == 1 else ident)
        except OSError as e:
            sys.stderr.write("SKIP %s: %s\n" % (name, e))
            os.rmdir(d)
            continue
    try:
        put(d + "/big.bin", blocky(seed, 4196))
    except OSError as e:
        sys.stderr.write("SKIP %s (write): %s\n" % (name, e))
        continue
    os.mkdir(d + "/sub")
    put(d + "/sub/nested.txt", b"nested in %s\n" % name.encode())
    os.symlink("target-of-" + name, d + "/link")
    made.append(name)
d = m + "/enc/v2_default"
put(d + "/" + "L" * 200, b"")                 # no-key name with a SHA-256 tail
os.symlink("s/" * 600 + "end", d + "/longlink")
os.mkdir(d + "/comp")
PY
chattr +c "$W/m/enc/v2_default/comp"
mkdir "$W/m/enc/v2_casefold"
fscryptctl set_policy --padding=32 "$KEYID" "$W/m/enc/v2_casefold"
chattr +F "$W/m/enc/v2_casefold"
python3 - <<PY
import sys; sys.path.insert(0, "$W")
from gen import *
d = "$W/m/enc/v2_default/comp"
put(d + "/packed.bin", blocky(80, 4096 * 12 + 5))
d = "$W/m/enc/v2_casefold"
put(d + "/MixedCase.TXT", b"folded and encrypted\n")
for i in range(300):
    put(d + "/Entry_%03d" % i, b"")
PY
sync
python3 - > "$W/out/f2fs_enc_expect.txt" <<PY
import sys; sys.path.insert(0, "$W")
from gen import *
m = "$W/m"
for name in sorted(os.listdir(m + "/enc")):
    print("dir|" + name)
    for rel in ["big.bin", "sub/nested.txt", "link"]:
        if os.path.lexists("%s/enc/%s/%s" % (m, name, rel)):
            print(stat_line(m, "enc/%s/%s" % (name, rel)))
print(stat_line(m, "enc/v2_default/longlink"))
print(stat_line(m, "enc/v2_default/comp/packed.bin"))
PY
umount "$W/m"

# The same tree with no key loaded: the kernel's no-key names.
mnt "$E" "ro"
python3 - >> "$W/out/f2fs_enc_expect.txt" <<PY
import os
m = "$W/m"
for name in sorted(os.listdir(m + "/enc")):
    d = "%s/enc/%s" % (m, name)
    for e in sorted(os.listdir(d)):
        st = os.lstat(d + "/" + e)
        print("nokey|%s|%s|%d" % (name, e, st.st_ino))
        if (st.st_mode & 0o170000) == 0o040000 and name != "v2_casefold":
            for sub in sorted(os.listdir(d + "/" + e)):
                print("nokey|%s/%s|%s|%d" % (name, e, sub, os.lstat("%s/%s/%s" % (d, e, sub)).st_ino))
PY
umount "$W/m"
fsck.f2fs "$E" >/dev/null || echo "fsck enc: $?"
zstd -19 -q "$E" -o "$W/out/f2fs_enc.img.zst"

# ---------------------------------------------------------------------
# 4. Two-device volume: mkfs.f2fs -c, filled by the kernel until the
#    data spills onto the second device.
# ---------------------------------------------------------------------
truncate -s 40M "$W/md0.img" "$W/md1.img"
L0=$(losetup -f --show "$W/md0.img")
L1=$(losetup -f --show "$W/md1.img")
mkfs.f2fs -q -f -l multidev -O extra_attr -c "$L1" "$L0"
mount "$L0" "$W/m"
python3 - <<PY
import sys; sys.path.insert(0, "$W")
from gen import *
m = "$W/m/"
put(m + "first.txt", b"on the first device\n")
for i in range(4):
    put(m + "fill_%d.bin" % i, chunky(90 + i, 9 << 20))
put(m + "last.txt", text(99, 10000))
PY
umount "$W/m"
losetup -d "$L0" "$L1"
python3 - <<PY
d = open("$W/md1.img", "rb").read()
import sys
sys.stderr.write("second device non-zero bytes: %d\n" % sum(1 for b in d if b))
PY
zstd -19 -q "$W/md0.img" -o "$W/out/f2fs_multidev_0.img.zst"
zstd -19 -q "$W/md1.img" -o "$W/out/f2fs_multidev_1.img.zst"

ls -l "$W/out"
tar -C "$W/out" -cf - . >&3
rm -rf "$W"

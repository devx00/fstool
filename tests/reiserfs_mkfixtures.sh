#!/bin/sh
# Builds the ReiserFS read fixtures `tests/reiserfs_*.img.zst` and their
# `tests/reiserfs_*.manifest` expectation files. Runs INSIDE a privileged
# Linux container (never on a macOS host); results land in /w/out:
#
#   docker run --rm -i --privileged -v "$SCRATCH":/w ubuntu:24.04 \
#       sh -s < tests/reiserfs_mkfixtures.sh
#   cp "$SCRATCH"/out/* tests/
#
# Tools: ubuntu:24.04, reiserfsprogs 3.6.27 (mkreiserfs), python3, attr,
# zstd; kernel 6.8.0-100-generic (aarch64, 4 KiB pages) with reiserfs.ko
# taken from linux-modules-extra-$(uname -r) (the driver left Linux in
# 6.13). The module is removed again at the end.
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq reiserfsprogs attr kmod zstd python3 >/dev/null 2>&1

S=/tmp/reiserfs-fixtures
OUT=/w/out
rm -rf "$S" "$OUT"
mkdir -p "$S/m" "$OUT"
cd "$S" || exit 1

if ! grep -qw reiserfs /proc/filesystems; then
    if [ ! -f /w/reiserfs.ko ]; then
        apt-get download "linux-modules-extra-$(uname -r)" >/dev/null 2>&1
        dpkg-deb --fsys-tarfile linux-modules-extra-*.deb |
            tar -xO --wildcards '*/fs/reiserfs/reiserfs.ko*' > "$S/reiserfs.ko.zst"
        zstd -dq "$S/reiserfs.ko.zst" -o /w/reiserfs.ko
        rm -f linux-modules-extra-*.deb "$S/reiserfs.ko.zst"
    fi
    insmod /w/reiserfs.ko
fi

# ---------------------------------------------------------------------
# Deterministic contents (mirrored by tests/reiserfs.rs) and the manifest
# writer, which records what the kernel driver reports for every path.
# ---------------------------------------------------------------------
cat > "$S/gen.py" <<'PY'
import os, socket, stat, sys

def text(seed, n):
    out = bytearray()
    i = 0
    while len(out) < n:
        out += b"%08d:%d:the quick brown fox jumps over the lazy dog\n" % (i, seed)
        i += 1
    return bytes(out[:n])

def put(path, data, at=0):
    with open(path, "r+b" if os.path.exists(path) else "wb") as f:
        f.seek(at)
        f.write(data)

def attempt(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except OSError as e:
        sys.stderr.write("  skipped %s%r: %s\n" % (fn.__name__, args[:2], e))

# Format 3.5 volumes hold everything in the root directory under long
# names (see the note on the kernel's directory item check below).
FLAT = False
PREFIX = b"flat-format-3.5-volume-"

def p(path):
    path = os.fsencode(path)
    if not FLAT:
        return path
    return (PREFIX + path.replace(b"/", b"-"))[:255]

def mkdir(path):
    if not FLAT:
        os.makedirs(path)

def big_name(i):
    return "big/entry-%05d-%s" % (i, "x" * (i % 40))

def populate(root, entries, huge, dense):
    os.chdir(root)
    mkdir("files")
    for n in (0, 1, 100, 511, 512, 513, 1023, 1024, 1025, 4095, 4096, 4097, 12345, 16401, 70000):
        put(p("files/f%d" % n), text(n, n))
    if dense:
        # Dense file spanning several indirect items.
        put(p("files/dense"), text(3, dense))
    # Holes: at the start of an indirect run, in the middle and at the end.
    put(p("holes.bin"), text(7, 5000))
    put(p("holes.bin"), text(8, 7000), (1 << 20) + 3)
    os.truncate(p("holes.bin"), (3 << 20) + 123)
    put(p("lead_hole.bin"), text(5, 300), 200000)
    if huge:
        # Key offsets beyond 32 bits.
        put(p("huge.bin"), b"start")
        put(p("huge.bin"), text(9, 5000), (1 << 32) + 4096 * 3 + 5)
        os.truncate(p("huge.bin"), (1 << 32) + (1 << 20))
    elif FLAT:
        # As far as a 32-bit key offset reaches.
        attempt(put, p("far.bin"), text(9, 5000), (1 << 31) - 20000)
    mkdir("big")
    for i in range(entries):
        attempt(put, p(big_name(i)), b"%d\n" % i if i % 50 == 0 else b"")
    for i in range(0, entries, 7):
        attempt(os.unlink, p(big_name(i)))
    mkdir("names")
    put(p("names/" + "L" * 255), b"longest name\n")
    put(p("names/\u00fcn\u00efc\u00f6d\u00e9-\u30d5\u30a1\u30a4\u30eb.txt"), b"unicode\n")
    put(p(b"names/bad-\xff\xfe-name"), b"not utf-8\n")
    put(p("names/ with space "), b"space\n")
    put(p("names/x"), b"one letter\n")
    mkdir("a/b/c/d/e/f")
    put(p("a/b/c/d/e/f/leaf.txt"), b"deep\n")
    os.symlink("files/f100", p("sl_short"))
    os.symlink("../" * 60 + "target", p("sl_long"))
    attempt(os.symlink, "p" * 1000, p("sl_1000"))
    attempt(os.symlink, "q" * 3000, p("sl_3000"))
    mkdir("dev")
    os.mknod(p("dev/c"), 0o640 | stat.S_IFCHR, os.makedev(4, 65))
    os.mknod(p("dev/b"), 0o600 | stat.S_IFBLK, os.makedev(8, 1))
    attempt(os.mknod, p("dev/cbig"), 0o600 | stat.S_IFCHR, os.makedev(300, 513))
    os.mkfifo(p("dev/fifo"), 0o644)
    s = socket.socket(socket.AF_UNIX)
    s.bind(p("dev/sock"))
    s.close()
    mkdir("d1")
    os.link(p("files/f100"), p("d1/hardlink"))
    os.link(p("files/f100"), p("hardlink2"))
    mkdir("meta/sticky")
    put(p("meta/owned"), b"owned\n")
    os.chown(p("meta/owned"), 1000, 2000)
    os.chmod(p("meta/owned"), 0o4751)
    os.utime(p("meta/owned"), (1000000000, 1234567890))
    put(p("meta/wide_ids"), b"wide\n")
    attempt(os.chown, p("meta/wide_ids"), 70000, 80000)
    if not FLAT:
        os.chmod("meta/sticky", 0o1777)
        os.utime("meta/sticky", (86400, 172800))
        # The kernel has no extended attributes on format 3.5.
        sx = os.setxattr
        attempt(sx, "files/f100", "user.small", b"v")
        attempt(sx, "files/f100", "user.big", text(11, 5000))
        attempt(sx, "files/f100", "user.empty", b"")
        attempt(sx, "files/f100", "security.sel", b"ctx")
        attempt(sx, "files/f100", "trusted.t", b"\x00\x01\xff")
        attempt(sx, "meta", "user.dir", b"dirval")
        attempt(sx, "sl_short", "trusted.link", b"L", follow_symlinks=False)
        attempt(sx, "dev/c", "trusted.dev", b"D")
        attempt(sx, "big/entry-00001-x", "user.n", b"1")

def mutate(root):
    """Changes left in the journal only (see the snapshot step)."""
    os.chdir(root)
    mkdir("new")
    for i in range(200):
        put(p("new/n%03d" % i), b"new %d\n" % i)
    put(p("after.txt"), text(21, 30000))
    put(p("files/f100"), b"APPENDED", 100)
    os.unlink(p("files/f4096"))
    os.rename(p("files/f1"), p("files/renamed"))
    for i in range(1, 60, 2):
        attempt(os.unlink, p(big_name(i)))
    if not FLAT:
        attempt(os.setxattr, "files/f12345", "user.late", b"late value")
    os.truncate(p("holes.bin"), 6000)
    put(p("last"), b"last file\n")

def commit(root):
    """Commit the running transaction without flushing blocks in place."""
    os.chdir(root)
    for name in (p("after.txt"), p("last"), b"."):
        fd = os.open(name, os.O_RDONLY)
        os.fsync(fd)
        os.close(fd)

def fnv(path):
    h = 0xcbf29ce484222325
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 16)
            if not chunk:
                break
            for b in chunk:
                h = ((h ^ b) * 0x100000001b3) & 0xffffffffffffffff
    return "%016x" % h

def xattr_names(path):
    try:
        return os.listxattr(path, follow_symlinks=False)
    except OSError:
        return []

def manifest(root, out):
    root = os.fsencode(root)
    lines = []
    def emit(path, rel):
        st = os.lstat(path)
        m = st.st_mode
        kind = ("d" if stat.S_ISDIR(m) else "f" if stat.S_ISREG(m) else "l" if stat.S_ISLNK(m)
                else "c" if stat.S_ISCHR(m) else "b" if stat.S_ISBLK(m)
                else "p" if stat.S_ISFIFO(m) else "s")
        rdev = 0
        if kind in "cb":
            ma, mi = os.major(st.st_rdev), os.minor(st.st_rdev)
            rdev = (ma << 8) | (mi & 0xff) | ((mi & ~0xff) << 12)
        digest = fnv(path) if kind == "f" and st.st_size <= (64 << 20) else "-"
        target = os.readlink(path).hex() if kind == "l" else "-"
        xs = []
        for name in sorted(xattr_names(path)):
            value = os.getxattr(path, name, follow_symlinks=False)
            xs.append("%s:%s" % (os.fsencode(name).hex(), value.hex()))
        lines.append(" ".join(str(x) for x in (
            rel.hex() or "-", kind, "%o" % stat.S_IMODE(m), st.st_uid, st.st_gid, st.st_nlink,
            st.st_size, st.st_blocks, int(st.st_atime), int(st.st_mtime), int(st.st_ctime),
            rdev, st.st_ino, digest, target, ",".join(xs) or "-")))
    def walk(path, rel):
        emit(path, rel)
        if os.path.isdir(path) and not os.path.islink(path):
            for name in sorted(os.listdir(path)):
                walk(os.path.join(path, name), rel + b"/" + name if rel else name)
    walk(root, b"")
    sv = os.statvfs(root)
    lines.append("statfs %d %d %d %d" % (sv.f_bsize, sv.f_blocks, sv.f_bfree, sv.f_namemax))
    with open(out, "w") as f:
        f.write("\n".join(lines) + "\n")

if __name__ == "__main__":
    FLAT = os.environ.get("FLAT") == "1"
    cmd = sys.argv[1]
    if cmd == "populate":
        populate(sys.argv[2], int(sys.argv[3]), sys.argv[4] == "1", int(sys.argv[5]))
    elif cmd == "mutate":
        mutate(sys.argv[2])
    elif cmd == "commit":
        commit(sys.argv[2])
    else:
        manifest(sys.argv[2], sys.argv[3])
PY

# The Linux driver (seen on 6.8) refuses on read any leaf holding a
# directory item shorter than 24 bytes per entry. The empty root that
# mkreiserfs writes for format 3.5 is 35 bytes for two entries (names are
# not padded in that format), so a fresh 3.5 volume cannot be mounted.
# Pad the two names of the root item to 8 bytes each, as a 3.6 root has
# them; everything else on the 3.5 volumes is written by the kernel. For
# the same reason a 3.5 volume is described in the mount session that
# filled it: short kernel-written directory items would fail a re-read.
cat > "$S/padroot.py" <<'PY'
import struct, sys

with open(sys.argv[1], "r+b") as f:
    f.seek(65536)
    sb = f.read(204)
    root, bs = struct.unpack_from("<I", sb, 8)[0], struct.unpack_from("<H", sb, 44)[0]
    f.seek(root * bs)
    blk = bytearray(f.read(bs))
    level, items, free = struct.unpack_from("<HHH", blk, 0)
    assert (level, items) == (1, 2), (level, items)
    ih = 24 + 24
    count, length, loc, version = struct.unpack_from("<HHHH", blk, ih + 16)
    assert (count, length, version) == (2, 35, 0), (count, length, version)
    sd_loc = struct.unpack_from("<H", blk, 24 + 20)[0]
    assert loc + length == sd_loc
    heads = bytearray(blk[loc:loc + 32])
    struct.pack_into("<H", heads, 12, 40)
    struct.pack_into("<H", heads, 16 + 12, 32)
    body = heads + b"..".ljust(8, b"\0") + b".".ljust(8, b"\0")
    new_loc = sd_loc - 48
    blk[new_loc:sd_loc] = body
    struct.pack_into("<HH", blk, ih + 18, 48, new_loc)
    struct.pack_into("<H", blk, 4, free - 13)
    # Version 1 stat data: the directory size is at byte 8.
    struct.pack_into("<I", blk, sd_loc + 8, 48)
    f.seek(root * bs)
    f.write(blk)
PY

MNT="$S/m"
XOPTS=user_xattr,acl,noatime,nodiratime
OPTS=loop,$XOPTS
LM=
LJ=
cleanup() {
    umount "$MNT" 2>/dev/null || true
    [ -n "$LM" ] && losetup -d "$LM" 2>/dev/null
    [ -n "$LJ" ] && losetup -d "$LJ" 2>/dev/null
    rmmod reiserfs 2>/dev/null || true
}
trap cleanup EXIT
pack() { zstd -q -19 -f "$1.img" -o "$OUT/reiserfs_$1.img.zst"; }
describe() {
    python3 gen.py manifest "$MNT" "$1.manifest"
    zstd -q -19 -f "$1.manifest" -o "$OUT/reiserfs_$1.manifest.zst"
}

# v36: format 3.6, 4 KiB blocks, r5 hash, short journal (ReIsEr3Fs),
# file offsets beyond 4 GiB.
truncate -s 24M v36.img
mkreiserfs -ff -q --format 3.6 -b 4096 -s 513 -h r5 -l fstool-36 \
    -u 01234567-89ab-cdef-0123-456789abcdef v36.img >/dev/null 2>&1
mount -o $OPTS v36.img "$MNT"
python3 gen.py populate "$MNT" 2500 1 0
umount "$MNT"
mount -o $OPTS v36.img "$MNT"
describe v36
umount "$MNT"
pack v36

# v35: format 3.5, 4 KiB blocks (the only size that format knows), tea
# hash, standard journal (ReIsErFs).
truncate -s 44M v35.img
mkreiserfs -ff -q --format 3.5 -h tea v35.img >/dev/null 2>&1
python3 padroot.py v35.img
mount -o loop,noatime,nodiratime v35.img "$MNT"
FLAT=1 python3 gen.py populate "$MNT" 2500 0 0
describe v35
umount "$MNT"
pack v35

# rupasov: format 3.6, 1 KiB blocks (a tall tree, files spanning many
# indirect items), rupasov hash, standard journal (ReIsEr2Fs). The hash
# collides heavily; names the kernel rejects are skipped.
truncate -s 16M rupasov.img
mkreiserfs -ff -q --format 3.6 -b 1024 -h rupasov rupasov.img >/dev/null 2>&1
mount -o $OPTS rupasov.img "$MNT"
python3 gen.py populate "$MNT" 1500 0 300000
umount "$MNT"
mount -o $OPTS rupasov.img "$MNT"
describe rupasov
umount "$MNT"
pack rupasov

# dirty: copied while mounted, right after a commit, so the newest
# changes exist only in the journal.
truncate -s 12M dirty.img
mkreiserfs -ff -q --format 3.6 -b 4096 -s 513 -h r5 dirty.img >/dev/null 2>&1
mount -o $OPTS dirty.img "$MNT"
python3 gen.py populate "$MNT" 400 0 0
umount "$MNT"
mount -o $OPTS dirty.img "$MNT"
python3 gen.py mutate "$MNT"
describe dirty
python3 gen.py commit "$MNT"
cp dirty.img dirty_snap.img
umount "$MNT"
mv dirty_snap.img dirty.img
pack dirty

# extjournal: format 3.5 with the journal on a second device
# (ReIsEr3Fs), also copied dirty.
truncate -s 8M ext.img
truncate -s 4M extj.img
LM=$(losetup -f --show ext.img)
LJ=$(losetup -f --show extj.img)
mkreiserfs -ff -q --format 3.5 -b 4096 -s 513 -j "$LJ" -h r5 "$LM" >/dev/null 2>&1
python3 padroot.py ext.img
mount -o noatime,nodiratime,jdev="$LJ" "$LM" "$MNT"
FLAT=1 python3 gen.py populate "$MNT" 400 0 0
sync
FLAT=1 python3 gen.py mutate "$MNT"
describe extjournal
FLAT=1 python3 gen.py commit "$MNT"
cp ext.img extjournal.img
cp extj.img extjournal_dev.img
umount "$MNT"
losetup -d "$LM"
losetup -d "$LJ"
LM=
LJ=
pack extjournal
pack extjournal_dev

# bs512 and bs8192: the smallest block size and one above the page size.
# These hold only what mkreiserfs writes (the root directory) and are
# never mounted: the kernel cannot mount 8 KiB blocks, and with 512-byte
# blocks kernel 6.8 hit `kernel BUG at fs/reiserfs/journal.c:3039` while
# storing an extended attribute, leaving the volume stuck mounted.
truncate -s 6M bs512.img
mkreiserfs -ff -q --format 3.6 -b 512 -s 513 -h r5 bs512.img >/dev/null 2>&1
pack bs512
truncate -s 8M bs8192.img
mkreiserfs -ff -q --format 3.6 -b 8192 -s 513 -l big-blocks bs8192.img >/dev/null 2>&1
pack bs8192

cd / || exit 1
rm -rf "$S"
ls -l "$OUT"

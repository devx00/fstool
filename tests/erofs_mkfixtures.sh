#!/usr/bin/env bash
# Regenerates the EROFS fixtures of tests/erofs.rs:
#
#   tests/erofs_tree.bin.zst      the source tree (paths, metadata, xattrs, content)
#   tests/erofs_lz4.pack.zst      LZ4 / LZ4HC images, one per on-disk layout
#   tests/erofs_codecs.pack.zst   MicroLZMA, DEFLATE, Zstandard and mixed images
#   tests/erofs_plain.pack.zst    uncompressed, chunk-based and multi-device images
#
# Everything is built in a throw-away Debian container from erofs-utils
# 1.9.4 (compiled there with lz4, liblzma, zlib and libzstd): the tree is
# created on the container's tmpfs and `mkfs.erofs` writes ordinary files.
# Nothing is mounted. CAP_SYS_ADMIN is only needed to set `trusted.*` and
# `security.*` attributes on the source files.
#
#   tests/erofs_mkfixtures.sh            # needs docker
#
# A pack is `EROFSPK1` followed by (u32 name length, name, u64 size, bytes)
# records, compressed with `zstd -19`. The tree file is described in
# `Tree::parse` of tests/erofs.rs.
set -euo pipefail

VERSION=1.9.4
SOURCE="https://git.kernel.org/pub/scm/linux/kernel/git/xiang/erofs-utils.git/snapshot/erofs-utils-$VERSION.tar.gz"

if [ "${1:-}" != "--inside" ]; then
    here=$(cd "$(dirname "$0")" && pwd)
    out=${EROFS_FIXTURE_OUT:-"$here/../target/erofs-fixtures"}
    mkdir -p "$out"
    out=$(cd "$out" && pwd)
    cp "$0" "$out/mkfixtures.sh"
    docker run --rm --cap-add SYS_ADMIN -v "$out:/out" debian:trixie-slim \
        bash /out/mkfixtures.sh --inside
    cp "$out"/erofs_tree.bin.zst "$out"/erofs_*.pack.zst "$here/"
    rm -f "$out"/erofs_tree.bin.zst "$out"/erofs_*.pack.zst "$out/mkfixtures.sh"
    rmdir "$out" 2>/dev/null || true
    exit 0
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends ca-certificates curl gcc make libc6-dev \
    autoconf automake libtool pkg-config liblz4-dev liblzma-dev zlib1g-dev libzstd-dev \
    uuid-dev python3 zstd erofs-utils >/dev/null
/usr/bin/mkfs.erofs --version
mkdir -p /build && cd /build || exit 1
curl -sSL "$SOURCE" | tar xz
cd "erofs-utils-$VERSION" || exit 1
./autogen.sh >/dev/null 2>&1
./configure --quiet --enable-lzma --with-zlib --with-libzstd --without-libdeflate \
    --disable-fuse >/dev/null
make -s -j4 >/dev/null 2>&1
export PATH="$PWD/mkfs:$PWD/dump:$PWD/fsck:$PATH"
mkfs.erofs --version

cat >/build/fixtures.py <<'PY'
import os, random, socket, struct, subprocess, sys

ROOT = os.environ.get("EROFS_TREE", "/dev/shm/erofs-tree")
WORK = os.environ.get("EROFS_WORK", "/dev/shm/erofs-work")
OUT = os.environ.get("EROFS_OUT", "/out")
# Unprivileged dry run (no device nodes, owners or xattrs): for experiments only.
LAX = os.geteuid() != 0
UUID = "12345678-9abc-def0-1234-56789abcdef0"
WORDS = [w.encode() for w in (
    "alpha bravo charlie delta echo foxtrot golf hotel india juliett kilo lima mike "
    "november oscar papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu"
).split()]


def text(n, seed):
    r = random.Random(seed)
    out = bytearray()
    i = 0
    while len(out) < n:
        out += b"%07d the quick brown fox jumps over the lazy dog while five boxing wizards " % i
        out += b"jump quickly; " + r.choice(WORDS) + b" " + r.choice(WORDS) + b"\n"
        i += 1
    return bytes(out[:n])


def noise(n, seed):
    return random.Random(seed).randbytes(n)


entries = []  # (path, type, data, xattrs)


def add(path, kind="f", data=b"", mode=None, uid=0, gid=0, mtime=1_700_000_000, xattrs=(),
        dev=(0, 0), holes=()):
    full = os.path.join(ROOT, path)
    if kind == "d":
        os.makedirs(full, exist_ok=True)
    elif kind == "f":
        with open(full, "wb") as f:
            if holes:
                f.truncate(len(data))
                for start, end in holes:
                    f.seek(start)
                    f.write(data[start:end])
            else:
                f.write(data)
    elif kind == "l":
        os.symlink(data, full)
    elif kind in "cb" and LAX:
        return
    elif kind == "c":
        os.mknod(full, 0o020000 | 0o600, os.makedev(*dev))
    elif kind == "b":
        os.mknod(full, 0o060000 | 0o600, os.makedev(*dev))
    elif kind == "p":
        os.mkfifo(full)
    elif kind == "s":
        s = socket.socket(socket.AF_UNIX)
        s.bind(full)
        s.close()
    if mode is None:
        mode = {"d": 0o755, "l": 0o777}.get(kind, 0o644)
    if not LAX:
        os.lchown(full, uid, gid)
    if kind != "l":
        os.chmod(full, mode)  # after the chown, which clears set-id bits
    if not LAX:
        for name, value in xattrs:
            os.setxattr(full, name, value, follow_symlinks=False)
    entries.append(dict(path=path, kind=kind, data=data, mode=mode, uid=uid, gid=gid,
                        mtime=mtime, xattrs=list(xattrs), dev=dev, full=full))


def build_tree():
    os.makedirs(ROOT)
    add("big.txt", data=text(110_000, 1), mtime=1_600_000_001)
    add("rand.bin", data=noise(4500, 2), mtime=1_650_000_002)
    add("mixed.bin", mtime=1_500_000_003, data=text(3000, 3) + noise(1500, 4) + text(9000, 5)
        + noise(700, 6) + bytes(12000) + text(2000, 7))
    add("zeros.bin", data=bytes(700_000))
    add("empty")
    add("dup", "d")
    # Identical files, a prefix of another file's first extent and a copy
    # at a shifted offset: whole and partial matches for -Ededupe.
    common = text(60_000, 8)
    add("dup/a.bin", data=common)
    add("dup/b.bin", data=common)
    add("dup/c.bin", data=common[:7000])
    add("dup/d.bin", data=noise(1000, 10) + common[:30_000] + text(3000, 11))
    add("tail", "d")
    add("tail/t1", data=text(4196, 12))
    add("tail/t2", data=text(100, 13))
    add("tail/t3", data=noise(4096, 14))
    add("tail/t4", data=text(4095, 15))
    add("tail/t5", data=text(8192, 16))
    add("tail/t6", data=b"x")
    add("tail/t7", data=text(1500, 17) + noise(600, 18))
    sparse = bytearray(300_000)
    holes = [(0, 5000), (100_000, 104_096), (290_000, 300_000)]
    for n, (start, end) in enumerate(holes):
        sparse[start:end] = text(end - start, 20 + n)
    add("sparse.bin", data=bytes(sparse), holes=holes)
    add("many", "d")
    for i in range(120):
        add("many/file-%03d.txt" % i, data=b"file %d\n" % i)
    add("deep/a/b/c/d/e", "d")
    for d in ("deep/a/b/c/d", "deep/a/b/c", "deep/a/b", "deep/a", "deep"):
        add(d, "d")
    add("deep/a/b/c/d/e/leaf", data=b"leaf\n")
    add("L" * 255, data=b"long name\n")
    add("sl_short", "l", data=b"big.txt")
    add("sl_long", "l", data=b"/".join([b"component%03d" % i for i in range(230)]))
    os.link(os.path.join(ROOT, "tail/t5"), os.path.join(ROOT, "hardlink"))
    entries.append(dict(entries[[e["path"] for e in entries].index("tail/t5")], path="hardlink"))
    add("dev", "d")
    add("dev/chr", "c", dev=(250, 300))
    add("dev/blk", "b", dev=(8, 1), mode=0o660, gid=6)
    add("dev/fifo", "p")
    add("dev/sock", "s", mode=0o600)
    add("owned", "d", mode=0o1777)
    add("owned/big-ids", data=b"ids\n", uid=100_000, gid=70_000, mode=0o640)
    add("owned/small-ids", data=b"ids\n", uid=1000, gid=2000, mode=0o4755)
    add("owned/old", data=b"old\n", mtime=86_400)
    add("xa", "d", xattrs=[("user.dir", b"on a directory")])
    add("xa/one", data=b"1\n", xattrs=[("user.a", b"1"), ("user.long", noise(300, 30))])
    label = b"u:object_r:system_file:s0\0"
    for i in range(5):
        add("xa/shared%d" % i, data=b"shared\n",
            xattrs=[("user.common", b"the same value everywhere"), ("security.selinux", label)])
    acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", t, p, i) for t, p, i in (
        (1, 6, 0xFFFFFFFF), (2, 7, 1000), (4, 5, 0xFFFFFFFF), (16, 7, 0xFFFFFFFF),
        (32, 4, 0xFFFFFFFF)))
    add("xa/acl", data=b"acl\n", xattrs=[("system.posix_acl_access", acl)])
    add("xa/trusted", data=b"t\n", xattrs=[("trusted.fstool.note", b"y"),
                                              ("security.capability",
                                               struct.pack("<5I", 0x02000001, 0x3000, 0, 0, 0))])
    add("xa/prefixed", data=b"p\n", xattrs=[("user.fstool.alpha", b"A"),
                                               ("user.fstool.beta", b"BB"),
                                               ("trusted.overlay.fstool", b"ovl")])
    add("xa/link", "l", data=b"one", xattrs=[("trusted.fstool.note", b"on a symlink")])
    # Timestamps last: creating children touches their directories.
    for e in sorted(entries, key=lambda e: -e["path"].count("/")):
        os.utime(e["full"], (e["mtime"], e["mtime"]), follow_symlinks=False)
    os.utime(ROOT, (1_700_000_000, 1_700_000_000))


def write_tree():
    dirs = [e["path"] for e in entries if e["kind"] == "d"]
    out = bytearray(b"EROFSTR1" + struct.pack("<I", len(entries)))
    for e in entries:
        st = os.lstat(e["full"])
        nlink = st.st_nlink
        if e["kind"] == "d":
            nlink = 2 + sum(1 for d in dirs if os.path.dirname(d) == e["path"])
        path = e["path"].encode()
        out += struct.pack("<H", len(path)) + path + e["kind"].encode()
        # Mode and owner as the kernel reports them (an ACL rewrites the group bits).
        out += struct.pack("<IIIQIII", st.st_mode & 0o7777, st.st_uid, st.st_gid, e["mtime"],
                           nlink, *e["dev"])
        out += struct.pack("<I", len(e["xattrs"]))
        for name, value in e["xattrs"]:
            out += struct.pack("<H", len(name)) + name.encode()
            out += struct.pack("<I", len(value)) + value
        out += struct.pack("<Q", len(e["data"])) + e["data"]
    compress("erofs_tree.bin", bytes(out))


def compress(name, data):
    raw = os.path.join(WORK, name)
    with open(raw, "wb") as f:
        f.write(data)
    subprocess.run(["zstd", "-q", "-19", "-f", raw, "-o", os.path.join(OUT, name + ".zst")],
                   check=True)
    os.unlink(raw)


def mkfs(name, *args, blob=False, tool="mkfs.erofs"):
    img = os.path.join(WORK, name + ".img")
    cmd = [tool, "--quiet", "-U", UUID, "-L", "fstool"]
    if tool == "mkfs.erofs":
        cmd += ["-T1700000000", "--mkfs-time"]
    if not any(a.startswith("-b") for a in args):
        cmd.append("-b4096")
    files = [name + ".img"]
    if blob:
        cmd.append("--blobdev=" + os.path.join(WORK, name + ".blob"))
        files.append(name + ".blob")
    subprocess.run(cmd + list(args) + [img, ROOT], check=True, stdout=subprocess.DEVNULL)
    print("%-22s %8d  %s" % (name, os.path.getsize(img), " ".join(args)), flush=True)
    return files


def nid(img, path):
    out = subprocess.run(["dump.erofs", "--path=" + path, img], check=True,
                         capture_output=True, text=True).stdout
    return int(out.split("NID:")[1].split()[0])


def head2(src, dst):
    """Hand-edit: a copy of a full-index image in which /big.txt declares
    HEAD1 = LZMA, HEAD2 = LZ4 and marks every pcluster HEAD2, a layout
    mkfs.erofs never writes."""
    img = bytearray(open(os.path.join(WORK, src + ".img"), "rb").read())
    meta = struct.unpack_from("<I", img, 1024 + 40)[0] * 4096
    off = meta + 32 * nid(os.path.join(WORK, src + ".img"), "/big.txt")
    fmt, xattrs = struct.unpack_from("<HH", img, off)
    assert (fmt >> 1) & 7 == 1, "expected a full index"
    size = struct.unpack_from("<Q" if fmt & 1 else "<I", img, off + 8)[0]
    header = off + (64 if fmt & 1 else 32) + (8 + 4 * xattrs if xattrs else 0)
    header = (header + 7) & ~7
    assert img[header + 6] == 0 and img[header + 7] == 0, "expected LZ4 with 4 KiB lclusters"
    img[header + 6] = 0x01
    heads = 0
    for lcn in range((size + 4095) // 4096):
        rec = header + 16 + 8 * lcn
        advise = struct.unpack_from("<H", img, rec)[0]
        if advise & 3 == 1:
            struct.pack_into("<H", img, rec, advise | 3)
            heads += 1
    assert heads >= 3
    img[1024 + 8] &= 0xFE  # the superblock checksum covers the first block only
    open(os.path.join(WORK, dst + ".img"), "wb").write(img)
    return [dst + ".img"]


def pack(name, files):
    out = bytearray(b"EROFSPK1")
    for f in files:
        data = open(os.path.join(WORK, f), "rb").read()
        out += struct.pack("<I", len(f)) + f.encode() + struct.pack("<Q", len(data)) + data
        os.unlink(os.path.join(WORK, f))
    compress(name, bytes(out))
    print("%s: %d bytes" % (name, os.path.getsize(os.path.join(OUT, name + ".zst"))))


def main():
    build_tree()
    os.makedirs(WORK)
    write_tree()
    hints = os.path.join(WORK, "hints")
    with open(hints, "w") as f:
        # pcluster size, compressor index, path pattern
        f.write("4096 1 \\.txt$\n16384 2 ^dup/\n8192 3 ^tail/\n")
    # 1.9.4 crashes on a hints file naming an algorithm index; the
    # distribution's 1.8.6 writes the per-file algorithm image.
    old = "/usr/bin/mkfs.erofs"

    files = []
    files += mkfs("lz4", "-zlz4")
    files += mkfs("lz4hc_big", "-zlz4hc,level=12", "-C16384")
    files += mkfs("lz4_legacy", "-zlz4", "-Elegacy-compress")
    files += head2("lz4_legacy", "lz4_head2")
    files += mkfs("lz4_legacy_big", "-zlz4", "-Elegacy-compress", "-C65536")
    files += mkfs("lz4_tail", "-zlz4", "-Eztailpacking")
    files += mkfs("lz4_frag", "-zlz4", "-Efragments")
    files += mkfs("lz4_allfrag", "-zlz4", "-Eall-fragments", "--xattr-prefix=trusted.overlay.")
    files += mkfs("lz4_dedupe", "-zlz4", "-Ededupe")
    files += mkfs("lz4_all", "-zlz4hc", "-C32768", "-Eztailpacking,fragments,dedupe")
    files += mkfs("lz4_legacy_all", "-zlz4", "-C16384",
                  "-Elegacy-compress,ztailpacking,fragments,dedupe")
    files += mkfs("lz4_b1024", "-zlz4", "-b1024", "-Eztailpacking")
    files += mkfs("lz4_b16k", "-zlz4", "-b16384", "-Eztailpacking")
    files += mkfs("lz4_48bit", "-zlz4", "-E48bit", "-C8192")
    files += mkfs("lz4_metabox", "-zlz4", "-m4096", "-Efragments,ztailpacking", "-x1",
                  "--xattr-prefix=user.fstool.")
    files += mkfs("lz4_zdir", "-zlz4", "--zD=1", "-C8192", "-x1", "--xattr-prefix=user.fstool.")
    pack("erofs_lz4.pack", files)

    files = []
    files += mkfs("lzma", "-zlzma", "-Ededupe")
    files += mkfs("lzma_all", "-zlzma,level=9,dictsize=131072", "-C65536",
                  "-Eztailpacking,fragments,dedupe")
    files += mkfs("deflate", "-zdeflate", "-Ededupe")
    files += mkfs("deflate_all", "-zdeflate,level=9", "-C16384",
                  "-Elegacy-compress,ztailpacking,fragments,dedupe")
    files += mkfs("zstd", "-zzstd")
    files += mkfs("zstd_all", "-zzstd,level=19", "-C32768", "-Eztailpacking,fragments,dedupe")
    files += mkfs("zstd_48bit", "-zzstd", "-E48bit,fragments,dedupe", "-C16384", "-m8192")
    files += mkfs("mixed", "-zlz4hc:lzma:deflate:zstd", "--compress-hints=" + hints,
                  "-Eztailpacking", tool=old)
    files += mkfs("mixed_metabox", "-zlz4", "-m4096:lzma", "-Ededupe")
    pack("erofs_codecs.pack", files)

    files = []
    files += mkfs("plain_b512", "-b512")
    files += mkfs("plain_extended", "-Eforce-inode-extended,nosbcrc,^inline_data")
    files += mkfs("plain_48bit", "-Edot-omitted")
    files += mkfs("plain_prefix", "-x1", "--xattr-prefix=user.fstool.",
                  "--xattr-prefix=trusted.overlay.", "-Eplain-xattr-prefixes")
    files += mkfs("chunk_blockmap", "--chunksize=4096", "-Eforce-inode-blockmap")
    files += mkfs("chunk_index", "--chunksize=16384", "-Eforce-chunk-indexes")
    files += mkfs("blobdev", "--chunksize=8192", blob=True)
    pack("erofs_plain.pack", files)


main()
PY
python3 /build/fixtures.py

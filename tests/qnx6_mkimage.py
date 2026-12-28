#!/usr/bin/env python3
"""Hand-builds QNX6 test images; driven by tests/qnx6_mkfixtures.sh.

No licence-clean mkqnx6fs exists, so the images are laid out here from the
documented structures (Linux Documentation/filesystems/qnx6.rst and the
layout of images written by the real mkqnx6fs) and then cross-checked by
mounting them with the Linux qnx6 driver.

  qnx6_mkimage.py build <dir>            write every image as <dir>/<name>.img
  qnx6_mkimage.py mountable              names the Linux driver can mount
  qnx6_mkimage.py manifest <mnt>         describe a mounted tree on stdout
  qnx6_mkimage.py tar-manifest <tar>     describe a tar archive the same way
  qnx6_mkimage.py pack <img> <pack>      store an image sparsely
"""
import os
import stat
import struct
import sys
import zlib

MAGIC = 0x68191122
HOLE = 0xFFFFFFFF
T0 = 1_700_000_000


def pattern(name, size):
    """Deterministic file content. The first 512 bytes vary byte by byte:
    byte i is (i * 7 + seed) % 251. Later 512-byte sectors are each filled
    with one value, (seed + sector * 3) % 251 + 1, which keeps the packed
    fixtures small."""
    seed = sum(name.encode()) % 251
    head = bytes((i * 7 + seed) % 251 for i in range(min(size, 512)))
    tail = b"".join(bytes([(seed + s * 3) % 251 + 1]) * 512 for s in range(1, -(-size // 512)))
    return (head + tail)[:size]


def crc32_be(data):
    crc = 0
    for b in data:
        crc ^= b << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if crc & 0x80000000 else (crc << 1) & 0xFFFFFFFF
    return crc


def name_checksum(name):
    crc = 0
    for b in name:
        crc = (((crc >> 1) + b) ^ (0x80000000 if crc & 1 else 0)) & 0xFFFFFFFF
    return crc


class Fs:
    def __init__(self, be, bs, sb_off, mmi=False, inode_levels=0, long_levels=0, active=0, nblocks=None):
        self.e = ">" if be else "<"
        self.bs = bs
        self.sb_off = sb_off
        self.mmi = mmi
        self.inode_levels = inode_levels
        self.long_levels = long_levels
        self.active = active
        self.nblocks = nblocks
        self.data_start = -(-(sb_off + 0x1000) // bs) * bs
        self.blocks = []
        self.inodes = [None]  # inode n is self.inodes[n]
        self.longnames = []

    # -- block level ------------------------------------------------------
    def alloc(self, data=b""):
        assert len(data) <= self.bs
        self.blocks.append(data.ljust(self.bs, b"\0"))
        return len(self.blocks) - 1

    def tree(self, size, chunks, levels=None):
        """Store `chunks` ({file block: bytes}) and return (ptrs, levels)."""
        ppb = self.bs // 4
        nblk = -(-size // self.bs)
        need = 0
        while 16 * ppb**need < nblk:
            need += 1
        levels = need if levels is None else levels
        assert levels >= need and all(fb < nblk for fb in chunks)
        cur = {fb: self.alloc(d) for fb, d in sorted(chunks.items())}
        for _ in range(levels):
            groups = {}
            for idx, blk in cur.items():
                groups.setdefault(idx // ppb, {})[idx % ppb] = blk
            cur = {}
            for g, members in sorted(groups.items()):
                arr = [HOLE] * ppb
                for i, blk in members.items():
                    arr[i] = blk
                cur[g] = self.alloc(struct.pack(self.e + "%dI" % ppb, *arr))
        ptrs = [HOLE] * 16
        for i, blk in cur.items():
            ptrs[i] = blk
        return ptrs, levels

    def dense(self, data):
        return {i // self.bs: data[i : i + self.bs] for i in range(0, len(data), self.bs)}

    # -- inodes -----------------------------------------------------------
    def new_inode(self):
        self.inodes.append(None)
        return len(self.inodes) - 1

    def set_inode(self, ino, mode, size=0, ptrs=None, levels=0, uid=0, gid=0, nlink=1):
        raw = struct.pack(
            self.e + "Q6I2H16I2B2x24x",
            size, uid, gid, T0 + ino - 1, T0 + ino, T0 + ino + 1, T0 + ino + 2,
            mode, nlink, *(ptrs or [HOLE] * 16), levels, 1 if stat.S_ISDIR(mode) else 3,
        )
        assert len(raw) == 128
        self.inodes[ino] = raw

    def add_file(self, name, mode=0o100644, size=None, data=None, chunks=None, levels=None, **kw):
        """A regular file: dense `data`, or sparse `chunks` with a `size`."""
        ino = self.new_inode()
        if chunks is None:
            data = pattern(name, size) if data is None else data
            size, chunks = len(data), self.dense(data)
        ptrs, levels = self.tree(size, chunks, levels)
        self.set_inode(ino, mode, size, ptrs, levels, **kw)
        return ino

    def add_special(self, mode, **kw):
        ino = self.new_inode()
        self.set_inode(ino, mode, **kw)
        return ino

    def add_symlink(self, target, **kw):
        return self.add_file("", 0o120777, data=target.encode(), **kw)

    def dir_data(self, entries):
        """entries: (ino, name) pairs; ino 0 leaves a deleted slot."""
        out = b""
        for ino, name in entries:
            name = name.encode()
            if ino == 0:
                out += bytes(32)
            elif len(name) <= 27:
                out += struct.pack(self.e + "IB27s", ino, len(name), name)
            else:
                assert len(name) <= 510
                self.longnames.append(name)
                csum = 0 if self.mmi else name_checksum(name)
                out += struct.pack(self.e + "IB3xII16x", ino, 0xFF, len(self.longnames) - 1, csum)
        return out.ljust(-(-len(out) // self.bs) * self.bs, b"\0")

    def fill_dir(self, ino, parent, entries, mode=0o40755, **kw):
        data = self.dir_data([(ino, "."), (parent, "..")] + entries)
        ptrs, levels = self.tree(len(data), self.dense(data))
        subdirs = sum(1 for i, _ in entries if i and stat.S_ISDIR(struct.unpack_from(self.e + "H", self.inodes[i], 32)[0]))
        self.set_inode(ino, mode, len(data), ptrs, levels, nlink=2 + subdirs, **kw)

    # -- finishing --------------------------------------------------------
    def root_node(self, size, ptrs, levels):
        return struct.pack(self.e + "Q16IBB6x", size, *ptrs, levels, 1)

    def superblock(self, serial, inodes, bitmap, longfile, free_blocks, ninodes, free_inodes):
        empty = self.root_node(0, [HOLE] * 16, 0)
        roots = inodes + bitmap + longfile + empty
        if self.mmi:
            body = struct.pack(self.e + "Q12x12s5I4x", serial, b"fstool-mmi", self.bs, ninodes, free_inodes, self.nblocks, free_blocks)
        else:
            body = struct.pack(
                self.e + "Q3I2H16s6I", serial, T0, T0 + 5, 0x100, 4, 3,
                bytes(range(0xA0, 0xB0)), self.bs, ninodes, free_inodes, self.nblocks, free_blocks, 1,
            )
        body = (body + roots).ljust(504, b"\0")
        return struct.pack(self.e + "II", MAGIC, crc32_be(body)) + body

    def image(self):
        """Lay out the system files and both superblocks."""
        ppb = self.bs // 4

        def table(inodes):
            per = self.bs // 128
            count = -(-max(len(inodes) - 1, 1) // per) * per
            raw = b"".join(i or bytes(128) for i in inodes[1:]).ljust(count * 128, b"\0")
            ptrs, levels = self.tree(len(raw), self.dense(raw), self.inode_levels)
            return self.root_node(len(raw), ptrs, levels), count

        # The superseded state: a root directory holding only `stale`.
        stale = list(self.inodes)
        saved = self.inodes
        self.inodes = stale
        marker = self.add_file("stale", data=b"superseded superblock\n")
        self.fill_dir(1, 1, [(marker, "stale")])
        old_inodes, _ = table(stale)
        self.inodes = saved

        new_inodes, ninodes = table(self.inodes)
        names = b"".join((struct.pack(self.e + "H", len(n)) + n).ljust(self.bs, b"\0") for n in self.longnames)
        lptrs, llevels = self.tree(len(names), self.dense(names), self.long_levels if names else 0)
        longfile = self.root_node(len(names), lptrs, llevels)

        used = len(self.blocks)
        if self.nblocks is None:
            self.nblocks = used + 40
        bitmap_bytes = -(-self.nblocks // 8)
        bitmap_blocks = -(-bitmap_bytes // self.bs)
        assert bitmap_blocks <= 16
        used += bitmap_blocks
        assert used <= self.nblocks
        bits = bytearray(bitmap_bytes)
        for b in range(used):
            bits[b // 8] |= 1 << (b % 8)
        bptrs, blevels = self.tree(bitmap_bytes, self.dense(bytes(bits)))
        bitmap = self.root_node(bitmap_bytes, bptrs, blevels)

        free_inodes = ninodes - (len(self.inodes) - 1)
        new = self.superblock(8, new_inodes, bitmap, longfile, self.nblocks - used, ninodes, free_inodes)
        old = self.superblock(7, old_inodes, bitmap, longfile, self.nblocks - used, ninodes, free_inodes)
        first, second = (new, old) if self.active == 0 else (old, new)

        end = self.data_start + self.nblocks * self.bs
        img = bytearray(end + 0x1000)
        if self.sb_off:
            # Boot block header as mkqnx6fs writes it: jump, then the
            # sector numbers of the two superblocks.
            img[0:16] = struct.pack("<4sIII", b"\xeb\x10\x90\x00", 0, self.sb_off // 512, end // 512)
        img[self.sb_off : self.sb_off + 512] = first
        img[end : end + 512] = second
        for n, data in enumerate(self.blocks):
            at = self.data_start + n * self.bs
            img[at : at + self.bs] = data
        return bytes(img)


LONG28 = "n28_" + "a" * 24
LONG255 = "n255_" + "b" * 250
LONG510 = "n510_" + "c" * 505


def populate(fs, natural):
    """The tree every image carries. `natural` adds a sparse file whose
    size alone needs two pointer levels (practical for small blocks)."""
    bs, ppb = fs.bs, fs.bs // 4
    root = fs.new_inode()
    assert root == 1
    d_dir, d_nested, d_deep, d_big, d_sticky = (fs.new_inode() for _ in range(5))

    hello = fs.add_file("hello.txt", data=b"hello qnx6\n")
    empty = fs.add_file("empty", data=b"")
    owned = fs.add_file("owned", mode=0o100640, size=300, uid=1000, gid=100)
    suid = fs.add_file("suid", mode=0o104755, size=10, uid=70000, gid=4_000_000_000)
    hard = fs.add_file("hard", size=bs + 17, nlink=3)
    link = fs.add_symlink("hello.txt")
    abslink = fs.add_symlink("/absolute/target")
    dirlink = fs.add_symlink("dir/nested")
    longlink = fs.add_symlink("x" * 300)
    fifo = fs.add_special(0o010644)
    chardev = fs.add_special(0o020600)
    blockdev = fs.add_special(0o060660, gid=6)
    sock = fs.add_special(0o140755)
    n27 = fs.add_file("n27", data=b"27\n")
    n28 = fs.add_file("n28", data=b"28\n")
    n255 = fs.add_file("n255", data=b"255\n")
    n510 = fs.add_file("n510", data=b"510\n")
    utf8 = fs.add_file("utf8", data=b"utf8\n")

    # Block pointer trees: exactly 16 blocks (all direct pointers), 17
    # (one level), a hole in the middle, and trees deeper than needed.
    direct16 = fs.add_file("direct16", size=16 * bs)
    level1 = fs.add_file("level1", size=17 * bs + 5)
    holes = fs.add_file("holes", size=3 * bs, chunks={0: pattern("holes", bs), 2: pattern("holes2", bs)})
    deep = [fs.add_file("deep%d" % n, size=2 * bs + 9, levels=n) for n in range(1, 6)]
    # Data in the second slot of a second-level pointer block.
    far = fs.add_file(
        "far", size=(ppb + 2) * bs + 3, levels=2,
        chunks={0: pattern("far", bs), ppb + 2: pattern("far2", 3)},
    )
    entries = [
        (d_dir, "dir"), (hello, "hello.txt"), (empty, "empty"), (owned, "owned"), (suid, "suid"),
        (hard, "hard_a"), (0, ""), (link, "link"), (abslink, "abslink"), (dirlink, "dirlink"),
        (longlink, "longlink"), (fifo, "fifo"), (chardev, "chardev"), (blockdev, "blockdev"),
        (sock, "sock"), (n27, "n27_" + "z" * 23), (n28, LONG28), (n255, LONG255), (n510, LONG510),
        (utf8, "gr\u00fc\u00dfe-\u4e16\u754c"), (0, ""), (direct16, "direct16"), (level1, "level1"),
        (holes, "holes"), (far, "far"), (d_big, "bigdir"), (d_sticky, "sticky"),
    ] + [(ino, "deep%d" % (n + 1)) for n, ino in enumerate(deep)]
    if natural:
        # Size past what 16 single-level pointers reach.
        top = 16 * ppb
        nat = fs.add_file(
            "natural", size=(top + 3) * bs + 11,
            chunks={0: pattern("nat0", bs), top - 1: pattern("nat1", bs), top + 3: pattern("nat2", 11)},
        )
        entries.append((nat, "natural"))

    deepfile = fs.add_file("file", data=b"deep file\n")
    fs.fill_dir(d_deep, d_nested, [(deepfile, "file")])
    fs.fill_dir(d_nested, d_dir, [(d_deep, "deep")])
    fs.fill_dir(d_dir, root, [(d_nested, "nested"), (hard, "hard_b"), (hard, "hard_c_" + "h" * 40)])
    big = []
    for i in range(70):
        name = "f%03d" % i if i % 9 else "long_name_in_a_big_directory_%03d" % i
        big.append((fs.add_file(name, data=b"%d\n" % i), name))
        if i % 13 == 5:
            big.append((0, ""))
    fs.fill_dir(d_big, root, big, uid=5, gid=6)
    fs.fill_dir(d_sticky, root, [], mode=0o41777)
    fs.fill_dir(root, root, entries)


# name: (big endian, block size, superblock offset, mmi, inode table levels,
#        long name table levels, active superblock, mountable by Linux)
#
# The Linux driver reports which superblock has the higher serial but then
# reads the root nodes of the first one regardless, so the standard images
# it is to check keep their live state in superblock 1. Its MMI path does
# use the newer superblock, but only understands little-endian.
IMAGES = {
    "le512": (False, 512, 0x2000, False, 1, 1, 0, True),
    "be1024": (True, 1024, 0x2000, False, 0, 0, 0, True),
    "le2048_noboot": (False, 2048, 0, False, 2, 0, 0, True),
    "be4096": (True, 4096, 0x2000, False, 0, 2, 0, True),
    "mmi": (False, 4096, 0, True, 0, 0, 1, True),
    "mmi_be": (True, 1024, 0, True, 1, 0, 0, False),
    # Larger than the page size of the kernels available: not mountable.
    "le8192": (False, 8192, 0x2000, False, 0, 0, 0, False),
    "be16384": (True, 16384, 0x2000, False, 1, 0, 1, False),
    "le32768": (False, 32768, 0x2000, False, 0, 1, 0, False),
}


def build(outdir):
    for name, (be, bs, sb_off, mmi, il, ll, active, _) in IMAGES.items():
        fs = Fs(be, bs, sb_off, mmi, il, ll, active)
        populate(fs, natural=bs <= 1024)
        with open(os.path.join(outdir, name + ".img"), "wb") as f:
            f.write(fs.image())


def manifest(root):
    """One line per file, sorted: type, mode, uid, gid, nlink, size, mtime,
    CRC-32 of the content (or the link target), path. Fields of a name too
    long for Linux to stat are `?`."""
    root = os.fsencode(root)

    def walk(d, rel):
        for name in sorted(os.listdir(d)):
            path, r = os.path.join(d, name), rel + b"/" + name
            try:
                st = os.lstat(path)
            except OSError:
                yield b"\t".join([b"?"] * 8 + [r])
                continue
            kind = {
                stat.S_IFDIR: "d", stat.S_IFREG: "f", stat.S_IFLNK: "l", stat.S_IFCHR: "c",
                stat.S_IFBLK: "b", stat.S_IFIFO: "p", stat.S_IFSOCK: "s",
            }[stat.S_IFMT(st.st_mode)]
            extra = b"-"
            if kind == "f":
                crc = 0
                with open(path, "rb") as f:
                    while chunk := f.read(1 << 20):
                        crc = zlib.crc32(chunk, crc)
                extra = b"%08x" % crc
            elif kind == "l":
                extra = os.readlink(path)
            fields = [kind, "%o" % stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_nlink, st.st_size, int(st.st_mtime)]
            yield b"\t".join([str(f).encode() for f in fields] + [extra, r])
            if kind == "d":
                yield from walk(path, r)

    for line in walk(root, b""):
        sys.stdout.buffer.write(line + b"\n")


def tar_manifest(path):
    """The same description from a tar archive of the tree (link counts and the
    sizes of directories and links are not in a tar header: `?`)."""
    import tarfile

    kinds = {tarfile.DIRTYPE: "d", tarfile.REGTYPE: "f", tarfile.SYMTYPE: "l", tarfile.FIFOTYPE: "p"}
    lines = []
    with tarfile.open(path) as tar:
        for m in tar.getmembers():
            kind = kinds[m.type]
            extra, size = "-", str(m.size)
            if kind == "f":
                extra = "%08x" % zlib.crc32(tar.extractfile(m).read())
            elif kind == "l":
                extra, size = m.linkname, "?"
            elif kind == "d":
                size = "?"
            fields = [kind, "%o" % (m.mode & 0o7777), m.uid, m.gid, "?", size, m.mtime, extra, "/" + m.name.rstrip("/")]
            lines.append("\t".join(str(f) for f in fields))
    lines.sort(key=lambda l: l.rsplit("\t", 1)[1])
    print("\n".join(lines))


def pack(src, dst):
    """`QNXPACK1`, u64 image size, then records for everything that is not
    zero: u64 offset, u32 length, u8 kind, and the bytes themselves (kind
    0) or one byte to repeat (kind 1). Little-endian."""
    import re

    with open(src, "rb") as f:
        img = f.read()
    out = [b"QNXPACK1", struct.pack("<Q", len(img))]

    def literal(start, end):
        if end > start:
            out.append(struct.pack("<QIB", start, end - start, 0) + img[start:end])

    # Non-zero stretches, bridging short gaps; long runs of one byte
    # inside them (unused block pointers) are stored as fills.
    for span in re.finditer(rb"[^\x00]+(?:\x00{1,16}[^\x00]+)*", img):
        pos = span.start()
        for run in re.finditer(rb"(?s)(.)\1{31,}", img[span.start() : span.end()]):
            start, end = span.start() + run.start(), span.start() + run.end()
            literal(pos, start)
            out.append(struct.pack("<QIBB", start, end - start, 1, img[start]))
            pos = end
        literal(pos, span.end())
    with open(dst, "wb") as f:
        f.write(b"".join(out))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "build":
        build(sys.argv[2])
    elif cmd == "mountable":
        print(" ".join(n for n, v in IMAGES.items() if v[7]))
    elif cmd == "manifest":
        manifest(sys.argv[2])
    elif cmd == "tar-manifest":
        tar_manifest(sys.argv[2])
    elif cmd == "pack":
        pack(sys.argv[2], sys.argv[3])
    else:
        sys.exit("unknown command")

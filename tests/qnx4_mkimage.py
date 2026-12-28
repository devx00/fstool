#!/usr/bin/env python3
"""Hand-builds QNX4 test images; driven by tests/qnx4_mkfixtures.sh.

No licence-clean `dinit` exists, so the image is laid out here from the
structures in the Linux qnx4 driver's headers, shaped like an image written
by QNX's own fs-qnx4.so (root directory at block 4, `.`/`..` and the system
files as link entries into the superblock, `/.inodes`, `/.longfilenames`),
and then cross-checked by mounting it with the Linux qnx4 driver.

  qnx4_mkimage.py build <dir>            write <dir>/<name>.img
  qnx4_mkimage.py manifest <mnt>         describe a mounted tree on stdout
  qnx4_mkimage.py pack <img> <pack>      store an image sparsely
"""
import os
import re
import stat
import struct
import sys
import zlib

BS = 512
T0 = 1_600_000_000
USED, MODIFIED, BUSY, LINK, INODE, CLEAN = 1, 2, 4, 8, 0x10, 0x20


def pattern(name, size):
    """Deterministic file content: byte i is (i * 7 + seed) % 251 in the
    first 512 bytes; later sectors are filled with (seed + sector * 3) %
    251 + 1."""
    seed = sum(name.encode()) % 251
    head = bytes((i * 7 + seed) % 251 for i in range(min(size, 512)))
    tail = b"".join(bytes([(seed + s * 3) % 251 + 1]) * 512 for s in range(1, -(-size // 512)))
    return (head + tail)[:size]


class File:
    def __init__(self, name, data=None, size=None, extents=None, mode=0o100644, uid=0, gid=0, share=None):
        self.name = name
        self.data = pattern(name, size) if data is None else data
        self.extents = extents  # block count of each extent
        self.mode, self.uid, self.gid = mode, uid, gid
        self.share = share  # hard link group: same inode for the same key
        self.children = None


def Symlink(name, target, **kw):
    return File(name, target.encode(), mode=0o120777, **kw)


def Special(name, mode, **kw):
    return File(name, b"", mode=mode, **kw)


class Dir(File):
    def __init__(self, name, children, extents=None, mode=0o40755, **kw):
        super().__init__(name, b"", extents=extents, mode=mode, **kw)
        self.children = children


class Dead:
    """A slot that once held a file: `status` without USED or LINK."""

    def __init__(self, name, status=0):
        self.name, self.status = name, status


class Fs:
    def __init__(self, nblocks):
        self.nblocks = nblocks
        self.img = bytearray(nblocks * BS)
        self.next = 1  # next free block, 1-based
        self.seq = 0
        self.shared = {}
        self.inode_slots = []  # free (block, slot) pairs of /.inodes
        self.lfn_blocks = []

    def alloc(self, n=1, gap=0):
        blk = self.next
        self.next += n + gap
        assert self.next - 1 <= self.nblocks
        return blk

    def put(self, blk, data):
        at = (blk - 1) * BS
        self.img[at : at + len(data)] = data

    def store(self, data, extents=None, blocks=None):
        """Write `data` over extents of the given sizes, each followed by
        a block left free so that the next one cannot be merged. Returns
        (first extent, first xblk, extent count)."""
        need = -(-len(data) // BS) if blocks is None else blocks
        if need == 0:
            return (0, 0), 0, 0
        sizes = extents or [need]
        assert sum(sizes) >= need
        runs = [(self.alloc(n, gap=1 if len(sizes) > 1 else 0), n) for n in sizes]
        pos = 0
        for blk, n in runs:
            self.put(blk, data[pos : pos + n * BS])
            pos += n * BS
        rest = runs[1:]
        chunks = [rest[i : i + 60] for i in range(0, len(rest), 60)]
        xblks = [self.alloc() for _ in chunks]
        for i, chunk in enumerate(chunks):
            raw = struct.pack(
                "<IIB3xI",
                xblks[i + 1] if i + 1 < len(xblks) else 0,
                xblks[i - 1] if i else 0,
                len(chunk),
                sum(n for _, n in chunk),
            )
            raw += b"".join(struct.pack("<II", b, n) for b, n in chunk).ljust(480, b"\0")
            raw += b"IamXblk\0" + struct.pack("<II", *runs[0])
            assert len(raw) == BS
            self.put(xblks[i], raw)
        return runs[0], (xblks[0] if xblks else 0), len(runs)

    def inode(self, name, node, size, first, xblk, nxtnt, nlink, status):
        self.seq += 1
        t = T0 + self.seq * 10
        return struct.pack(
            "<16sIIII4I5H4xBB", name, size, first[0], first[1], xblk,
            t - 1, t, t + 1, t + 2, nxtnt, node.mode, node.uid, node.gid, nlink, 0, status,
        )

    def link(self, name, where, lfn=0):
        return struct.pack("<48sIBI6xB", name, where[0], where[1], lfn, LINK)

    def long_name(self, name, dir_blk, slot):
        """Store a name of more than 48 bytes; returns (alias, block)."""
        blk = self.lfn_blocks.pop(0)
        self.put(blk, struct.pack("<IBB", dir_blk, slot, 1) + name)
        stem, dot, ext = name.rpartition(b".")
        ext = dot + ext if dot and len(ext) <= 3 else b""
        return name[:34] + b"~%08x" % blk + ext, blk

    def build_dir(self, node, where, parent, extents):
        """Fill the directory whose blocks are `extents` ((block, count)
        runs) and whose inode entry sits at `where`."""
        slots = [(blk + i, s) for blk, n in extents for i in range(n) for s in range(8)]
        nblocks = sum(n for _, n in extents)
        entries = [
            self.link(b".\0I\x03QNX\0" + struct.pack("<I", nblocks), where),
            self.link(b"..", parent),
        ]
        for child in node.children:
            at = slots[len(entries)]
            if isinstance(child, Dead):
                dead = File(child.name, b"x")
                entries.append(self.inode(child.name.encode(), dead, 1, (self.alloc(), 1), 0, 1, 1, child.status))
                continue
            if isinstance(child, bytes):
                entries.append(child)
                continue
            name = child.name.encode()
            if child.share is not None and child.share in self.shared:
                target = self.shared[child.share]
                raw = None
            else:
                target = at if len(name) <= 16 and child.share is None else self.inode_slots.pop(0)
                if child.children is not None:
                    sizes = child.extents or [-(-(len(child.children) + 2) // 8)]
                    runs = [(self.alloc(n, gap=1 if len(sizes) > 1 else 0), n) for n in sizes]
                    subdirs = sum(1 for c in child.children if getattr(c, "children", None) is not None)
                    first, xblk, nxtnt = self.chain(runs)
                    size = sum(n for _, n in runs) * BS
                    self.build_dir(child, target, where, runs)
                    nlink = 2 + subdirs
                else:
                    first, xblk, nxtnt = self.store(child.data, child.extents)
                    size = len(child.data)
                    nlink = child.nlink if hasattr(child, "nlink") else 1
                status = USED | MODIFIED | (INODE if target != at else 0)
                raw = self.inode(name if target == at else b"", child, size, first, xblk, nxtnt, nlink, status)
                if child.share is not None:
                    self.shared[child.share] = target
            if target == at:
                entries.append(raw)
            else:
                if raw is not None:
                    self.put(target[0], b"")
                    off = (target[0] - 1) * BS + target[1] * 64
                    self.img[off : off + 64] = raw
                lfn = 0
                if len(name) > 48:
                    name, lfn = self.long_name(name, at[0], at[1])
                entries.append(self.link(name, target, lfn))
        assert len(entries) <= len(slots), (node.name, len(entries), len(slots))
        for (blk, slot), raw in zip(slots, entries):
            off = (blk - 1) * BS + slot * 64
            self.img[off : off + 64] = raw

    def chain(self, runs):
        """Extent bookkeeping for blocks that are already allocated."""
        rest = runs[1:]
        chunks = [rest[i : i + 60] for i in range(0, len(rest), 60)]
        xblks = [self.alloc() for _ in chunks]
        for i, chunk in enumerate(chunks):
            raw = struct.pack(
                "<IIB3xI",
                xblks[i + 1] if i + 1 < len(xblks) else 0,
                xblks[i - 1] if i else 0,
                len(chunk),
                sum(n for _, n in chunk),
            )
            raw += b"".join(struct.pack("<II", b, n) for b, n in chunk).ljust(480, b"\0")
            raw += b"IamXblk\0" + struct.pack("<II", *runs[0])
            self.put(xblks[i], raw)
        return runs[0], (xblks[0] if xblks else 0), len(runs)


def hard(name, key, links):
    f = File(name, size=700, share=key)
    f.nlink = links
    return f


N16 = "n16_" + "a" * 12
N17 = "n17_" + "b" * 13
N48 = "n48_" + "c" * 44
N49 = "n49_" + "d" * 41 + ".txt"
N255 = "n255_" + "e" * 250
N505 = "n505_" + "f" * 500
HARD_C = "hard_c_" + "h" * 23


def tree():
    big = []
    for i in range(70):
        if i % 23 == 7:
            name = "a_name_of_more_than_forty-eight_bytes_in_a_big_directory_%03d.dat" % i
        elif i % 9 == 0:
            name = "long_name_in_a_big_directory_%03d" % i
        else:
            name = "f%03d" % i
        big.append(File(name, b"%d\n" % i))
        if i % 13 == 5:
            big.append(Dead("gone%03d" % i))
    return [
        Dir("dir", [
            Dir("nested", [Dir("deep", [File("file", b"deep file\n")])]),
            hard("hard_b", "h", 3),
            hard(HARD_C, "h", 3),
        ]),
        File("hello.txt", b"hello qnx4\n"),
        File("empty", b""),
        File("owned", size=300, mode=0o100640, uid=1000, gid=100),
        File("suid", size=10, mode=0o104755, uid=65535, gid=65534),
        hard("hard_a", "h", 3),
        Dead("lost+found", BUSY),
        Symlink("link", "hello.txt"),
        Symlink("abslink", "/absolute/target"),
        Symlink("dirlink", "dir/nested"),
        Symlink("longlink", "x" * 300),
        Special("fifo", 0o010644),
        Special("chardev", 0o020600),
        Special("blockdev", 0o060660, gid=6),
        Special("sock", 0o140755),
        File(N16, b"16\n"),
        File(N17, b"17\n"),
        File(N48, b"48\n"),
        File(N49, b"49\n"),
        File(N255, b"255\n"),
        File(N505, b"505\n"),
        File("gr\u00fc\u00dfe-\u4e16\u754c", b"utf8\n"),
        Dead("deleted"),
        # Extent chains: one extent, one extent block, a full extent
        # block, three extent blocks, extents of mixed sizes.
        File("ext1", size=3 * BS - 5),
        File("ext2", size=3 * BS - 100, extents=[1, 2]),
        File("ext61", size=61 * BS - 1, extents=[1] * 61),
        File("ext130", size=130 * BS, extents=[1] * 130),
        File("extmixed", size=11 * BS - 7, extents=[2, 3, 1, 5]),
        Dir("bigdir", big, extents=[2, 3, 1, 4], uid=5, gid=6),
        Dir("sticky", [], mode=0o41777),
    ]


def build(outdir):
    fs = Fs(1024)
    assert fs.alloc(3) == 1  # boot block, superblock, bitmap
    root_runs = [(fs.alloc(8, gap=1), 8), (fs.alloc(2), 2)]
    inodes = (fs.alloc(4), 4)
    fs.inode_slots = [(inodes[0] + b, s) for b in range(4) for s in range(8)][1:]
    lfn_runs = [(fs.alloc(3, gap=1), 3), (fs.alloc(5), 5)]
    fs.lfn_blocks = [blk + i for blk, n in lfn_runs for i in range(n)]

    boot = b"\xeb\x25\x90" + b"fstool hand-built QNX4 image".ljust(61, b"\0")
    fs.put(1, boot)
    fs.put(inodes[0], b"IamTHE.inodeFILE" + struct.pack("<I", 0x100000))

    system = File("", b"", mode=0o100444)
    bootfile = File("", b"", mode=0o100600)
    root = Dir("/", tree())
    lfn_first, lfn_xblk, lfn_n = fs.chain(lfn_runs)
    lfn_size = sum(n for _, n in lfn_runs) * BS
    root.children = [
        None,  # .bitmap, filled in below
        fs.link(b".inodes", (2, 1)),
        fs.link(b".boot", (2, 2)),
        fs.link(b".altboot", (2, 3)),
    ] + root.children + [
        fs.inode(b".longfilenames", system, lfn_size, lfn_first, lfn_xblk, lfn_n, 1, USED),
    ]
    root.children[0] = fs.inode(b".bitmap", system, fs.nblocks // 8, (3, 1), 0, 1, 1, USED)
    first, xblk, nxtnt = fs.chain(root_runs)
    subdirs = sum(1 for c in root.children if getattr(c, "children", None) is not None)
    fs.build_dir(root, (2, 0), (2, 0), root_runs)
    superblock = (
        fs.inode(b"/", root, 10 * BS, first, xblk, nxtnt, 2 + subdirs, USED | CLEAN)
        + fs.inode(b"", system, inodes[1] * BS, inodes, 0, 1, 1, USED | INODE)
        + fs.inode(b"", bootfile, 0, (0, 0), 0, 0, 1, USED | INODE)
        + fs.inode(b"", bootfile, 0, (0, 0), 0, 0, 1, USED | INODE)
    )
    fs.put(2, superblock)
    # Every block below the allocation point counts as used, as it would
    # after the gaps had been allocated and freed files left them behind.
    bits = bytearray(fs.nblocks // 8)
    for b in range(fs.next - 1):
        if any(fs.img[b * BS : (b + 1) * BS]) or b < 3:
            bits[b // 8] |= 1 << (b % 8)
    fs.put(3, bytes(bits))
    with open(os.path.join(outdir, "basic.img"), "wb") as f:
        f.write(fs.img)


def manifest(root):
    """A `=` line with statfs (blocks, free blocks, block size), then one
    line per file, sorted: type, mode, uid, gid, nlink, size, mtime, CRC-32
    of the content (or the link target), path. Fields of a file Linux
    cannot stat (its qnx4 driver rejects FIFOs, devices and sockets) are
    `?`."""
    root = os.fsencode(root)
    st = os.statvfs(root)
    sys.stdout.buffer.write(b"=\t%d\t%d\t%d\n" % (st.f_blocks, st.f_bfree, st.f_bsize))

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


def pack(src, dst):
    """`QNXPACK1`, u64 image size, then records for everything that is not
    zero: u64 offset, u32 length, u8 kind, and the bytes themselves (kind
    0) or one byte to repeat (kind 1). Little-endian."""
    with open(src, "rb") as f:
        img = f.read()
    out = [b"QNXPACK1", struct.pack("<Q", len(img))]

    def literal(start, end):
        if end > start:
            out.append(struct.pack("<QIB", start, end - start, 0) + img[start:end])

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
    elif cmd == "manifest":
        manifest(sys.argv[2])
    elif cmd == "pack":
        pack(sys.argv[2], sys.argv[3])
    else:
        sys.exit("unknown command")

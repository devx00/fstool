#!/usr/bin/env python3
"""Helper for tests/minix_mkfixtures.sh.

  populate DIR VERSION NAMELEN BLOCKSIZE LOGZONE
      Fill DIR (a mounted Minix filesystem or a scratch directory) with
      the tree tests/minix.rs expects.

  build TREE OUT VERSION NAMELEN BLOCKSIZE LOGZONE le|be [INODES ZONES]
      Independent, hand-written Minix image writer. It exists only for
      the variants neither util-linux `mkfs.minix` nor the Linux driver
      can produce: big-endian volumes, a non-zero s_log_zone_size and an
      empty V3 volume with 4096-byte blocks (which the kernel then
      populates). The generator script mounts its little-endian,
      zone == block output with the kernel driver and runs fsck.minix
      on it to validate the writer itself.
"""
import os
import socket
import stat
import struct
import sys


def pat(off, n):
    return bytes((o * 7 + (o >> 8) * 13 + (o >> 16)) & 0xFF for o in range(off, off + n))


def populate(root, version, namelen, bs, lz):
    unit = bs << lz
    root = os.fsencode(root)
    j = lambda *p: os.path.join(root, *[os.fsencode(x) for x in p])
    gid = 100 if version == 1 else 1001  # V1 stores an 8-bit gid

    def put(path, data, mode=0o644):
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, mode)

    for d in ("bin", "etc", "dev", "many", "a/b/c/d", "emptydir"):
        os.makedirs(j(d))
    put(j("hello.txt"), b"hello minix\n")
    os.chown(j("hello.txt"), 1000, gid)
    put(j("empty"), b"", 0o600)
    put(j("bin/run.sh"), b"#!/bin/sh\necho hi\n", 0o755)
    os.link(j("bin/run.sh"), j("bin/run-hard"))
    os.link(j("bin/run.sh"), j("etc/run-other"))
    put(j("bin/suid"), b"s", 0o4755)
    os.symlink(b"../hello.txt", j("etc/link"))
    os.symlink(b"/" + b"/".join([b"0123456789abcdef"] * 12), j("etc/longlink"))
    os.mknod(j("dev/console"), stat.S_IFCHR | 0o620, os.makedev(5, 1))
    os.mknod(j("dev/sdb1"), stat.S_IFBLK | 0o660, os.makedev(8, 17))
    os.mkfifo(j("dev/fifo"), 0o644)
    s = socket.socket(socket.AF_UNIX)
    cwd = os.getcwd()
    os.chdir(j("dev"))
    s.bind("sock")
    s.close()
    os.chdir(cwd)
    for i in range(70):
        put(j("many/f%02d" % i), b"%d\n" % i if i % 35 == 0 else b"")
    put(j("a/b/c/d/deep.txt"), b"deep\n")
    put(j(("max-name-" + "0123456789" * 6)[:namelen]), b"max\n")
    put(os.path.join(root, b"caf\xe9"), b"latin1\n")

    # Dense: seven direct zones plus two behind the single-indirect zone.
    put(j("big.bin"), pat(0, 9 * unit + 100))

    # Sparse: data around every indirection boundary the size allows.
    ptrs = bs // (2 if version == 1 else 4)
    with open(j("sparse.bin"), "wb") as f:
        f.write(pat(0, unit + 10))
        edges = [7 + ptrs, 7 + ptrs + ptrs * ptrs]
        for n, edge in enumerate(edges):
            start = edge * unit - 5
            if (n == 1 and version == 1) or start + unit + 10 >= 2**31:
                continue
            f.seek(start)
            f.write(pat(start, unit + 10))
        f.truncate(f.tell() + 3 * unit)  # trailing hole

    os.utime(j("hello.txt"), (1600000000, 1700000000))
    os.utime(j("etc/link"), (1500000001, 1500000002), follow_symlinks=False)
    os.utime(j("bin"), (1400000000, 1450000000))


class Writer:
    def __init__(self, version, namelen, bs, lz, big, inodes, zones):
        self.v, self.namelen, self.bs, self.lz = version, namelen, bs, lz
        self.e = ">" if big else "<"
        self.ninodes = inodes
        self.isz = 32 if version == 1 else 64
        self.psz = 2 if version == 1 else 4
        self.imap_blocks = -(-(inodes + 1) // (bs * 8))
        self.zmap_blocks = -(-(zones + 1) // (bs * 8))
        self.itable = 2 + self.imap_blocks + self.zmap_blocks
        first_block = self.itable + -(-inodes * self.isz // bs)
        self.fdz = -(-first_block // (1 << lz))
        self.next_zone = self.fdz
        self.limit = zones
        self.img = bytearray()
        self.inodes = {}  # ino -> packed bytes
        self.next_ino = 2
        self.links = {}  # (dev, ino) -> [minix ino, nlink]

    def write(self, off, data):
        if len(self.img) < off + len(data):
            self.img.extend(bytes(off + len(data) - len(self.img)))
        self.img[off : off + len(data)] = data

    def alloc(self, data):
        z = self.next_zone
        self.next_zone += 1
        self.write((z << self.lz) * self.bs, data)
        return z

    def indirect(self, ptrs, level):
        n = self.bs // self.psz
        if level > 1:
            span = n ** (level - 1)
            ptrs = [self.indirect(ptrs[i : i + span], level - 1) for i in range(0, len(ptrs), span)]
        if not any(ptrs):
            return 0
        return self.alloc(struct.pack(self.e + "%d%s" % (len(ptrs), "H" if self.v == 1 else "I"), *ptrs))

    def store(self, read, size):
        """Write file data zone by zone; all-zero zones become holes."""
        zs = self.bs << self.lz
        ptrs = []
        for zi in range(-(-size // zs)):
            chunk = read(zi * zs, min(zs, size - zi * zs))
            ptrs.append(self.alloc(chunk) if chunk.strip(b"\0") else 0)
        n = self.bs // self.psz
        zones = ptrs[:7] + [0] * (7 - len(ptrs[:7]))
        zones.append(self.indirect(ptrs[7 : 7 + n], 1))
        zones.append(self.indirect(ptrs[7 + n : 7 + n + n * n], 2))
        rest = ptrs[7 + n + n * n :]
        if self.v == 1:
            assert not rest, "file too large for V1"
        else:
            zones.append(self.indirect(rest, 3))
        return zones

    def inode(self, ino, st, nlink, size, zones):
        e = self.e
        if self.v == 1:
            raw = struct.pack(e + "HHIIBB9H", st.st_mode, st.st_uid, size, int(st.st_mtime), st.st_gid, nlink, *zones)
        else:
            raw = struct.pack(
                e + "HHHHIIII10I", st.st_mode, nlink, st.st_uid, st.st_gid, size,
                int(st.st_atime), int(st.st_mtime), int(st.st_ctime), *zones,
            )
        self.inodes[ino] = raw

    def add_dir(self, path, ino, parent):
        st = os.lstat(path)
        ents = [(ino, b"."), (parent, b"..")]
        subdirs = 0
        for name in sorted(os.listdir(path)):
            assert len(name) <= self.namelen, name
            child = os.path.join(path, name)
            cst = os.lstat(child)
            if stat.S_ISDIR(cst.st_mode):
                cino = self.next_ino
                self.next_ino += 1
                self.add_dir(child, cino, ino)
                subdirs += 1
            else:
                cino = self.add_node(child, cst)
            ents.append((cino, name))
        fmt = self.e + ("I" if self.v == 3 else "H") + "%ds" % self.namelen
        data = b"".join(struct.pack(fmt, i, n) for i, n in ents)
        zones = self.store(lambda off, n: data[off : off + n], len(data))
        self.inode(ino, st, 2 + subdirs, len(data), zones)

    def add_node(self, path, st):
        key = (st.st_dev, st.st_ino)
        if key in self.links:
            return self.links[key]
        ino = self.next_ino
        self.next_ino += 1
        self.links[key] = ino
        nz = 9 if self.v == 1 else 10
        zones, size = [0] * nz, 0
        if stat.S_ISREG(st.st_mode):
            size = st.st_size
            with open(path, "rb") as f:
                def read(off, n):
                    f.seek(off)
                    return f.read(n)
                zones = self.store(read, size)
        elif stat.S_ISLNK(st.st_mode):
            target = os.readlink(path)
            size = len(target)
            zones = self.store(lambda off, n: target[off : off + n], size)
        elif stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
            zones[0] = (os.major(st.st_rdev) << 8) | os.minor(st.st_rdev)
        self.inode(ino, st, st.st_nlink, size, zones)
        return ino

    def bitmap(self, used, blocks):
        bits = bytearray(b"\xff" * (blocks * self.bs))
        for i in range(used, blocks * self.bs * 8):
            if i < self.limit_bits:
                bits[i // 8] &= ~(1 << (i % 8))
        if self.e == ">":  # 16-bit words in the volume's byte order
            bits[0::2], bits[1::2] = bits[1::2], bits[0::2]
        return bits

    def finish(self, out):
        assert self.next_ino - 1 <= self.ninodes, "raise INODES"
        assert self.next_zone <= self.limit, "raise ZONES"
        e, bs = self.e, self.bs
        n = bs // self.psz
        max_size = min((7 + n + n * n + (n**3 if self.v > 1 else 0)) * (bs << self.lz), 0x7FFFFFFF)
        magic = {(1, 14): 0x137F, (1, 30): 0x138F, (2, 14): 0x2468, (2, 30): 0x2478, (3, 60): 0x4D5A}[(self.v, self.namelen)]
        if self.v == 3:
            sb = struct.pack(
                e + "IHHHHHHIIHHHBx", self.ninodes, 0, self.imap_blocks, self.zmap_blocks,
                self.fdz, self.lz, 0, max_size, self.limit, magic, 0, bs, 0,
            )
        else:
            sb = struct.pack(
                e + "HHHHHHIHHI", self.ninodes, self.limit if self.v == 1 else 0, self.imap_blocks,
                self.zmap_blocks, self.fdz, self.lz, max_size, magic, 1, self.limit if self.v == 2 else 0,
            )
        self.write(1024, sb)
        self.limit_bits = self.ninodes + 1
        self.write(2 * bs, self.bitmap(self.next_ino, self.imap_blocks))
        self.limit_bits = self.limit - self.fdz + 1
        self.write((2 + self.imap_blocks) * bs, self.bitmap(self.next_zone - self.fdz + 1, self.zmap_blocks))
        for ino, raw in self.inodes.items():
            self.write(self.itable * bs + (ino - 1) * self.isz, raw)
        self.img.extend(bytes((self.limit << self.lz) * bs - len(self.img)))
        with open(out, "wb") as f:
            f.write(self.img)


def build(tree, out, version, namelen, bs, lz, order, inodes=128, zones=0):
    version, namelen, bs, lz, inodes, zones = (int(x) for x in (version, namelen, bs, lz, inodes, zones))
    trim = zones == 0
    w = Writer(version, namelen, bs, lz, order == "be", inodes, zones or 4096)
    w.add_dir(os.fsencode(tree), 1, 1)
    if trim:  # shrink the volume to what was used, plus two free zones
        w.limit = w.next_zone + 2
    w.finish(out)


if __name__ == "__main__":
    if sys.argv[1] == "populate":
        populate(sys.argv[2], *(int(x) for x in sys.argv[3:7]))
    else:
        build(*sys.argv[2:])

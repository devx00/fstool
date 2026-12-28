#!/usr/bin/env python3
# Populate a mounted XFS fixture of tests/xfs.rs and (second mode) dump the
# manifest the tests compare against. Called by xfs_mkfixtures.sh.
#   xfs_populate.py fill <mnt> <profile>            profile: v5 | v4 | v4ft
#   xfs_populate.py manifest <mnt> <profile> <out>
import os, sys, socket, subprocess, stat

def fnv(data):
    h = 0xcbf29ce484222325
    for b in data:
        h = ((h ^ b) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h

def pat(seed, n):
    # Low-entropy but position-dependent content.
    return bytes(((seed * 131 + j * 17 + (j >> 8)) % 251) for j in range(n))

def bulk_name(prefix, i, pad):
    return ("%s%05d_" % (prefix, i)) + "x" * pad

PROFILES = {
    # (count, name pad) per directory form; attr (count, value length)
    "v5": dict(bs=1024, block=(60, 20), leaf=(300, 30), node=(700, 30), bt=(8000, 190),
               attr_leaf=(12, 100), attr_node=(300, 60), attr_deep=(1600, 40),
               frag=2000, btfork=70, holes=6500),
    "v4": dict(bs=512, block=(30, 20), leaf=(300, 30), node=(700, 30), bt=(1200, 190),
               attr_leaf=(6, 50), attr_node=(120, 40), attr_deep=(700, 40),
               frag=800, btfork=40, holes=2500),
    "v4ft": dict(bs=4096, block=(40, 20), leaf=(400, 30), node=None, bt=None,
                 attr_leaf=(40, 100), attr_node=None, attr_deep=None,
                 frag=0, btfork=0, holes=0),
}

def fragment(mnt, bs, nholes):
    """Allocate all free space, then free `nholes` isolated single blocks."""
    j = lambda *a: os.path.join(mnt, *a)
    # Metadata updates may dip into the reserve pool, which is contiguous.
    subprocess.check_call(["xfs_io", "-x", "-c", "resblks 0", mnt])
    with open(j("filler3"), "wb") as f:
        f.write(b"\0" * (64 * bs))
    os.sync()
    sv = os.statvfs(mnt)
    size = sv.f_bavail * sv.f_frsize - 2 * 1024 * 1024
    subprocess.check_call(["xfs_io", "-f", "-c", "falloc 0 %d" % size, j("filler")])
    fd = os.open(j("filler2"), os.O_WRONLY | os.O_CREAT, 0o644)
    for chunk in (65536, bs):
        try:
            while True:
                os.write(fd, b"\0" * chunk)
        except OSError:
            pass
    os.close(fd)
    os.sync()
    os.unlink(j("filler3"))
    os.sync()
    cmds = ["fpunch %d %d" % (64 * bs + i * 2 * bs, bs) for i in range(nholes)]
    for k in range(0, len(cmds), 400):
        args = []
        for c in cmds[k:k + 400]:
            args += ["-c", c]
        subprocess.check_call(["xfs_io"] + args + [j("filler")])
    os.sync()

def w(path, data, mode=0o644):
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)

def append_sync(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    os.write(fd, data)
    os.fsync(fd)
    os.close(fd)

def fill(mnt, profile):
    p = PROFILES[profile]
    bs = p["bs"]
    j = lambda *a: os.path.join(mnt, *a)
    w(j("small.txt"), b"hello xfs\n")
    w(j("empty"), b"")
    w(j("n" * 255), b"long name\n")
    # shortform directory with every entry type
    os.mkdir(j("sf"))
    w(j("sf", "a"), b"a")
    w(j("sf", "b"), b"bb")
    os.mkdir(j("sf", "sub"))
    os.symlink("../small.txt", j("sf", "link"))
    w(os.path.join(mnt.encode(), b"sf", b"bad\xff\xfename"), b"non-utf8\n")
    os.setxattr(j("sf"), "user.dirattr", b"on a directory")
    # deep path
    os.makedirs(j("d1", "d2", "d3", "d4", "d5"))
    w(j("d1", "d2", "d3", "d4", "d5", "f"), b"deep\n")
    # block-form directory
    os.mkdir(j("blockdir"))
    n, pad = p["block"]
    for i in range(n):
        w(j("blockdir", bulk_name("b", i, pad)), b"%d" % i)
    # leaf / node directories of empty files
    for name, key in (("leafdir", "leaf"), ("nodedir", "node")):
        if p[key]:
            n, pad = p[key]
            os.mkdir(j(name))
            for i in range(n):
                os.close(os.open(j(name, bulk_name(name[0], i, pad)), os.O_CREAT | os.O_WRONLY, 0o644))
    # special files
    os.mkdir(j("special"))
    os.mknod(j("special", "chr"), 0o640 | stat.S_IFCHR, os.makedev(1, 3))
    os.mknod(j("special", "blk"), 0o660 | stat.S_IFBLK, os.makedev(7, 300))
    os.mkfifo(j("special", "fifo"), 0o600)
    s = socket.socket(socket.AF_UNIX)
    s.bind(j("special", "sock"))
    s.close()
    # symlinks: inline and remote (two blocks on 512/1024-byte block sizes)
    os.mkdir(j("links"))
    os.symlink("short/target", j("links", "inline"))
    os.symlink("/".join(["r%03d" % i + "y" * 96 for i in range(10)]) + "/endofpath", j("links", "remote"))
    # hard links
    os.mkdir(j("hard"))
    w(j("hard", "a"), b"linked\n")
    os.link(j("hard", "a"), j("hard", "b"))
    os.link(j("hard", "a"), j("hard", "c"))
    # ownership / mode / times / project id
    os.mkdir(j("meta"))
    w(j("meta", "owned"), b"owned\n")
    os.chown(j("meta", "owned"), 1234, 5678)
    os.chmod(j("meta", "owned"), 0o4751)
    os.utime(j("meta", "owned"), (1000000000, 1000000001))
    w(j("meta", "proj"), b"proj\n")
    subprocess.check_call(["xfs_io", "-c", "chproj 42", j("meta", "proj")])
    if profile == "v5":
        w(j("meta", "future"), b"bigtime\n")
        os.utime(j("meta", "future"), (7258118400, 7258118400))
        w(j("meta", "past"), b"before 1970\n")
        os.utime(j("meta", "past"), (-86400, -86400))
    # files
    os.mkdir(j("files"))
    w(j("files", "big"), pat(1, 300000))
    with open(j("files", "sparse"), "wb") as f:
        f.write(pat(2, 5000))
        f.seek(1048576 + 3)
        f.write(pat(3, 7000))
    subprocess.check_call(["xfs_io", "-f", "-c", "falloc 0 262144", "-c", "pwrite -q -S 0x5a 65536 5000",
                           "-c", "fsync", j("files", "prealloc")])
    subprocess.check_call(["xfs_io", "-f", "-c", "falloc 0 131072", "-c", "fsync", j("files", "prealloc_only")])
    if p["frag"]:
        fd = os.open(j("files", "frag"), os.O_WRONLY | os.O_CREAT, 0o644)
        for i in range(p["frag"]):
            os.pwrite(fd, ((b"blk%07d." % i) * (bs // 11 + 1))[:bs], i * 2 * bs)
        os.fsync(fd)
        os.close(fd)
    if profile == "v5":
        w(j("files", "reflink_src"), pat(4, 100000))
        os.sync()
        subprocess.check_call(["cp", "--reflink=always", j("files", "reflink_src"), j("files", "reflink_dst")])
        with open(j("files", "reflink_dst"), "r+b") as f:
            f.seek(50000)
            f.write(b"CHANGED-IN-CLONE")
    # attributes
    os.mkdir(j("attrs"))
    w(j("attrs", "short"), b"s")
    os.setxattr(j("attrs", "short"), "user.a", b"1")
    os.setxattr(j("attrs", "short"), "trusted.t", b"two")
    os.setxattr(j("attrs", "short"), "security.s", b"three")
    os.setxattr(j("attrs", "short"), "user.empty", b"")
    for name, key in (("leaf", "attr_leaf"), ("node", "attr_node"), ("deep", "attr_deep")):
        if p[key]:
            n, vlen = p[key]
            w(j("attrs", name), b"x")
            for i in range(n):
                os.setxattr(j("attrs", name), "user.%s%04d" % (name[0], i), pat(i, vlen))
    w(j("attrs", "remote"), b"r")
    os.setxattr(j("attrs", "remote"), "user.small", b"tiny")
    os.setxattr(j("attrs", "remote"), "user.big3k", pat(77, 3000))
    os.setxattr(j("attrs", "remote"), "trusted.big60k", pat(78, 60000))
    os.setxattr(j("attrs", "remote"), "user.max", pat(79, 65536))
    os.symlink("attr-on-symlink", j("attrs", "symlink"))
    os.setxattr(j("attrs", "symlink"), "trusted.onlink", b"link attr", follow_symlinks=False)
    if p["holes"]:
        # With free space reduced to isolated single blocks, every block a
        # directory or an attribute fork gains is its own extent, so both
        # outgrow the inode and become B-tree forks.
        w(j("btsrc"), b"link target of every btdir entry\n")
        w(j("attrs", "btfork"), b"b")
        os.mkdir(j("btdir"))
        os.sync()
        fragment(mnt, bs, p["holes"])
        n, pad = p["bt"]
        for i in range(n):
            os.link(j("btsrc"), j("btdir", bulk_name("t", i, pad)))
        for i in range(p["btfork"]):
            os.setxattr(j("attrs", "btfork"), "user.f%04d" % i, pat(i, bs + 100))
        os.sync()
        os.unlink(j("filler"))
        os.unlink(j("filler2"))
    os.sync()

def hexb(b):
    return b.hex() if b else "-"

def manifest(mnt, profile, out):
    p = PROFILES[profile]
    bulk = {}
    for name, key in (("blockdir", "block"), ("leafdir", "leaf"), ("nodedir", "node"), ("btdir", "bt")):
        if p[key]:
            bulk[name.encode()] = (name[0] if name != "btdir" else "t", p[key][0], p[key][1])
    if os.path.isdir(os.path.join(mnt, "spino")):
        bulk[b"spino"] = ("s", len(os.listdir(os.path.join(mnt, "spino"))), 0)
    bulk_attr = {}
    for name, key in (("leaf", "attr_leaf"), ("node", "attr_node"), ("deep", "attr_deep")):
        if p[key]:
            bulk_attr[b"attrs/" + name.encode()] = (name[0], p[key][0], p[key][1])
    if p["btfork"]:
        bulk_attr[b"attrs/btfork"] = ("f", p["btfork"], p["bs"] + 100)
    lines = []
    root = mnt.encode()
    def emit(rel):
        full = os.path.join(root, rel) if rel else root
        st = os.lstat(full)
        kind = {stat.S_IFREG: "f", stat.S_IFDIR: "d", stat.S_IFLNK: "l", stat.S_IFCHR: "c",
                stat.S_IFBLK: "b", stat.S_IFIFO: "p", stat.S_IFSOCK: "s"}[stat.S_IFMT(st.st_mode)]
        extra = "-"
        if kind == "f":
            with open(full, "rb") as f:
                extra = "%016x" % fnv(f.read())
        elif kind == "l":
            extra = os.readlink(full).hex()
        elif kind in "cb":
            extra = "%d:%d" % (os.major(st.st_rdev), os.minor(st.st_rdev))
        lines.append("\t".join([kind, hexb(rel), "%o" % stat.S_IMODE(st.st_mode), str(st.st_uid), str(st.st_gid),
                                str(st.st_nlink), str(st.st_size), str(st.st_mtime_ns // 10**9), str(st.st_ctime_ns // 10**9),
                                str(st.st_ino), str(st.st_blocks), extra]))
        if rel in bulk_attr:
            pre, n, vlen = bulk_attr[rel]
            assert len(os.listxattr(full, follow_symlinks=False)) == n
            lines.append("\t".join(["XB", hexb(rel), pre, str(n), str(vlen)]))
        else:
            for a in sorted(os.listxattr(full, follow_symlinks=False)):
                v = os.getxattr(full, a, follow_symlinks=False)
                lines.append("\t".join(["X", hexb(rel), a.encode().hex(), str(len(v)), "%016x" % fnv(v)]))
        if kind == "d":
            names = sorted(os.listdir(full))
            if rel in bulk:
                pre, n, pad = bulk[rel]
                assert names == sorted(bulk_name(pre, i, pad).encode() for i in range(n))
                lines.append("\t".join(["B", hexb(rel), pre, str(n), str(pad)]))
            else:
                for nme in names:
                    emit(os.path.join(rel, nme) if rel else nme)
    emit(b"")
    sv = os.statvfs(mnt)
    lines.append("\t".join(["S", str(sv.f_bsize), str(sv.f_blocks), str(sv.f_bfree), str(sv.f_files), str(sv.f_ffree)]))
    with open(out, "w") as f:
        f.write("\n".join(lines) + "\n")

if __name__ == "__main__":
    if sys.argv[1] == "fill":
        fill(sys.argv[2], sys.argv[3])
    else:
        manifest(sys.argv[2], sys.argv[3], sys.argv[4])

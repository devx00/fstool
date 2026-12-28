#!/bin/sh
# Build the JFS fixtures used by tests/jfs.rs.
#
# Runs ONLY inside a privileged Linux container whose kernel matches the
# docker VM (never on the macOS host):
#
#   docker run --rm -i --privileged -v /lib/modules:/lib/modules:ro \
#       -v "$B/mod":/mod -v "$B/out":/out \
#       -v "$PWD/tests/jfs_mkfixtures.sh":/mk.sh:ro ubuntu:24.04 sh /mk.sh
#
# ($B is a small scratch directory under the repo, the only host path the
# docker VM shares.) /mod caches jfs.ko.zst and nls_utf8.ko.zst (from
# linux-modules-extra-$(uname -r)); /out
# receives `jfs_*.img.zst` and `jfs_*.expect.zst`, which are copied into
# tests/. The script loads the jfs module, loop-mounts images that live in
# the container's own /tmp, and unloads the module again on exit.
#
# Tools: jfsutils 1.1.15 (jfs_mkfs, jfs_fsck), Linux 6.8.0-100-generic
# jfs.ko, attr 2.5.2, acl 2.3.2, zstd 1.5.5.
set -eu

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq jfsutils attr acl zstd kmod perl >/dev/null

T=/tmp/jfsfix
mkdir -p "$T/m"
cd "$T" || exit 1

if [ ! -f /mod/jfs.ko.zst ] || [ ! -f /mod/nls_utf8.ko.zst ]; then
    apt-get download "linux-modules-extra-$(uname -r)" >/dev/null
    dpkg-deb --fsys-tarfile linux-modules-extra-*.deb |
        tar -x --wildcards '*/fs/jfs/jfs.ko.zst' '*/fs/nls/nls_utf8.ko.zst'
    find . -name jfs.ko.zst -exec cp {} /mod/ \;
    find . -name nls_utf8.ko.zst -exec cp {} /mod/ \;
    rm -f linux-modules-extra-*.deb
fi

cleanup() {
    umount "$T/m" 2>/dev/null || true
    for l in $LOOPS; do losetup -d "$l" 2>/dev/null || true; done
    rmmod jfs 2>/dev/null || true
    rmmod nls_utf8 2>/dev/null || true
    rmmod nls_ucs2_utils 2>/dev/null || true
}
LOOPS=""
trap cleanup EXIT

modprobe nls_ucs2_utils
zstd -dqf /mod/nls_utf8.ko.zst -o "$T/nls_utf8.ko"
insmod "$T/nls_utf8.ko"
zstd -dqf /mod/jfs.ko.zst -o "$T/jfs.ko"
insmod "$T/jfs.ko"

# ---------------------------------------------------------------------
# Manifest: one line per path, tab separated:
#   path type mode uid gid nlink size atime mtime ctime ino major:minor
#   st_blocks data xattrs
# data is "crc:len" (POSIX cksum) for regular files, the target for
# symlinks; xattrs is "name=hex;name=hex".
# ---------------------------------------------------------------------
cat >"$T/manifest.pl" <<'EOF'
use strict;
use File::Find;
my $root = shift;
my @l;
find({ wanted => sub { push @l, $_ }, no_chdir => 1 }, $root);
for my $p (sort @l) {
    my @s = lstat($p);
    my $rel = $p eq $root ? "." : substr($p, length($root) + 1);
    my $fmt = $s[2] & 0170000;
    my %t = (0100000, "f", 0040000, "d", 0120000, "l", 0020000, "c",
             0060000, "b", 0010000, "p", 0140000, "s");
    my $t = $t{$fmt};
    my $data = "-";
    if ($t eq "f") {
        open(my $fh, "-|", "cksum", $p) or die;
        my $o = <$fh>;
        close $fh;
        my ($crc, $len) = split / /, $o;
        $data = "$crc:$len";
    } elsif ($t eq "l") {
        $data = readlink($p);
    }
    my $r = $s[6];
    my $maj = (($r >> 8) & 0xfff) | (($r >> 32) & ~0xfff);
    my $min = ($r & 0xff) | (($r >> 12) & ~0xff);
    my @x;
    open(my $fh, "-|", "getfattr", "-h", "-d", "-m", "-", "-e", "hex",
         "--absolute-names", "--", $p) or die;
    while (<$fh>) {
        push @x, "$1=$2" if /^([^=#]+)=0x([0-9a-f]*)$/;
    }
    close $fh;
    my $x = @x ? join(";", sort @x) : "-";
    print join("\t", $rel, $t, sprintf("%o", $s[2] & 07777), $s[4], $s[5],
               $s[3], $s[7], $s[8], $s[9], $s[10], $s[1], "$maj:$min",
               $s[12], $data, $x), "\n";
}
EOF

# Write 4 KiB blocks, each holding its own block number 512 times, at
# block numbers start, start+step, ... (count of them), in the given order.
cat >"$T/frag.pl" <<'EOF'
my ($f, $n, $step, $start, $rev) = @ARGV;
open(my $h, "+>", $f) or die;
binmode $h;
for (my $k = 0; $k < $n; $k++) {
    my $i = $rev ? $n - 1 - $k : $k;
    my $b = $start + $i * $step;
    sysseek($h, $b * 4096, 0);
    syswrite($h, pack("Q<", $b) x 512);
}
close $h;
EOF

finish() { # name: manifest, unmount, fsck, compress
    sync -f "$T/m"
    perl "$T/manifest.pl" "$T/m" | zstd -19 -q -o "/out/jfs_$1.expect.zst" -f
    umount "$T/m"
    jfs_fsck -n "$T/$1.img" >"$T/$1.fsck" 2>&1 || {
        cat "$T/$1.fsck"
        exit 1
    }
    zstd -19 --long=27 -q -f "$T/$1.img" -o "/out/jfs_$1.img.zst"
}

# ---------------------------------------------------------------------
# linux: default jfs_mkfs (inline log, directory index), everything.
# Mounted with iocharset=utf8, so names are stored as real UCS-2.
# ---------------------------------------------------------------------
truncate -s 56M linux.img
jfs_mkfs -q -L fixlinux linux.img >/dev/null
mount -o loop,noatime,iocharset=utf8 linux.img m
(
    cd "$T/m" || exit 1
    printf 'hello, jfs\n' >hello.txt
    : >empty
    mkdir -p a/b/c/d/e
    printf 'deep\n' >a/b/c/d/e/file

    # Stays inline in the inode (at most 8 slots).
    mkdir dir_inline
    for n in a b c; do printf '%s\n' "$n" >"dir_inline/$n"; done

    # Leaves the inode: one leaf page, index table still/just outgrown.
    mkdir dir_leaf
    i=0
    while [ $i -lt 60 ]; do
        printf '%d\n' $i >"dir_leaf/entry_with_a_longer_name_$i"
        i=$((i + 1))
    done
    rm dir_leaf/entry_with_a_longer_name_7 dir_leaf/entry_with_a_longer_name_33

    # Splits repeatedly: root -> internal -> leaf pages.
    mkdir dir_big
    i=0
    while [ $i -lt 1600 ]; do
        : >"dir_big/$(printf 'e%04d' $i)"
        i=$((i + 1))
    done
    i=0
    while [ $i -lt 1600 ]; do
        rm "dir_big/$(printf 'e%04d' $i)"
        i=$((i + 13))
    done
    i=0
    while [ $i -lt 40 ]; do
        printf 'x' >"dir_big/$(printf 'long-%03d-%0200d' $i $i)"
        i=$((i + 1))
    done
    mkdir dir_big/sub
    printf 'in sub\n' >dir_big/sub/f

    # Long and Unicode names (UCS-2 on disk).
    mkdir names
    : >"names/$(printf '%0255d' 7)"
    : >"names/$(perl -e 'print "\xd0\xb6" x 127')"
    : >"names/$(perl -e 'print "\xe6\xbc\xa2" x 85')"
    printf 'umlaut\n' >'names/Grüße-ÄÖÜ-ß.txt'
    printf 'cyr\n' >'names/Привет мир.txt'
    printf 'cjk\n' >'names/日本語のファイル名.txt'
    printf 'mixed\n' >'names/a€b…c—d'
    mkdir 'names/каталог'
    printf 'x\n' >'names/каталог/файл'
    # Outside the BMP: the kernel's utf8 NLS refuses it.
    touch "names/$(printf 'emoji-\360\237\230\200')" 2>/dev/null || true

    # Hard links.
    printf 'linked\n' >hl_a
    ln hl_a dir_inline/hl_b
    ln hl_a hl_c

    # Symlinks: in-inode (short, and long enough to cover the inline EA
    # area) and in an extent.
    ln -s hello.txt sl_fast
    ln -s "$(perl -e 'print "t" x 200')" sl_fast200
    ln -s "$(perl -e 'print "u" x 255')" sl_255
    ln -s "$(perl -e 'print "v" x 256')" sl_256
    ln -s "$(perl -e 'print "dir/" x 250')" sl_long
    ln -s 'names/Привет мир.txt' sl_unicode

    # Special files.
    mknod chr c 1 3
    mknod blk b 8 1
    mknod chr_big c 240 70000
    mkfifo fifo
    perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Local => "sock", Listen => 1) or die'

    # Ownership, modes, times.
    printf 'owned\n' >owned
    chown 1234:5678 owned
    chmod 4751 owned
    touch -a -d '2001-02-03 04:05:06 UTC' owned
    touch -m -d '2010-11-12 13:14:15 UTC' owned
    mkdir sticky
    chmod 1777 sticky
    chown 65534:100000 sticky

    # Extended attributes: inline in the inode, and in an extent.
    printf 'xattr\n' >xa_inline
    setfattr -n user.small -v tiny xa_inline
    printf 'xattr\n' >xa_extent
    setfattr -n user.first -v "$(perl -e 'print "A" x 700')" xa_extent
    setfattr -n user.second -v "$(perl -e 'print "B" x 3000')" xa_extent
    setfattr -n user.third -v 0x000102feff xa_extent
    setfattr -n trusted.t -v trusted xa_extent
    setfattr -n security.s -v sec xa_extent
    printf 'acl\n' >xa_acl
    setfacl -m u:1000:rw,g:2000:r xa_acl
    mkdir xa_dir
    setfattr -n user.on_dir -v dirvalue xa_dir
    setfacl -d -m u:1000:rwx xa_dir
    ln -s hello.txt xa_link
    setfattr -h -n trusted.on_link -v linkvalue xa_link
    # Inline EA first, then enough extents to need the EA's slots.
    : >xa_frag
    setfattr -n user.pre -v before xa_frag
    perl "$T/frag.pl" xa_frag 14 2 0 0
    setfattr -n user.pre -v before xa_frag 2>/dev/null || true

    # File data: contiguous, sparse inside the inode, one leaf level, and
    # internal + leaf levels; leading and trailing holes.
    perl "$T/frag.pl" dense 256 1 0 0
    perl "$T/frag.pl" sparse_small 3 5 2 0
    truncate -s 100000 sparse_small
    perl "$T/frag.pl" frag_leaf 400 2 1 1
    perl "$T/frag.pl" frag_deep 4500 2 3 0
    truncate -s 40000000 frag_deep
    truncate -s 5000000 hole_only
)
finish linux

# ---------------------------------------------------------------------
# os2: jfs_mkfs -O (case-insensitive OS/2 flavour), iocharset=utf8.
# ---------------------------------------------------------------------
truncate -s 16M os2.img
jfs_mkfs -q -O -L fixos2 os2.img >/dev/null
mount -o loop,noatime,iocharset=utf8 os2.img m
(
    cd "$T/m" || exit 1
    printf 'readme\n' >ReadMe.TXT
    mkdir MixedCase
    printf 'inner\n' >MixedCase/Inner.File
    printf 'ae\n' >'Ärger.txt'
    printf 'cyr\n' >'ПРИВЕТ.txt'
    mkdir Many
    i=0
    while [ $i -lt 300 ]; do
        printf '%d\n' $i >"Many/$(printf 'File_%03d_With_Mixed_Case_Name' $i)"
        i=$((i + 1))
    done
    ln -s ReadMe.TXT Link
)
finish os2

# ---------------------------------------------------------------------
# legacy: the directory-index flag cleared in both superblocks before the
# first mount, so the kernel writes the older leaf-entry layout (13 name
# characters in the head slot, no index). Mounted without iocharset, the
# Linux default: every byte of a name becomes one 16-bit unit.
# ---------------------------------------------------------------------
truncate -s 16M legacy.img
jfs_mkfs -q -L fixlegacy legacy.img >/dev/null
perl -e '
    open(my $h, "+<", "legacy.img") or die;
    for my $o (0x8000, 0xf000) {
        sysseek($h, $o + 36, 0); sysread($h, my $b, 4);
        my $f = unpack("L<", $b) & ~0x00200000;
        sysseek($h, $o + 36, 0); syswrite($h, pack("L<", $f));
    }'
mount -o loop,noatime legacy.img m
(
    cd "$T/m" || exit 1
    printf 'small\n' >small
    mkdir inline
    printf '1\n' >inline/thirteen_char
    printf '2\n' >inline/fourteen_chars
    printf '3\n' >inline/x
    mkdir leaf
    i=0
    while [ $i -lt 500 ]; do
        printf '%d\n' $i >"leaf/$(printf 'n%03d' $i)"
        i=$((i + 1))
    done
    i=0
    while [ $i -lt 30 ]; do
        printf '%d\n' $i >"leaf/$(printf 'a-much-longer-legacy-name-%03d-%060d' $i $i)"
        i=$((i + 1))
    done
    ln -s small link
    mkdir uni
    printf 'cyr\n' >'uni/Привет мир.txt'
    printf 'umlaut\n' >'uni/Grüße-ÄÖÜ-ß.txt'
    printf 'cjk\n' >'uni/日本語のファイル名.txt'
    printf 'emoji\n' >"uni/$(printf 'emoji-\360\237\230\200')"
    : >"uni/$(perl -e 'print "\xe6\xbc\xa2" x 85')"
)
finish legacy

# ---------------------------------------------------------------------
# Dirty logs: an inline-log volume and an external-log volume, each
# copied while mounted (after sync) and, for the external log, again
# after a clean unmount.
# ---------------------------------------------------------------------
truncate -s 16M inlog.img
jfs_mkfs -q -L fixinlog inlog.img >/dev/null
mount -o loop,noatime inlog.img m
printf 'written before the copy\n' >m/file
mkdir m/d
printf 'x\n' >m/d/x
sync -f m
sleep 2
sync -f m
cp inlog.img inlog_dirty.img
umount m
zstd -19 -q -f inlog_dirty.img -o /out/jfs_inlog_dirty.img.zst

truncate -s 16M extlog.img
truncate -s 16M extlog_journal.img
LA=$(losetup -f --show extlog.img)
LOOPS="$LOOPS $LA"
LB=$(losetup -f --show extlog_journal.img)
LOOPS="$LOOPS $LB"
jfs_mkfs -q -L fixextlog -j "$LB" "$LA" >/dev/null
mount -o noatime "$LA" m
printf 'external log\n' >m/file
mkdir m/d
printf 'y\n' >m/d/y
sync -f m
sleep 2
sync -f m
cp extlog.img extlog_dirty.img
umount m
losetup -d "$LA" "$LB"
LOOPS=""
zstd -19 -q -f extlog_dirty.img -o /out/jfs_extlog_dirty.img.zst
zstd -19 -q -f extlog.img -o /out/jfs_extlog.img.zst

ls -l /out

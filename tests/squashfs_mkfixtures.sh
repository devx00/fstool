#!/bin/sh
# Regenerate the SquashFS fixtures: tests/squashfs_*.sqsh and
# tests/squashfs_tree.manifest.
#
#   usage: sh tests/squashfs_mkfixtures.sh        (from the repository root)
#
# Needs docker and network access. Everything is built and run inside one
# `--rm` Debian container as plain-file tools: no mounts, no loop devices,
# no kernel drivers. The source tree every image holds is created in the
# container's own filesystem (ownership, device nodes and xattrs need a
# Linux filesystem and root) by the embedded mktree.pl, which also prints
# the manifest the tests compare against.
#
# Tools:
#   mksquashfs 1.3r3, 2.0r2, 2.1-r2, 2.2-r2, 3.0, 3.1-r2, 3.4
#       https://sourceforge.net/projects/squashfs/files/
#   mksquashfs 4.7.5 (git 3bd46f82c9163459bd78cbe6917e595ac2459a7d)
#       https://github.com/plougher/squashfs-tools
#       built with gzip, lzma (via liblzma), lzo, xz, lz4 and zstd
#   vendor LZMA forks from firmware-mod-kit
#       https://github.com/rampageX/firmware-mod-kit
#       (c72f45d7a062156125ae00cb867d8a614b50b963), src/ and src/others/
#   Debian bookworm arm64: gcc 12.2, zlib 1.2.13, liblzma 5.4.1
#
# The historic tools predate 64-bit hosts. They are built unmodified except
# for what a 64-bit build needs to produce the layout a 32-bit build did
# (all listed under "portability patches" below); none changes the format.
#
# Images embed their build time, so regenerated fixtures differ from the
# committed ones in the superblock time (and, before 3.0, in the time
# reported for symlinks, devices, fifos and sockets, which the tests take
# from the superblock).
set -eu

ROOT=$(pwd)
OUT=$ROOT/target/squashfs-fixtures
rm -rf "$OUT"
mkdir -p "$OUT/src"
cd "$OUT/src"

sf=https://sourceforge.net/projects/squashfs/files
get() { # get <dir> <url path>
    curl -sSL -o "$1.tar.gz" "$sf/$2/download"
    tar xzf "$1.tar.gz"
    rm "$1.tar.gz"
}
get squashfs1.3r3 squashfs/squashfs1.3r3/squashfs1.3r3.tar.gz
get squashfs2.0r2 OldFiles/squashfs2.0r2/squashfs2.0-r2.tar.gz
get squashfs2.1-r2 OldFiles/squashfs2.1-r2/squashfs2.1-r2.tar.gz
get squashfs2.2-r2 squashfs/squashfs2.2-r2/squashfs2.2-r2.tar.gz
get squashfs3.0 squashfs/squashfs3.0/squashfs3.0.tar.gz
get squashfs3.1-r2 OldFiles/squashfs3.1-r2/squashfs3.1-r2.tar.gz
get squashfs3.4 squashfs/squashfs3.4/squashfs3.4.tar.gz
git clone -q https://github.com/plougher/squashfs-tools.git sqt
git -C sqt checkout -q 3bd46f82c9163459bd78cbe6917e595ac2459a7d
git clone -q https://github.com/rampageX/firmware-mod-kit.git fmk-repo
git -C fmk-repo checkout -q c72f45d7a062156125ae00cb867d8a614b50b963
mv fmk-repo/src fmk
rm -rf fmk-repo
cd "$OUT"

# ---- the source tree ------------------------------------------------------
cat > mktree.pl <<'MKTREE_EOF'
#!/usr/bin/perl
# Build the deterministic source tree shared by every squashfs fixture and
# print its manifest (one tab-separated line per entry) on stdout.
#   usage: mktree.pl <dir>      (run as root: chown + mknod)
use strict;
use warnings;
use Socket;
use Fcntl qw(:mode);

my $root = shift or die "usage: mktree.pl <dir>\n";
my $T0 = 1000000000;
my @ents;    # [kind, path, mode, uid, gid, mtime, rdev, extra]
my $seq = 0;

sub text {
    my ($n) = @_;
    my ($s, $i) = ('', 0);
    while (length($s) < $n) { $s .= sprintf("line %02d of the squashfs fixture text\n", $i++ % 16); }
    return substr($s, 0, $n);
}

sub rnd {
    my ($seed, $n) = @_;
    my ($x, $s) = ($seed, '');
    for (1 .. $n) { $x = ($x * 1103515245 + 12345) & 0x7fffffff; $s .= chr(($x >> 16) & 0xff); }
    return $s;
}

sub gen {
    my ($spec) = @_;
    my $out = '';
    for my $p (split /\+/, $spec) {
        my @a = split /:/, $p;
        if    ($a[0] eq 'text') { $out .= text($a[1]); }
        elsif ($a[0] eq 'rand') { $out .= rnd($a[1], $a[2]); }
        elsif ($a[0] eq 'zero') { $out .= "\0" x $a[1]; }
        elsif ($a[0] eq 'lit')  { $out .= pack('H*', $a[1]); }
        else                    { die "bad spec $p"; }
    }
    return $out;
}

sub add { my ($k, $p, $mode, $uid, $gid, $rdev, $extra) = @_;
    push @ents, [$k, $p, $mode, $uid, $gid, $T0 + 1000 * $seq++, $rdev, $extra]; }
sub d { add('d', $_[0], $_[1] // 0755, $_[2] // 0, $_[3] // 0, 0, '-'); mkdir "$root/$_[0]" or die "mkdir $_[0]: $!"; }
sub f { my ($p, $spec, $mode, $uid, $gid) = @_;
    add('f', $p, $mode // 0644, $uid // 0, $gid // 0, 0, $spec);
    open(my $fh, '>', "$root/$p") or die "open $p: $!"; binmode $fh; print $fh gen($spec); close $fh; }
sub l { add('l', $_[0], 0777, $_[2] // 0, $_[3] // 0, 0, unpack('H*', $_[1])); symlink($_[1], "$root/$_[0]") or die "symlink: $!"; }
sub n { my ($k, $p, $mode, $maj, $min) = @_;
    add($k, $p, $mode, 0, 0, ($maj << 8) | $min, '-');
    my $t = $k eq 'c' ? S_IFCHR : $k eq 'b' ? S_IFBLK : S_IFIFO;
    if ($k eq 's') {
        socket(my $s, PF_UNIX, SOCK_STREAM, 0) or die; bind($s, sockaddr_un("$root/$p")) or die "bind: $!"; close $s;
    } else {
        system('mknod', "$root/$p", ($k eq 'p' ? 'p' : ($k, $maj, $min))) == 0 or die "mknod $p";
    }
}

mkdir $root or die "mkdir $root: $!";
f('empty.txt', 'zero:0');
f('hello.txt', 'lit:' . unpack('H*', "hello squashfs\n"));
f('text20k.txt', 'text:20000', 0644, 1000, 100);
f('block4k.bin', 'text:4096', 0600);
f('random.bin', 'rand:7:4200', 0444, 0, 5);
f('sparse.bin', 'rand:3:1000+text:3096+zero:8192+text:1000');
f('big131k.bin', 'text:100000+rand:11:300+text:31000', 0640);
f('L' x 255, 'text:300');
f("bad\xff\xfename.txt", 'text:77');
d('dir1'); d('dir1/a'); d('dir1/a/b'); d('dir1/a/b/c', 0750, 1000, 100); d('dir1/a/b/c/d');
f('dir1/a/b/c/d/deep.txt', 'text:5000', 0755);
d('emptydir', 0700);
d('many');
f(sprintf('many/f%03d', $_), 'lit:' . unpack('H*', sprintf("file %03d\n", $_))) for 0 .. 299;
d('links');
f('links/hard1', 'text:1234');
add('h', 'links/hard2', 0644, 0, 0, 0, unpack('H*', 'links/hard1'));
link("$root/links/hard1", "$root/links/hard2") or die "link: $!";
l('links/sym', '../hello.txt');
l('links/longsym', join('/', ('0123456789abcdef') x 12));
l('links/dangling', 'nowhere', 1000, 100);
d('dev');
n('c', 'dev/null', 0666, 1, 3);
n('c', 'dev/ttyS1', 0620, 4, 65);
n('b', 'dev/sda', 0660, 8, 0);
n('b', 'dev/loop7', 0660, 7, 7);
n('p', 'dev/fifo', 0644, 0, 0);
n('s', 'dev/sock', 0755, 0, 0);
d('owned');
f(sprintf('owned/u%02d', $_), 'text:' . (10 + $_), 0640, 1001 + 7 * $_, $_ < 12 ? 2000 + $_ : 2000) for 0 .. 19;
f('owned/suid', 'text:50', 04755);
d('owned/sticky', 01777, 65534, 65534);
add('d', '', 0755, 0, 0, 0, '-');

my @xattrs;
sub x { my ($p, $name, $val) = @_;
    system("setfattr", "-h", "-n", $name, "-v", "0x" . unpack("H*", $val), "$root/$p") == 0 or die "setfattr $p";
    push @xattrs, [$p, $name, $val]; }

for my $e (@ents) {
    my ($k, $p, $mode, $uid, $gid) = @$e;
    next if $k eq 'h';
    my $full = $p eq '' ? $root : "$root/$p";
    if ($k eq 'l') { system('chown', '-h', "$uid:$gid", $full) == 0 or die "chown -h"; next; }
    chown($uid, $gid, $full) or die "chown $p: $!";
    chmod($mode, $full) or die "chmod $p: $!";
}
x("hello.txt", "user.comment", "hi");
x("hello.txt", "user.bin", "\0\1\2\xff");
x("text20k.txt", "user.big", "A" x 300);
x("block4k.bin", "user.big", "A" x 300);
x("dir1", "user.dirattr", "d");
# Times last, deepest paths first, so creating children does not disturb
# their directory's mtime.
for my $e (sort { length($b->[1]) <=> length($a->[1]) } @ents) {
    my ($k, $p, $mtime) = @{$e}[0, 1, 5];
    next if $k eq 'h';
    my $full = $p eq '' ? $root : "$root/$p";
    if ($k eq 'l') { system('touch', '-h', '-d', "\@$mtime", $full) == 0 or die "touch -h"; }
    else           { utime($mtime, $mtime, $full) or die "utime $p: $!"; }
}
for my $e (@ents) {
    my ($k, $p, $mode, $uid, $gid, $mtime, $rdev, $extra) = @$e;
    printf "%s\t%o\t%d\t%d\t%d\t%d\t%s\t%s\n", $k, $mode, $uid, $gid, $mtime, $rdev,
        ($p eq '' ? '-' : unpack('H*', $p)), $extra;
}
printf "x\t%s\t%s\t%s\n", unpack("H*", $_->[0]), unpack("H*", $_->[1]), unpack("H*", $_->[2]) for @xattrs;
MKTREE_EOF

# ---- build (inside the container) -------------------------------------------
cat > build.sh <<'BUILD_EOF'
#!/bin/sh
set -e
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    gcc g++ make perl attr zlib1g-dev liblzma-dev liblzo2-dev liblz4-dev libzstd-dev >/dev/null
S=/out/src
CC="gcc -fcommon -w -std=gnu89 -include sys/sysmacros.h"
CXX="g++ -fpermissive -w -std=gnu++98 -fcommon -include sys/sysmacros.h"

# -- portability patches (64-bit host, modern compiler) --
# 1.3r3 / 2.0r2: `(type *) inode = get_inode(...)` cast-as-lvalue, a GCC
# extension removed in GCC 4.
for v in squashfs1.3r3 squashfs2.0r2; do
    perl -0pi -e 's/(\w+) = \((\w+ \*)\) inode = (get_inode\([^;]*\));/inode = $3; $1 = ($2) inode;/g' \
        $S/$v/squashfs-tools/mksquashfs.c
done
# 1.3r3: the duplicate check passes buffer addresses through `unsigned int`.
perl -pi -e 's/unsigned int \*start, unsigned int avail_bytes/unsigned long *start, unsigned int avail_bytes/;
    s/\(get_next_file_block\)\(unsigned int \*, unsigned int\), unsigned int file_start/(get_next_file_block)(unsigned long *, unsigned int), unsigned long file_start/;
    s/unsigned int bytes = 0, position = file_start;/unsigned int bytes = 0; unsigned long position = file_start;/;
    s/unsigned int position = file_start;/unsigned long position = file_start;/;
    s/\(unsigned int\) c_buffer/(unsigned long) c_buffer/' $S/squashfs1.3r3/squashfs-tools/mksquashfs.c
# 1.3r3: on-disk `time_t` fields are 32 bits (as they were on the 32-bit
# hosts of the time, and as every later release declares them).
sed -i 's/^\ttime_t\t\t\t/\tint\t\t\t/' $S/squashfs1.3r3/squashfs-tools/squashfs_fs.h
# 2.0-nb4 (Broadcom LZMA encoder): 32-bit integer types declared as
# `long`, and window offsets that relied on 32-bit pointer wraparound.
N=$S/fmk/others/squashfs-2.0-nb4/nb4-mksquashfs/lzma/compress
sed -i -e 's/^typedef long INT32;/typedef int INT32;/' \
    -e 's/^typedef unsigned long UINT32;/typedef unsigned int UINT32;/' $N/Portable.h
sed -i -e 's/m_Buffer += aSubValue;/m_Buffer += (INT32) aSubValue;/' \
    -e 's/BYTE \*pby = m_Buffer + m_Pos + aIndex;/BYTE *pby = m_Buffer + (UINT32)(m_Pos + aIndex);/' \
    -e 's/pby\[i\] == pby\[i - aBack\]/pby[i] == pby[(INT32)(i - aBack)]/' $N/WindowIn.h
sed -i 's/m_Son += aSubValue;/m_Son += (INT32) aSubValue;/' $N/BinTree.h
perl -pi -e 's/aData\[([^\[\]]*? - [^\[\]]*?)\]/aData[(INT32)($1)]/g;
    s/aData\[0 - aReps\[0\] - 1\]/aData[(INT32)(0 - aReps[0] - 1)]/' $N/LZMAEncoder.cpp

# -- builds --
for v in squashfs1.3r3 squashfs2.0r2 squashfs2.1-r2 squashfs2.2-r2 squashfs3.0 squashfs3.1-r2 squashfs3.4; do
    (cd $S/$v/squashfs-tools && rm -f *.o &&
        make CC="$CC -include stdlib.h -include string.h -include unistd.h -include time.h" mksquashfs >/dev/null 2>&1)
done
(cd $S/sqt/squashfs-tools && make -j4 GZIP_SUPPORT=1 XZ_SUPPORT=1 LZO_SUPPORT=1 LZ4_SUPPORT=1 \
    ZSTD_SUPPORT=1 LZMA_XZ_SUPPORT=1 mksquashfs >/dev/null 2>&1)
for d in squashfs-3.0-lzma-damn-small-variant others/squashfs-2.0-nb4/nb4-mksquashfs \
    others/squashfs-2.2-r2-7z others/squashfs-3.0-e2100 others/squashfs-3.2-r2-lzma \
    others/squashfs-3.2-r2-hg612-lzma others/squashfs-3.2-r2-rtn12 others/squashfs-3.2-r2-wnr1000 \
    others/squashfs-3.3-lzma others/squashfs-3.3-grml-lzma others/squashfs-3.4-cisco \
    others/squashfs-3.4-nb4 others/squashfs-4.0-lzma others/squashfs-4.0-realtek; do
    (cd $S/fmk/$d && make CC="$CC" CXX="$CXX" >/dev/null 2>&1)
done
sh /out/gen.sh
BUILD_EOF

# ---- images (inside the container) ------------------------------------------
cat > gen.sh <<'GEN_EOF'
#!/bin/sh
# Runs inside the build container: /out/src holds the built tools.
set -e
S=/out/src
I=/out/img
rm -rf /tree "$I"; mkdir -p "$I"
perl /out/mktree.pl /tree > /out/tree.manifest
mk() { # mk <tooldir> <name> <args...>
    t=$1; n=$2; shift 2
    "$S/$t/squashfs-tools/mksquashfs" /tree "$I/$n.sqsh" -noappend "$@" >/tmp/mk.$n.log 2>&1 || { echo "FAILED $n"; tail -5 /tmp/mk.$n.log; return 0; }
    printf '%-28s %8d\n' "$n" "$(stat -c %s "$I/$n.sqsh")"
}
X="-e big131k.bin"
# 1.x
mk squashfs1.3r3 v1_le -le -b 4096 -nopad
mk squashfs1.3r3 v1_be -be -b 4096 -nopad
mk squashfs1.3r3 v1_32k_check -le -check_data -nopad
mk squashfs1.3r3 v1_noid -be -b 8192 -noI -noD -nopad $X
# 2.0
mk squashfs2.0r2 v20_le -le -b 4096 -nopad
mk squashfs2.0r2 v20_be -be -b 4096 -nopad
mk squashfs2.2-r2 v20_from22_be -2.0 -be -b 8192 -nopad
# 2.1
mk squashfs2.2-r2 v21_le -le -b 4096 -nopad
mk squashfs2.2-r2 v21_be -be -b 4096 -nopad
mk squashfs2.1-r2 v21_nofrag -le -b 4096 -no-fragments -nopad
mk squashfs2.2-r2 v21_always_64k -be -always-use-fragments -nopad
mk squashfs2.2-r2 v21_nof_check -le -b 4096 -noI -noF -check_data -nopad
mk squashfs2.2-r2 v21_nod -be -b 4096 -noD -nopad $X
# 3.0
mk squashfs3.0 v30_le -le -b 4096 -nopad
mk squashfs3.0 v30_be -be -b 4096 -nopad
mk squashfs3.0 v30_nofrag_check -be -b 4096 -no-fragments -check_data -nopad
# 3.1
mk squashfs3.4 v31_le -le -b 4096 -nopad
mk squashfs3.4 v31_be -be -b 4096 -nopad
mk squashfs3.4 v31_nof -le -b 4096 -noF -noI -nopad
mk squashfs3.4 v31_nod -be -b 4096 -noD -nopad $X
mk squashfs3.4 v30_noexports_be -be -b 4096 -no-exports -no-sparse -nopad
mk squashfs3.4 v31_128k -le -nopad
mk squashfs3.4 v31_1m_always -be -b 1048576 -always-use-fragments -nopad
mk squashfs3.1-r2 v30_tool31_le -le -b 4096 -nopad
# 4.0
mk sqt v4_gzip -comp gzip -b 4096 -nopad
mk sqt v4_gzip_opts -comp gzip -b 4096 -Xcompression-level 3 -Xwindow-size 10 -Xstrategy default,filtered -nopad
mk sqt v4_lzma -comp lzma -b 4096 -nopad
mk sqt v4_lzo -comp lzo -b 4096 -nopad
mk sqt v4_lzo_opts -comp lzo -b 4096 -Xalgorithm lzo1x_1 -nopad
mk sqt v4_xz -comp xz -b 4096 -nopad
mk sqt v4_xz_bcj -comp xz -b 65536 -Xbcj x86,arm -Xdict-size 50% -nopad
mk sqt v4_lz4 -comp lz4 -b 4096 -nopad
mk sqt v4_lz4hc -comp lz4 -Xhc -b 4096 -nopad
mk sqt v4_zstd -comp zstd -b 4096 -Xcompression-level 19 -nopad
mk sqt v4_exports -comp gzip -b 4096 -exports -nopad -p 'links/sym x trusted.sl=x' -p 'dev/null x security.test=yz'
mk sqt v4_uncompressed -comp gzip -b 4096 -noI -noD -noF -noX -nopad $X
mk sqt v4_nofrag_noxattr -comp gzip -b 4096 -no-fragments -no-xattrs -no-sparse -nopad
mk sqt v4_128k -comp gzip -nopad
mk sqt v4_1m_always -comp zstd -b 1M -always-use-fragments -nopad
# Vendor LZMA forks (firmware-mod-kit sources).
F=/out/src/fmk
mkx() { # mkx <binary> <name> <args...>
    b=$1; n=$2; shift 2
    "$b" /tree "$I/$n.sqsh" -noappend -nopad "$@" >/tmp/mk.$n.log 2>&1 || { echo "FAILED $n"; tail -5 /tmp/mk.$n.log; return 0; }
    printf '%-28s %8d  %s\n' "$n" "$(stat -c %s "$I/$n.sqsh")" "$(head -c 4 "$I/$n.sqsh" | tr -c 'a-z' '?') $(od -An -tx1 -j28 -N4 "$I/$n.sqsh")"
}
V="-e big131k.bin many"
mkx $F/squashfs-3.0-lzma-damn-small-variant/mksquashfs-lzma lzma_30_dsl -b 4096 $V
mkx $F/others/squashfs-2.0-nb4/nb4-mksquashfs/mksquashfs lzma_20_nb4 -b 4096 $V
mkx $F/others/squashfs-2.2-r2-7z/mksquashfs lzma_22_7z -b 4096 $V
mkx $F/others/squashfs-3.0-e2100/mksquashfs-lzma lzma_30_e2100 -b 4096 $V
mkx $F/others/squashfs-3.2-r2-lzma/squashfs3.2-r2/squashfs-tools/mksquashfs lzma_32_sqlzma -b 4096 $V
mkx $F/others/squashfs-3.2-r2-hg612-lzma/mksquashfs lzma_32_hg612 -b 4096 $V
mkx $F/others/squashfs-3.2-r2-rtn12/mksquashfs lzma_32_rtn12 -b 4096 $V
mkx $F/others/squashfs-3.2-r2-wnr1000/mksquashfs lzma_32_wnr1000 -b 4096 $V
mkx $F/others/squashfs-3.3-lzma/squashfs3.3/squashfs-tools/mksquashfs lzma_33_sqlzma -b 4096 $V
mkx $F/others/squashfs-3.3-grml-lzma/squashfs3.3/squashfs-tools/mksquashfs lzma_33_grml -b 4096 $V
mkx $F/others/squashfs-3.4-cisco/squashfs-tools/mksquashfs lzma_34_cisco -b 4096 $V
mkx $F/others/squashfs-3.4-nb4/mksquashfs-lzma lzma_34_nb4 -b 4096 $V
mkx $F/others/squashfs-4.0-lzma/mksquashfs-lzma lzma_40 -b 4096 $V
mkx $F/others/squashfs-4.0-realtek/mksquashfs lzma_40_realtek -comp lzma -b 4096 $V
du -sh "$I"
GEN_EOF

docker run --rm -v "$OUT":/out arm64v8/debian:bookworm-slim sh /out/build.sh

cd "$ROOT"
for f in "$OUT"/img/*.sqsh; do
    cp "$f" "tests/squashfs_$(basename "$f")"
done
cp "$OUT/tree.manifest" tests/squashfs_tree.manifest
rm -rf "$OUT"

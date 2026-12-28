#!/bin/sh
# Build the tests/xar_*.xar fixtures with the macOS system xar (1.8dev).
# Only ordinary files are written: no disk image is created or attached.
#
#   sh tests/xar_mkfixtures.sh /path/to/scratch   # writes scratch/xar_*.xar
#   cp /path/to/scratch/xar_*.xar tests/
#
# xar_linux_*.xar come from xar 1.6.1 built in a container instead; see
# tests/xar_mkfixtures_linux.sh.
set -eu
out=${1:?scratch directory}
mkdir -p "$out"
cd "$out" || exit 1
rm -rf "$out/tree"
mkdir -p tree/bin tree/links tree/deep/a/b/c/d/e tree/special
cd tree || exit 1
printf 'hello xar\n' > hello.txt
awk 'BEGIN{for(i=0;i<6000;i++) printf "%07d\n", i}' > big.bin
: > empty
# 5000 bytes no codec can shrink: a 31-bit LCG, one byte per step.
perl -e '$x = 12345; for (1..5000) { $x = ($x * 1103515245 + 12345) & 0x7fffffff; print chr(($x >> 16) & 0xff) }' > noise.bin
printf '#!/bin/sh\nexit 0\n' > bin/tool
chmod 755 bin/tool
printf 'suid\n' > bin/suid
chmod 4755 bin/suid
ln hello.txt links/hard
ln hello.txt links/hard2
ln -s ../big.bin links/rel
ln -s /usr/bin/true links/abs
printf 'deep\n' > deep/a/b/c/d/e/leaf.txt
LONG=$(head -c 200 /dev/zero | tr '\0' 'L')
printf 'long name\n' > "$LONG"
mkfifo special/fifo
perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Local => "special/sock", Listen => 1) or die'
chmod 600 special/fifo
xattr -w user.fstool.short value-1 hello.txt
xattr -w user.fstool.long "$(awk 'BEGIN{for(i=0;i<300;i++) printf "attr%05d;", i}')" hello.txt
xattr -w user.fstool.dir on-a-directory deep
find . -exec env TZ=UTC touch -h -t 202311142213.20 {} +
cd .. || exit 1

xar --version
xar -cf xar_gzip.xar --compression gzip tree
xar -cf xar_bzip2.xar --compression bzip2 --toc-cksum sha256 --file-cksum sha256 tree
# The system xar is built without lzma ("lzma support not compiled in"),
# knows only sha1/sha256/sha512 and cannot sign: lzma and xz members, md5
# and absent checksums, device nodes and a signature come from the Linux
# build (tests/xar_mkfixtures_linux.sh).
xar -cf xar_sha512.xar --compression gzip --toc-cksum sha512 --file-cksum sha512 tree/bin
xar -cf xar_none.xar --compression none tree

# A flat installer package: xar as pkgbuild(1) writes it (no timestamps or
# owners in the TOC, a stored member next to gzip ones).
rm -rf pkgroot
mkdir -p pkgroot/usr/local/share
printf 'pkg payload\n' > pkgroot/usr/local/share/fstool-fixture.txt
pkgbuild --quiet --root pkgroot --identifier invalid.fstool.fixture --version 1.0 \
    --install-location / xar_pkgbuild.xar

for f in xar_*.xar; do
    xar -tf "$f" > /dev/null
    xar --dump-header -f "$f" | tail -n 1
done
ls -l xar_*.xar

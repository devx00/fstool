#!/bin/sh
# Build the tests/deb_*.deb fixtures with dpkg-deb. Only ordinary files are
# written; nothing is mounted.
#
#   mkdir -p target/agents/deb/out
#   docker run --rm -v "$PWD/tests/deb_mkfixtures.sh:/mk.sh:ro" \
#       -v "$PWD/target/agents/deb/out:/out" debian:trixie-slim sh /mk.sh
#   cp target/agents/deb/out/deb_*.deb tests/
set -eu
export SOURCE_DATE_EPOCH=1700000000
work=$(mktemp -d)
cd "$work" || exit 1

mkdir -p pkg/DEBIAN pkg/usr/bin pkg/usr/share/doc/fstool-fixture \
    pkg/usr/share/fstool-fixture/a/b/c/d/e pkg/etc pkg/dev
cd pkg || exit 1
printf '#!/bin/sh\necho hello\n' > usr/bin/hello
chmod 755 usr/bin/hello
ln usr/bin/hello usr/bin/hello-link
printf 'suid\n' > usr/bin/suid
chmod 4755 usr/bin/suid
printf 'fstool fixture\n' > usr/share/doc/fstool-fixture/README
: > usr/share/doc/fstool-fixture/empty
awk 'BEGIN{for(i=0;i<6000;i++) printf "%07d\n", i}' > usr/share/fstool-fixture/big.bin
LONG=$(head -c 200 /dev/zero | tr '\0' 'L')
printf 'long name\n' > "usr/share/fstool-fixture/$LONG"
printf 'deep\n' > usr/share/fstool-fixture/a/b/c/d/e/leaf.txt
printf 'utf8\n' > "usr/share/fstool-fixture/$(printf 'sm\303\266rg\303\245s.txt')"
ln -s big.bin usr/share/fstool-fixture/rel-link
ln -s /usr/bin/hello usr/share/fstool-fixture/abs-link
printf 'key=value\n' > etc/fstool-fixture.conf
chmod 600 etc/fstool-fixture.conf
chown 1234:5678 etc/fstool-fixture.conf
mknod dev/fixture-char c 1 3
mknod dev/fixture-block b 8 17
mkfifo dev/fixture-fifo
chmod 640 dev/fixture-char dev/fixture-block dev/fixture-fifo
cat > DEBIAN/control <<'EOF'
Package: fstool-fixture
Version: 1.2-3
Architecture: all
Maintainer: fstool tests <fstool@example.invalid>
Description: fixture package for the fstool deb reader
 Nothing to see here.
EOF
printf '/etc/fstool-fixture.conf\n' > DEBIAN/conffiles
printf '#!/bin/sh\nexit 0\n' > DEBIAN/postinst
chmod 755 DEBIAN/postinst
find . -exec touch -h -d @1700000000 {} +
cd .. || exit 1

dpkg-deb --version | head -n 1
for z in none gzip xz zstd; do
    dpkg-deb -Z$z -b pkg /out/deb_$z.deb
done
dpkg-deb --deb-format=0.939000 -b pkg /out/deb_old.deb

# ar(1) is not in the slim image; members are written by hand.
member() { # name file
    size=$(wc -c < "$2")
    printf '%-16s%-12s%-6s%-6s%-8s%-10s`\n' "$1" 1700000000 0 0 100644 "$size"
    cat "$2"
    [ $((size % 2)) -eq 0 ] || printf '\n'
}
printf '2.0\n' > debian-binary
printf 'extra\n' > extra
dpkg-deb --ctrl-tarfile /out/deb_none.deb > control.tar
dpkg-deb --fsys-tarfile /out/deb_none.deb > data.tar
gzip -9n < control.tar > control.tar.gz
gzip -9n < data.tar > data.tar.gz

# Extra members: one dpkg ignores (leading underscore) in front of the
# tarballs and an unknown one after them.
{
    printf '!<arch>\n'
    member debian-binary debian-binary
    member _extra extra
    member control.tar.gz control.tar.gz
    member data.tar.gz data.tar.gz
    member trailer.bin extra
} > /out/deb_extra.deb

# dpkg-deb has refused to *build* bzip2 and lzma members since 1.18 but
# still reads them, so these two wrap dpkg-deb's own tarballs (from
# deb_none.deb) recompressed with bzip2(1) and xz(1).
apt-get -qq update > /dev/null && apt-get -qq install -y bzip2 xz-utils > /dev/null 2>&1
bzip2 --version 2>&1 | head -n 1
xz --version | head -n 1
bzip2 -9 < data.tar > data.tar.bz2
xz --format=lzma -6 < data.tar > data.tar.lzma
for z in bz2 lzma; do
    {
        printf '!<arch>\n'
        member debian-binary debian-binary
        member control.tar.gz control.tar.gz
        member data.tar.$z data.tar.$z
    } > /out/deb_$z.deb
done
for f in /out/deb_*.deb; do
    dpkg-deb -c "$f" > /dev/null
    dpkg-deb -f "$f" Package > /dev/null
done
ls -l /out

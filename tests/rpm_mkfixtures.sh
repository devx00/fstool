#!/bin/sh
# Build the tests/rpm_*.rpm fixtures with rpmbuild. Only ordinary files are
# written; nothing is mounted.
#
#   mkdir -p target/agents/rpm/out
#   docker run --rm -v "$PWD/tests/rpm_mkfixtures.sh:/mk.sh:ro" \
#       -v "$PWD/target/agents/rpm/out:/out" fedora:latest sh /mk.sh
#   cp target/agents/rpm/out/rpm_* tests/
#
# tests/rpm_v3_setup.rpm is not built here: no current rpmbuild writes the
# RPM 3.x layout. It is setup-2.0.2-1.noarch.rpm from Red Hat Linux 6.0
# (license: public domain), unmodified:
#   https://mirror.math.princeton.edu/pub/redhat-archive/redhat/linux/6.0/en/os/i386/RedHat/RPMS/setup-2.0.2-1.noarch.rpm
set -eu
dnf -q -y install rpm-build zstd > /dev/null 2>&1
rpm --version
export SOURCE_DATE_EPOCH=1700000000
top=$(mktemp -d)
mkdir -p "$top/SPECS" "$top/SOURCES"
printf 'source file\n' > "$top/SOURCES/fixture-source.txt"

cat > "$top/SPECS/fstool-fixture.spec" <<'EOF'
Name: fstool-fixture
Epoch: 7
Version: 1.2
Release: 3
Summary: fixture package for the fstool rpm reader
Summary(de): Testpaket fuer den rpm-Leser
License: MIT
BuildArch: noarch
Source0: fixture-source.txt

%description
Nothing to see here.

%install
r=%{buildroot}
mkdir -p $r/usr/bin $r/usr/share/doc/fstool-fixture \
    $r/usr/share/fstool-fixture/a/b/c/d/e $r/etc $r/dev $r/var/log
printf '#!/bin/sh\necho hello\n' > $r/usr/bin/hello
chmod 755 $r/usr/bin/hello
ln $r/usr/bin/hello $r/usr/bin/hello-link
ln $r/usr/bin/hello $r/usr/bin/hello-link2
printf 'suid\n' > $r/usr/bin/suid
printf 'fstool fixture\n' > $r/usr/share/doc/fstool-fixture/README
: > $r/usr/share/doc/fstool-fixture/empty
awk 'BEGIN{for(i=0;i<6000;i++) printf "%%07d\n", i}' > $r/usr/share/fstool-fixture/big.bin
LONG=$(head -c 200 /dev/zero | tr '\0' 'L')
printf 'long name\n' > "$r/usr/share/fstool-fixture/$LONG"
printf 'deep\n' > $r/usr/share/fstool-fixture/a/b/c/d/e/leaf.txt
printf 'utf8\n' > "$r/usr/share/fstool-fixture/$(printf 'sm\303\266rg\303\245s.txt')"
ln -s big.bin $r/usr/share/fstool-fixture/rel-link
ln -s /usr/bin/hello $r/usr/share/fstool-fixture/abs-link
printf 'key=value\n' > $r/etc/fstool-fixture.conf
mkfifo $r/dev/fixture-fifo
printf 'ghost bytes are not shipped\n' > $r/var/log/fstool-fixture.log

%files
%defattr(-,root,root,-)
/usr/bin/hello
/usr/bin/hello-link
/usr/bin/hello-link2
%attr(4755,root,root) /usr/bin/suid
%doc /usr/share/doc/fstool-fixture
/usr/share/fstool-fixture
%attr(0600,fixture,fixgrp) %config(noreplace) /etc/fstool-fixture.conf
%attr(0640,root,root) /dev/fixture-fifo
%attr(0640,root,root) %dev(c,1,3) /dev/fixture-char
%attr(0660,root,disk) %dev(b,8,17) /dev/fixture-block
%ghost /var/log/fstool-fixture.log
EOF

# A package whose first file reaches 4 GiB, which makes rpm write the
# stripped (07070X) cpio form. The file is sparse in the build root.
cat > "$top/SPECS/fstool-large.spec" <<'EOF'
Name: fstool-large
Version: 1
Release: 1
Summary: fixture with a file of 4 GiB + 1 byte
License: MIT
BuildArch: noarch

%description
Large file fixture.

%install
r=%{buildroot}
mkdir -p $r/opt/large/sub
truncate -s 4294967296 $r/opt/large/huge.bin
printf 'X' >> $r/opt/large/huge.bin
printf 'after the huge file\n' > $r/opt/large/sub/small.txt
ln $r/opt/large/sub/small.txt $r/opt/large/sub/small-link.txt
ln -s sub/small.txt $r/opt/large/link

%files
/opt/large
EOF

build() { # spec format payload [extra rpmbuild args]
    spec=$1 fmt=$2 payload=$3
    shift 3
    rm -rf "$top/RPMS" "$top/SRPMS"
    rpmbuild -ba --quiet \
        --define "_topdir $top" \
        --define "_rpmformat $fmt" \
        --define "_binary_payload $payload" \
        --define "_source_payload $payload" \
        --define "use_source_date_epoch_as_buildtime 1" \
        --define "clamp_mtime_to_source_date_epoch 1" \
        --define "_buildhost fixture.invalid" \
        "$@" "$top/SPECS/$spec.spec" 2>&1 | grep -v '^warning: ' || true
}
bin() { echo "$top"/RPMS/noarch/*.rpm; }
src() { echo "$top"/SRPMS/*.rpm; }

build fstool-fixture 4 w.ufdio;    cp "$(bin)" /out/rpm_none.rpm
build fstool-fixture 4 w9.gzdio;   cp "$(bin)" /out/rpm_gzip.rpm
cp "$(src)" /out/rpm_source.src.rpm
build fstool-fixture 4 w9.bzdio;   cp "$(bin)" /out/rpm_bzip2.rpm
build fstool-fixture 4 w6.xzdio;   cp "$(bin)" /out/rpm_xz.rpm
build fstool-fixture 4 w6.lzdio;   cp "$(bin)" /out/rpm_lzma.rpm
build fstool-fixture 4 w19.zstdio; cp "$(bin)" /out/rpm_zstd.rpm
# MD5 file digests, as packages older than RPM 4.6 carry.
build fstool-fixture 4 w9.gzdio --define "_binary_filedigest_algorithm 1"
cp "$(bin)" /out/rpm_md5.rpm
# Format v6 (rpm >= 6.0).
build fstool-fixture 6 w19.zstdio; cp "$(bin)" /out/rpm_v6.rpm
cp "$(src)" /out/rpm_v6.src.rpm
build fstool-large 4 w3.zstdio;    cp "$(bin)" /out/rpm_large.rpm

for f in /out/rpm_*.rpm; do
    rpm -qp --qf '%{NEVRA} format=%{RPMFORMAT} %{PAYLOADCOMPRESSOR} %{PAYLOADFLAGS}\n' "$f"
    # Unsigned, so rpm 6 reports "digests SIGNATURES NOT OK" and fails;
    # the lower-case "digests" is the part that matters here.
    rpm -K "$f" || true
done
rpm -qplv /out/rpm_gzip.rpm
ls -l /out

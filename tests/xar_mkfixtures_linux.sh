#!/bin/sh
# Build the tests/xar_linux_*.xar fixtures with xar 1.6.1 (mackyle/xar)
# compiled in a container: the variants the macOS system xar cannot write
# (lzma/xz members, md5 and absent checksums, a checksum named in an
# extended header, device nodes, a signature). Only ordinary files are
# written; nothing is mounted.
#
#   mkdir -p target/agents/xar/out
#   docker run --rm -v "$PWD/tests/xar_mkfixtures_linux.sh:/mk.sh:ro" \
#       -v "$PWD/target/agents/xar/out:/out" debian:bookworm-slim sh /mk.sh
#   cp target/agents/xar/out/xar_linux_*.xar tests/
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update > /dev/null
apt-get -qq install -y --no-install-recommends gcc make autoconf libc6-dev \
    libxml2-dev libssl-dev zlib1g-dev libbz2-dev liblzma-dev curl \
    ca-certificates openssl perl > /dev/null 2>&1
cd /tmp || exit 1
curl -sL https://github.com/mackyle/xar/archive/refs/tags/xar-1.6.1.tar.gz | tar xz
cd xar-xar-1.6.1/xar || exit 1
# OpenSSL 1.1 turned the symbol configure probes for into a macro.
sed -i 's/OpenSSL_add_all_ciphers/OPENSSL_init_crypto/' configure.ac
sh autogen.sh --noconfigure > /dev/null 2>&1
./configure --quiet > /dev/null
make -s > /dev/null 2>&1
xar=$PWD/src/xar
export LD_LIBRARY_PATH=$PWD/lib
"$xar" --version

work=$(mktemp -d)
cd "$work" || exit 1
mkdir -p tree/dev tree/sub
cd tree || exit 1
printf 'hello xar\n' > hello.txt
awk 'BEGIN{for(i=0;i<6000;i++) printf "%07d\n", i}' > big.bin
perl -e '$x = 12345; for (1..5000) { $x = ($x * 1103515245 + 12345) & 0x7fffffff; print chr(($x >> 16) & 0xff) }' > noise.bin
: > empty
printf 'in a subdirectory\n' > sub/file.txt
ln hello.txt sub/hard
ln -s ../hello.txt sub/link
mknod dev/char c 1 3
mknod dev/block b 8 17
mkfifo dev/fifo
chmod 640 dev/char dev/block
chown 1234:5678 sub/file.txt
find . -exec touch -h -d @1700000000 {} +
cd .. || exit 1

"$xar" -cf /out/xar_linux_lzma.xar --compression lzma --toc-cksum md5 --file-cksum md5 tree
"$xar" -cf /out/xar_linux_xz.xar --compression xz --toc-cksum sha256 --file-cksum sha256 tree
"$xar" -cf /out/xar_linux_sha512.xar --compression bzip2 --toc-cksum sha512 --file-cksum sha512 tree/sub
"$xar" -cf /out/xar_linux_nocksum.xar --compression gzip --toc-cksum none --file-cksum none tree/sub

# A signed archive: xar reserves the signature in the heap and records the
# certificate in the TOC; the RSA signature itself is made by openssl.
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj '/CN=fstool fixture' \
    -keyout key.pem -out cert.pem 2> /dev/null
openssl x509 -in cert.pem -outform der -out cert.der
"$xar" -cf /out/xar_linux_signed.xar --compression gzip tree/sub
"$xar" --sign -f /out/xar_linux_signed.xar --digestinfo-to-sign digestinfo.dat \
    --sig-size 256 --cert-loc cert.der
openssl rsautl -sign -inkey key.pem -in digestinfo.dat -out signature.dat
"$xar" --inject-sig signature.dat -f /out/xar_linux_signed.xar

for f in /out/xar_linux_*.xar; do
    "$xar" -tf "$f" > /dev/null
    "$xar" --dump-header -f "$f" | tail -n 2
done
"$xar" --dump-toc=- -f /out/xar_linux_lzma.xar | head -n 80
ls -l /out/xar_linux_*.xar

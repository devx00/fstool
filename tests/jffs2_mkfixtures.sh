#!/bin/sh
# Regenerate the reference fixtures of tests/jffs2.rs.
#
# Everything runs in a throw-away, unprivileged Debian container; the tools
# only write ordinary files (no mount, no loop device, no MTD). Run from the
# repository root:
#
#     sh tests/jffs2_mkfixtures.sh
#
# Produces, with mtd-utils 2.3.0 (Debian 1:2.3.0-1) `mkfs.jffs2`/`sumtool`:
#   jffs2_le_zlib.img    little endian, 64 KiB blocks, zlib, xattrs + ACLs
#   jffs2_be_rtime.img   big endian, 8 KiB blocks, rtime, no cleanmarkers
#   jffs2_le_lzo.img     little endian, 128 KiB blocks, lzo
#   jffs2_be_none.img    big endian, 8 KiB blocks, 1 KiB pages, uncompressed,
#                        padded to a whole block
#   jffs2_be_sum.img     jffs2_be_rtime.img with summary nodes (sumtool)
#   jffs2_le_lzma.img    little endian, 16 KiB blocks, LZMA (id 8), built by
#                        mkfs.jffs2 with OpenWrt's 130-lzma_jffs2.patch
#   jffs2_rubin.bin      rubinmips/dynrubin reference vectors from the Linux
#                        6.8 fs/jffs2/compr_rubin.c encoder, built as a
#                        userspace program (layout: see `rubin_vectors`)
set -eu

repo=$(pwd)
[ -f "$repo/tests/jffs2_mkfixtures.sh" ] || {
    echo "run from the repository root" >&2
    exit 1
}
out="$repo/target/agents/jffs2-fixtures"
mkdir -p "$out"

cat >"$out/build.sh" <<'EOF'
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq mtd-utils attr acl perl >/dev/null
cd /out

# The source tree lives on the container's own filesystem (xattr capable).
src=/tmp/src
mkdir -p $src/dir/sub/deep $src/dev $src/empty_dir
printf 'hello, jffs2\n' >$src/hello.txt
perl -e 'printf("line %06d of the jffs2 fixture\n", $_) for 0..599' >$src/text.txt
perl -e '$x=12345; for(1..9000){$x=($x*1103515245+12345)&0xffffffff; print chr(($x>>16)&255)}' >$src/rand.bin
perl -e '$b="\0" x 20000; substr($b,0,4)="HEAD"; substr($b,9000,3)="MID"; substr($b,19996,4)="TAIL"; print $b' >$src/sparse.bin
: >$src/empty
printf 'deep file\n' >$src/dir/sub/deep/file.txt
printf 'long name\n' >"$src/dir/$(perl -e 'print "n" x 250')"
ln -s hello.txt $src/link
ln -s ../../hello.txt $src/dir/sub/uplink
ln $src/hello.txt $src/dir/hardlink.txt
mkfifo $src/fifo
chown 1000:100 $src/text.txt
chmod 0640 $src/text.txt
chmod 4755 $src/rand.bin
chown 65534:65533 $src/dir/sub
chmod 0750 $src/dir/sub
find $src -exec touch -h -d @1000000000 {} +
touch -h -d @1234567890 $src/hello.txt

cat >/tmp/devtable <<'EOT'
/dev/console c 600 0 5 5 1 0 0 -
/dev/sda b 660 0 6 8 0 0 0 -
/dev/ttyS0 c 644 1 2 204 64 0 0 -
EOT

M="mkfs.jffs2 -r $src -D /tmp/devtable"
$M -b -e 0x2000 -x zlib -x lzo -n -o jffs2_be_rtime.img
$M -l -e 0x20000 -x zlib -x rtime -X lzo -o jffs2_le_lzo.img
$M -b -e 0x2000 -s 0x400 -m none -p -o jffs2_be_none.img
sumtool -b -n -e 0x2000 -p -i jffs2_be_rtime.img -o jffs2_be_sum.img

# Extended attributes and ACLs only in the zlib image.
setfattr -n user.comment -v fixture $src/hello.txt
setfattr -n user.bin -v 0x00017f80ff $src/text.txt
setfattr -n user.dirattr -v d $src/dir
setfacl -m u:1000:rw,g:100:r $src/text.txt
setfacl -d -m u:1000:rwx $src/dir
$M -l -e 0x10000 -x rtime -x lzo --with-xattr -o jffs2_le_zlib.img

mkfs.jffs2 -V 2>&1 | head -1

# --- LZMA: mtd-utils 2.3.1 with OpenWrt's JFFS2 LZMA patch -----------------
apt-get install -y -qq gcc libc6-dev make autoconf automake libtool pkg-config \
    patch bzip2 curl ca-certificates zlib1g-dev >/dev/null
owrt=d870511c827dea44ec6fcf660bdf390b3ec7cf99
mkdir /tmp/b
cd /tmp/b
get() { curl -sfL --retry 8 --retry-all-errors -o "$1" "$2"; }
get mtd-utils.tar.bz2 https://infraroot.at/pub/mtd/mtd-utils-2.3.1.tar.bz2
tar xjf mtd-utils.tar.bz2
get lzma.patch \
    https://raw.githubusercontent.com/openwrt/openwrt/$owrt/tools/mtd-utils/patches/130-lzma_jffs2.patch
cd mtd-utils-2.3.1
patch -s -p1 <../lzma.patch
autoreconf -fi >/dev/null 2>&1
./configure --without-tests --without-crypto --without-xattr --without-zstd \
    --without-lzo --without-ubifs --with-lzma >/dev/null
make -s mkfs.jffs2 >/dev/null 2>&1
./mkfs.jffs2 -r $src -D /tmp/devtable -l -e 0x4000 -x zlib -x rtime -X lzma \
    -o /out/jffs2_le_lzma.img

# --- rubin vectors: the Linux 6.8 encoder as a userspace program -----------
# Record layout, repeated: compressor id (u8) | plain length (u32 LE) |
# compressed length (u32 LE) | compressed bytes | plain bytes.
cd /tmp/b
get compr_rubin.c https://raw.githubusercontent.com/torvalds/linux/v6.8/fs/jffs2/compr_rubin.c
grep -v '^#include' compr_rubin.c >rubin_kernel.c
cat >rubin.c <<'EOC'
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define KBUILD_MODNAME "rubin"
#define JFFS2_RUBINMIPS_PRIORITY 10
#define JFFS2_DYNRUBIN_PRIORITY 20
#define JFFS2_COMPR_RUBINMIPS 3
#define JFFS2_COMPR_DYNRUBIN 5
struct jffs2_compressor {
	int priority;
	char *name;
	int compr;
	int (*compress)(unsigned char *, unsigned char *, uint32_t *, uint32_t *);
	int (*decompress)(unsigned char *, unsigned char *, uint32_t, uint32_t);
	int disabled;
};
static int jffs2_register_compressor(struct jffs2_compressor *c) { return 0; }
static int jffs2_unregister_compressor(struct jffs2_compressor *c) { return 0; }
#include "rubin_kernel.c"

static uint32_t x = 12345;
static unsigned rnd(void)
{
	x = x * 1103515245 + 12345;
	return (x >> 16) & 0x7fff;
}

static void emit(int id, unsigned char *in, uint32_t n)
{
	static unsigned char out[65536], back[65536];
	uint32_t sl = n, dl = sizeof(out);
	int ret;

	memset(out, 0, sizeof(out));
	if (id == JFFS2_COMPR_RUBINMIPS)
		ret = rubin_do_compress(BIT_DIVIDER_MIPS, bits_mips, in, out, &sl, &dl);
	else
		ret = jffs2_dynrubin_compress(in, out, &sl, &dl);
	if (ret || sl != n) {
		fprintf(stderr, "id %d: %u bytes not compressible\n", id, n);
		return;
	}
	if (id == JFFS2_COMPR_RUBINMIPS)
		jffs2_rubinmips_decompress(out, back, dl, n);
	else
		jffs2_dynrubin_decompress(out, back, dl, n);
	if (memcmp(in, back, n))
		abort();
	fprintf(stderr, "id %d: %u -> %u\n", id, n, dl);
	putchar(id);
	fwrite(&n, 4, 1, stdout);
	fwrite(&dl, 4, 1, stdout);
	fwrite(out, 1, dl, stdout);
	fwrite(in, 1, n, stdout);
}

int main(void)
{
	static unsigned char a[4096], b[2000], c[3000];
	int i, n = 0;

	for (i = 0; i < sizeof(a); i++)
		a[i] = rnd() % 3 ? 0 : 1 << (rnd() % 8);
	for (i = 0; n + 40 < sizeof(b); i++)
		n += sprintf((char *)b + n, "line %06d of the jffs2 fixture\n", i);
	for (i = 0; i < sizeof(c); i++)
		c[i] = rnd() % 4;
	for (i = JFFS2_COMPR_RUBINMIPS; i <= JFFS2_COMPR_DYNRUBIN; i += 2) {
		emit(i, a, sizeof(a));
		emit(i, b, n);
		emit(i, c, sizeof(c));
	}
	return 0;
}
EOC
gcc -O1 -w -fpermissive -o rubin rubin.c
./rubin >/out/jffs2_rubin.bin
EOF

docker run --rm -v "$out:/out" debian:trixie-slim sh /out/build.sh
for f in "$out"/jffs2_*; do
    cp "$f" "$repo/tests/"
done
rm -f "$out"/jffs2_* "$out/build.sh"
rmdir "$out" 2>/dev/null || true

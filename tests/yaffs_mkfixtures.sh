#!/bin/sh
# Build the YAFFS fixtures used by tests/yaffs.rs.
#
# Runs as root inside a Linux container; nothing is mounted or attached,
# every tool only writes ordinary files:
#
#   docker run --rm -v "$PWD/tests:/out" debian:trixie-slim \
#       sh /out/yaffs_mkfixtures.sh
#
# Tools (all built from source here):
#   yaffs2      https://github.com/Aleph-One-Ltd/yaffs2  commit 783434154214
#               utils/mkyaffsimage, utils/mkyaffs2image,
#               direct/test-framework/yaffs2_image_maker, and the YAFFS
#               direct code itself driving a file-backed NAND simulator
#               (the `scenario` program below).
#               The same at commit 5355cd66f6cf for one scenario image:
#               from there on YAFFS keeps 16 bytes of every chunk free
#               even when the tags live in the spare area.
#   yaffs2utils https://github.com/justsoso8/yaffs2utils commit 677cb395fb32
#               (version 0.2.8), src/mkyaffs2.
#
# Fixtures are stored with runs of 0xff elided (see `rle` below): a sequence
# of [u32 LE literal length][literal][u32 LE count of 0xff bytes].
set -eu

OUT=${OUT:-/out}
WORK=${WORK:-/work/mkfixtures}
YAFFS2_REV=7834341542148d27f5e413e0cda48f6adf980821
YAFFS2_HEAD_REV=5355cd66f6cfc2905d9527848af6661c851d77bf
UTILS_REV=677cb395fb3228c994b718442c416988773865a6

export DEBIAN_FRONTEND=noninteractive
if ! command -v gcc >/dev/null || ! command -v git >/dev/null || [ ! -e /usr/include/mbedtls ]; then
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends gcc make git ca-certificates libc6-dev libmbedtls-dev >/dev/null
fi

mkdir -p "$WORK"
cd "$WORK" || exit 1
fetch() { # url rev dir
    if [ ! -d "$3/.git" ]; then
        git init -q "$3"
        git -C "$3" fetch -q --depth 1 "$1" "$2"
        git -C "$3" checkout -q FETCH_HEAD
    fi
}
fetch https://github.com/Aleph-One-Ltd/yaffs2 "$YAFFS2_REV" yaffs2
fetch https://github.com/Aleph-One-Ltd/yaffs2 "$YAFFS2_HEAD_REV" yaffs2-head
fetch https://github.com/justsoso8/yaffs2utils "$UTILS_REV" yaffs2utils

B="$WORK/bin"
rm -rf "$B"
mkdir -p "$B"

# ---- helper: elide 0xff runs -------------------------------------------
cat > "$B/rle.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
static void u32(FILE *f, unsigned long v)
{
	fputc(v & 255, f); fputc((v >> 8) & 255, f);
	fputc((v >> 16) & 255, f); fputc((v >> 24) & 255, f);
}
int main(int argc, char **argv)
{
	FILE *in, *out;
	unsigned char *b;
	long n, i = 0;
	if (argc != 3) return 2;
	in = fopen(argv[1], "rb"); out = fopen(argv[2], "wb");
	if (!in || !out) return 1;
	fseek(in, 0, SEEK_END); n = ftell(in); fseek(in, 0, SEEK_SET);
	b = malloc(n + 1);
	if (fread(b, 1, n, in) != (size_t)n) return 1;
	while (i < n) {
		long lit = i, run, j;
		/* A literal ends at a run of at least 16 0xff bytes. */
		for (;;) {
			while (lit < n && b[lit] != 0xff) lit++;
			for (j = lit; j < n && b[j] == 0xff; j++) ;
			if (j == n || j - lit >= 16) break;
			lit = j;
		}
		run = j - lit;
		u32(out, lit - i); fwrite(b + i, 1, lit - i, out); u32(out, run);
		i = j;
	}
	return fclose(out) ? 1 : 0;
}
EOF
gcc -O2 -o "$B/rle" "$B/rle.c"

# ---- mkyaffsimage / mkyaffs2image (aleph1 utils) ------------------------
(
    cd yaffs2/utils || exit 1
    make -s clean >/dev/null 2>&1 || true
    # HEAD no longer defines these two types for the utils build.
    UF="-O2 -DCONFIG_YAFFS_UTIL -w -DYTIME_T=u64 -Du64=\"unsigned long long\""
    make -s mkyaffsimage mkyaffs2image CFLAGS="$UF"
    cp mkyaffsimage "$B/mkyaffsimage"
    cp mkyaffs2image "$B/mkyaffs2image"
    # Other geometries: the tool hard-codes them as macros, which is how
    # vendor builds change them.
    cp mkyaffs2image.c mkyaffs2image.c.orig
    for g in 1024:32 4096:128 8192:256; do
        c=${g%:*}
        s=${g#*:}
        sed -e "s/^#define chunkSize 2048/#define chunkSize $c/" \
            -e "s/^#define spareSize 64/#define spareSize $s/" mkyaffs2image.c.orig > mkyaffs2image.c
        rm -f mkyaffs2image.o mkyaffs2image
        make -s mkyaffs2image CFLAGS="$UF"
        cp mkyaffs2image "$B/mkyaffs2image-$c-$s"
    done
    mv mkyaffs2image.c.orig mkyaffs2image.c
)

# ---- yaffs2utils mkyaffs2 ------------------------------------------------
(
    cd yaffs2utils/src || exit 1
    make -s clean >/dev/null 2>&1 || true
    make -s mkyaffs2 CFLAGS="-I. -I./yaffs2 -O2 -w -D_HAVE_MMAP -fcommon -std=gnu89" >/dev/null
    cp mkyaffs2 "$B/mkyaffs2"
)

# ---- yaffs2_image_maker and the scenario program ------------------------
cat > "$B/scenario.c" <<'EOF'
/*
 * Drive the YAFFS direct interface over the flexible file simulator through
 * a workload that leaves stale chunks, shrink headers, deleted and shadowed
 * objects, hard links, garbage-collected blocks and a checkpoint behind,
 * then remount read-only (scanning, no checkpoint) and print what YAFFS
 * itself reads back.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include "yaffsfs.h"
#include "yaffs_flexible_file_sim.h"
#include "yaffs_guts.h"
#include "yaffs_trace.h"

#define SIM_SPARE 64
static unsigned chunk = 1024, cpb = 16, nblocks = 10, spare = SIM_SPARE;
static int inband, noecc, bigend, y1, ckpt, huge;
static unsigned dchunk;

#define CHECK(x) do { if ((x) < 0) { \
	fprintf(stderr, "FAILED line %d: %s (err %d)\n", __LINE__, #x, yaffsfs_GetLastError()); \
	exit(1); } } while (0)

static unsigned char pat(unsigned gen, unsigned long long off)
{
	return (unsigned char)((off * 131 + gen * 29 + (off >> 9) * 7 + 1) & 0xff) ;
}

static void put(const char *path, unsigned gen, long long off, unsigned len)
{
	unsigned char *b = malloc(len);
	unsigned i;
	int h = yaffs_open(path, O_CREAT | O_RDWR, 0644);
	CHECK(h);
	for (i = 0; i < len; i++)
		b[i] = pat(gen, off + i);
	if (yaffs_pwrite(h, b, len, off) != (int)len) {
		fprintf(stderr, "short write %s\n", path);
		exit(1);
	}
	CHECK(yaffs_close(h));
	free(b);
}

static void puts_file(const char *path, const char *text, int mode)
{
	int h = yaffs_open(path, O_CREAT | O_TRUNC | O_RDWR, mode);
	CHECK(h);
	CHECK(yaffs_write(h, text, strlen(text)));
	CHECK(yaffs_close(h));
}

static void manifest(const char *dir, const char *rel)
{
	yaffs_DIR *d = yaffs_opendir(dir);
	struct yaffs_dirent *de;
	if (!d) { fprintf(stderr, "opendir %s failed (err %d)\n", dir, yaffsfs_GetLastError()); exit(1); }
	while ((de = yaffs_readdir(d)) != NULL) {
		char path[1200], out[1200], names[2000];
		struct yaffs_stat st;
		char kind = '?';
		int n, pos;
		snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
		snprintf(out, sizeof(out), "%s/%s", rel, de->d_name);
		CHECK(yaffs_lstat(path, &st));
		switch (st.st_mode & S_IFMT) {
		case S_IFDIR: kind = 'D'; break;
		case S_IFREG: kind = 'F'; break;
		case S_IFLNK: kind = 'L'; break;
		case S_IFCHR: kind = 'C'; break;
		case S_IFBLK: kind = 'B'; break;
		case S_IFIFO: kind = 'P'; break;
		case S_IFSOCK: kind = 'S'; break;
		}
		printf("%c %s %o %u %u %d %d %lld %lld %lld %lld %u ", kind, out,
		       st.st_mode & 07777, (unsigned)st.st_uid, (unsigned)st.st_gid,
		       st.st_nlink, st.st_ino, (long long)st.st_size,
		       (long long)st.yst_atime, (long long)st.yst_mtime,
		       (long long)st.yst_ctime, (unsigned)st.st_rdev);
		if (kind == 'L') {
			char t[400];
			memset(t, 0, sizeof(t));
			CHECK(yaffs_readlink(path, t, sizeof(t) - 1));
			printf("%s\n", t);
		} else if (kind == 'F') {
			/* FNV-1a over the content; files over 1 MiB: the
			 * first and the last 64 KiB only. */
			unsigned long long hash = 0xcbf29ce484222325ULL;
			unsigned char buf[4096];
			long long size = st.st_size, off = 0;
			int h = yaffs_open(path, O_RDONLY, 0);
			CHECK(h);
			while (off < size) {
				int i, r;
				if (size > (1 << 20) && off == 65536)
					off = size - 65536;
				r = yaffs_pread(h, buf, sizeof(buf), off);
				if (r <= 0) { fprintf(stderr, "read %s\n", path); exit(1); }
				for (i = 0; i < r; i++) {
					hash ^= buf[i];
					hash *= 0x100000001b3ULL;
				}
				off += r;
			}
			CHECK(yaffs_close(h));
			printf("%016llx\n", hash);
		} else {
			printf("-\n");
		}
		n = yaffs_llistxattr(path, names, sizeof(names));
		for (pos = 0; n > 0 && pos < n; pos += strlen(names + pos) + 1) {
			unsigned char v[600];
			int i, vn = yaffs_lgetxattr(path, names + pos, v, sizeof(v));
			CHECK(vn);
			printf("X %s %s ", out, names + pos);
			for (i = 0; i < vn; i++)
				printf("%02x", v[i]);
			printf("\n");
		}
		if (kind == 'D')
			manifest(path, out);
	}
	yaffs_closedir(d);
}

int main(int argc, char **argv)
{
	struct yaffs_dev *dev;
	struct yaffs_obj *dir;
	const char *work = NULL, *image = NULL;
	struct yaffs_utimbuf ut;
	char name[300];
	int opt, i, h;
	FILE *in, *out;
	unsigned char *rec;
	unsigned C;

	while ((opt = getopt(argc, argv, "w:o:c:B:n:INb1kH")) != -1) {
		switch (opt) {
		case 'w': work = optarg; break;
		case 'o': image = optarg; break;
		case 'c': chunk = atoi(optarg); break;
		case 'B': cpb = atoi(optarg); break;
		case 'n': nblocks = atoi(optarg); break;
		case 'I': inband = 1; break;
		case 'N': noecc = 1; break;
		case 'b': bigend = 1; break;
		case '1': y1 = 1; break;
		case 'k': ckpt = 1; break;
		case 'H': huge = 1; break;
		}
	}
	if (!work || !image)
		return 2;
	if (y1) { chunk = 512; spare = 16; }
	dchunk = inband ? chunk - 16 : chunk;
	C = dchunk;
	yaffs_trace_mask = 0;
	unlink(work);
	dev = yaffs_flexible_file_sim_create("yroot", work, 0, nblocks, 0,
					     nblocks - 1, cpb, chunk, spare);
	if (!dev)
		return 1;
	dev->param.skip_checkpt_rd = !ckpt;
	dev->param.skip_checkpt_wr = !ckpt;
	dev->param.stored_endian = bigend ? 2 : 1;
	dev->param.no_tags_ecc = noecc;
	dev->param.inband_tags = inband;
	if (y1) {
		dev->param.is_yaffs2 = 0;
		dev->param.use_nand_ecc = 0;
	}
	CHECK(yaffs_mount("yroot"));
	C = dev->data_bytes_per_chunk;

	CHECK(yaffs_mkdir("yroot/d", 0755));
	CHECK(yaffs_mkdir("yroot/d/sub", 0700));
	CHECK(yaffs_mkdir("yroot/empty", 0755));
	puts_file("yroot/a.txt", "hello yaffs\n", 0644);
	puts_file("yroot/zero", "", 0644);

	/* Overwrites: stale chunks stay behind the live ones. */
	put("yroot/big.bin", 1, 0, 12 * C + 123);
	put("yroot/big.bin", 2, 3 * C + 17, 2 * C + C / 2);
	put("yroot/big.bin", 3, 10 * C, C);

	/* A hole in the middle and one at the end. */
	put("yroot/holes.bin", 1, 0, 100);
	put("yroot/holes.bin", 1, 6 * C + 50, 100);
	CHECK(yaffs_truncate("yroot/holes.bin", 30 * C + 5));

	/* Shrink, then grow again: the cut-off chunks must stay dead. */
	put("yroot/shrink.bin", 1, 0, 9 * C);
	CHECK(yaffs_truncate("yroot/shrink.bin", 3 * C + 10));
	put("yroot/shrink.bin", 2, 7 * C, 300);

	put("yroot/gone.bin", 1, 0, 5 * C);
	CHECK(yaffs_unlink("yroot/gone.bin"));

	/* Rename over an existing file. */
	put("yroot/x1", 1, 0, 2 * C);
	put("yroot/x2", 2, 0, 3 * C);
	CHECK(yaffs_rename("yroot/x1", "yroot/x2"));

	/* Hard links, with the original name removed. */
	puts_file("yroot/orig", "linked\n", 0640);
	CHECK(yaffs_link("yroot/orig", "yroot/d/l1"));
	CHECK(yaffs_link("yroot/orig", "yroot/l2"));
	CHECK(yaffs_unlink("yroot/orig"));
	CHECK(yaffs_link("yroot/a.txt", "yroot/d/a-hard"));

	CHECK(yaffs_symlink("a.txt", "yroot/sym"));
	memset(name, 0, sizeof(name));
	memset(name, 't', 150);
	CHECK(yaffs_symlink(name, "yroot/d/longsym"));
	strcpy(name, "yroot/d/");
	memset(name + 8, 'N', 255);
	name[8 + 255] = 0;
	puts_file(name, "long name\n", 0644);

	/* yaffs_mknod is a stub in the direct interface; call what the Linux
	 * glue calls, with its old_encode_dev() device numbers. */
	dir = yaffs_find_by_name(yaffs_root(dev), "d");
	if (!dir || !yaffs_create_special(dir, "chr", S_IFCHR | 0640, 1000, 100, (4 << 8) | 65) ||
	    !yaffs_create_special(dir, "blk", S_IFBLK | 0660, 0, 6, (8 << 8) | 17) ||
	    !yaffs_create_special(dir, "fifo", S_IFIFO | 0600, 0, 0, 0) ||
	    !yaffs_create_special(dir, "sock", S_IFSOCK | 0666, 0, 0, 0)) {
		fprintf(stderr, "mknod failed\n");
		exit(1);
	}

	CHECK(yaffs_chmod("yroot/a.txt", 0600));
	ut.actime = 1000000000;
	ut.modtime = 1100000000;
	CHECK(yaffs_utime("yroot/a.txt", &ut));
	/* Past 32 bits: only representable in the 64-bit time fields. */
	ut.actime = 5000000000LL;
	ut.modtime = 6000000000LL;
	CHECK(yaffs_utime("yroot/d/sub", &ut));

	if (!y1) {
		char v[40];
		for (i = 0; i < 40; i++)
			v[i] = (char)(200 + i);
		CHECK(yaffs_setxattr("yroot/big.bin", "user.one", "1", 1, 0));
		CHECK(yaffs_setxattr("yroot/big.bin", "user.two", v, 40, 0));
		CHECK(yaffs_setxattr("yroot/big.bin", "user.gone", "x", 1, 0));
		CHECK(yaffs_removexattr("yroot/big.bin", "user.gone"));
		CHECK(yaffs_setxattr("yroot/d", "trusted.dir", "dirval", 6, 0));
		CHECK(yaffs_lsetxattr("yroot/sym", "user.onlink", "", 0, 0));
	}
	CHECK(yaffs_mkdir("yroot/tmpdir", 0755));
	CHECK(yaffs_rmdir("yroot/tmpdir"));

	/* Rewrite one file until blocks are garbage collected and reused. */
	for (i = 0; i < 45; i++) {
		put("yroot/churn.bin", 100 + i, 0, 3 * C + 7);
		if (i % 9 == 4)
			CHECK(yaffs_sync("yroot"));
	}
	h = yaffs_open("yroot/d/late", O_CREAT | O_RDWR, 0444);
	CHECK(h);
	CHECK(yaffs_write(h, "late\n", 5));
	CHECK(yaffs_close(h));
	if (huge) {
		/* Data on both sides of 4 GiB, so that the size needs the
		 * high word of the header. (The remount below does not get
		 * this file right: its scan multiplies in 32 bits.) */
		put("yroot/huge.bin", 1, 0, 2 * C + 100);
		put("yroot/huge.bin", 2, 0x100000000LL - 50, 700);
	}

	CHECK(yaffs_sync("yroot"));
	CHECK(yaffs_unmount("yroot"));

	/* The image: the simulated flash, without the spare when it is unused. */
	in = fopen(work, "rb");
	out = fopen(image, "wb");
	rec = malloc(chunk + spare);
	if (!in || !out)
		return 1;
	while (fread(rec, 1, chunk + spare, in) == chunk + spare)
		fwrite(rec, 1, inband ? chunk : chunk + spare, out);
	fclose(in);
	fclose(out);

	CHECK(yaffs_mount3("yroot", 1, 1));
	manifest("yroot", "");
	CHECK(yaffs_unmount("yroot"));
	return 0;
}
EOF
# The framework Makefile does not build as is; compile the same sources
# directly.
direct() { # checkout suffix
    (
        cd "$1" || exit 1
        F=direct/test-framework
        flags="-DCONFIG_YAFFS_DIRECT -DCONFIG_YAFFS_YAFFS2 -DCONFIG_YAFFS_DEFINES_TYPES -DCONFIG_YAFFS_PROVIDE_DEFS -DCONFIG_YAFFSFS_PROVIDE_VALUES -Icore -Idirect -I$F -O1 -w"
        libs=-lpthread
        extra=
        if [ -f $F/yaffs_encrypt_mbedtls.c ]; then
            extra=$F/yaffs_encrypt_mbedtls.c
            libs="$libs -lmbedcrypto"
        fi
        O="$B/obj$2"
        mkdir -p "$O"
        for f in core/*.c direct/yaffs_attribs.c direct/yaffs_error.c direct/yaffs_hweight.c \
            direct/yaffsfs.c $F/yaffs_flexible_file_sim.c $F/yaffs_osglue.c $extra; do
            # shellcheck disable=SC2086
            gcc -c $flags "$f" -o "$O/$(basename "$f" .c).o"
        done
        echo 'unsigned yaffs_trace_mask;' > "$B/glue.c"
        # shellcheck disable=SC2086
        gcc $flags -o "$B/yaffs2_image_maker$2" $F/yaffs2_image_maker/yaffs2_image_maker.c \
            "$B/glue.c" "$O"/*.o $libs
        # shellcheck disable=SC2086
        gcc $flags -o "$B/scenario$2" "$B/scenario.c" "$B/glue.c" "$O"/*.o $libs
    )
}
direct yaffs2 ""
direct yaffs2-head -head

# ---- source trees --------------------------------------------------------
T="$WORK/trees"
rm -rf "$T"
mkdir -p "$T/full" "$T/mini"
(
    cd "$T/full" || exit 1
    mkdir -p bin etc/init.d dev usr/share/doc/deep/deeper/deepest empty many
    printf 'hello yaffs\n' > etc/hello.txt
    : > etc/empty
    printf '#!/bin/sh\necho hi\n' > bin/run.sh
    chmod 755 bin/run.sh
    ln bin/run.sh bin/run-hard
    ln bin/run.sh etc/init.d/S01run
    ln -s ../bin/run.sh etc/run-link
    ln -s /absolute/target usr/abs-link
    LONG=$(head -c 255 /dev/zero | tr '\0' 'L')
    printf 'long name\n' > "usr/share/$LONG"
    printf 'deep file\n' > usr/share/doc/deep/deeper/deepest/leaf.txt
    awk 'BEGIN{for(i=0;i<3125;i++) printf "%07d\n", i}' > usr/big.bin
    head -c 2048 /dev/zero > usr/zeros.bin
    i=0
    while [ $i -lt 12 ]; do
        printf 'file %d\n' $i > many/f$i
        i=$((i + 1))
    done
    mknod dev/console c 5 1
    mknod dev/sda b 8 0
    mkfifo dev/fifo
    chmod 600 dev/console
    chmod 640 etc/hello.txt
    chown 1000:100 etc/hello.txt usr/big.bin
    chown 33:44 usr
    chmod 1777 empty
    find . -depth -exec touch -h -d '2020-01-02 03:04:05 UTC' {} +
    touch -d '2001-09-09 01:46:40 UTC' etc/hello.txt
)
(
    cd "$T/mini" || exit 1
    mkdir -p dir
    printf 'hello yaffs\n' > hello.txt
    # 8800 bytes: several chunks up to 4 KiB, just over one at 8 KiB.
    awk 'BEGIN{for(i=0;i<1100;i++) printf "%07d\n", i}' > dir/data.bin
    chmod 640 hello.txt
    chmod 750 dir
    chown 1000:100 hello.txt
    find . -depth -exec touch -h -d '2020-01-02 03:04:05 UTC' {} +
)
# The same, with the entries mkyaffs* tools copy but yaffs2_image_maker skips.
cp -a "$T/mini" "$T/mini2"
(
    cd "$T/mini2" || exit 1
    ln -s hello.txt link
    ln hello.txt dir/hard
    mknod dir/tty c 4 64
    find . -depth -exec touch -h -d '2020-01-02 03:04:05 UTC' {} +
)
# For 16 KiB chunks: 2.5 chunks of data.
cp -a "$T/mini2" "$T/mini16"
(
    cd "$T/mini16" || exit 1
    awk 'BEGIN{for(i=0;i<5120;i++) printf "%07d\n", i}' > dir/data.bin
    find . -depth -exec touch -h -d '2020-01-02 03:04:05 UTC' {} +
)

# ---- images --------------------------------------------------------------
I="$WORK/images"
rm -rf "$I"
mkdir -p "$I"
emit() { # raw-image fixture-name
    "$B/rle" "$1" "$OUT/yaffs_$2.img.rle"
}
cd "$I" || exit 1

# YAFFS1, mkyaffsimage: 512 + 16, yaffs_spare layout, tags ECC.
"$B/mkyaffsimage" "$T/full" y1_mkyaffsimage.img >/dev/null
emit y1_mkyaffsimage.img y1_mkyaffsimage
"$B/mkyaffsimage" "$T/mini2" y1_mkyaffsimage_be.img convert >/dev/null
emit y1_mkyaffsimage_be.img y1_mkyaffsimage_be

# YAFFS2, mkyaffs2image: tags + ECC at spare offset 0.
"$B/mkyaffs2image" "$T/full" y2_mkyaffs2image.img >/dev/null
emit y2_mkyaffs2image.img y2_mkyaffs2image
"$B/mkyaffs2image" "$T/mini2" y2_mkyaffs2image_be.img convert >/dev/null
emit y2_mkyaffs2image_be.img y2_mkyaffs2image_be
for g in 1024-32 4096-128 8192-256; do
    "$B/mkyaffs2image-$g" "$T/mini2" "y2_mkyaffs2image_$g.img" >/dev/null
    emit "y2_mkyaffs2image_$g.img" "y2_mkyaffs2image_$g"
done

# yaffs2utils mkyaffs2: MTD free-byte placement (offset 8 of 16, 2 of 64/128...).
"$B/mkyaffs2" -p 512 "$T/mini2" y1_mkyaffs2.img >/dev/null
emit y1_mkyaffs2.img y1_mkyaffs2
"$B/mkyaffs2" -p 512 -e "$T/mini2" y1_mkyaffs2_be.img >/dev/null
emit y1_mkyaffs2_be.img y1_mkyaffs2_be
"$B/mkyaffs2" "$T/full" y2_mkyaffs2.img >/dev/null
emit y2_mkyaffs2.img y2_mkyaffs2
"$B/mkyaffs2" -e "$T/mini2" y2_mkyaffs2_be.img >/dev/null
emit y2_mkyaffs2_be.img y2_mkyaffs2_be
"$B/mkyaffs2" -p 4096 "$T/mini2" y2_mkyaffs2_4096-128.img >/dev/null
emit y2_mkyaffs2_4096-128.img y2_mkyaffs2_4096-128
"$B/mkyaffs2" -p 4096 -s 224 "$T/mini2" y2_mkyaffs2_4096-224.img >/dev/null
emit y2_mkyaffs2_4096-224.img y2_mkyaffs2_4096-224
"$B/mkyaffs2" -p 8192 -s 448 "$T/mini2" y2_mkyaffs2_8192-448.img >/dev/null
emit y2_mkyaffs2_8192-448.img y2_mkyaffs2_8192-448
"$B/mkyaffs2" -p 16384 "$T/mini16" y2_mkyaffs2_16384-512.img >/dev/null
emit y2_mkyaffs2_16384-512.img y2_mkyaffs2_16384-512

# yaffs2_image_maker: records of chunk + tags (28 with ECC, 16 without, 0 inband).
maker() { # name options...
    n=$1
    shift
    "$B/yaffs2_image_maker" -i "$T/mini" -o "$n.img" -w "$n.work" "$@" >/dev/null
    rm -f "$n.work"
    emit "$n.img" "$n"
}
maker y2_maker_ecc
maker y2_maker_noecc -N
maker y2_maker_noecc_be -N -b
maker y2_maker_inband -I
maker y2_maker_inband_be -I -b
maker y2_maker_inband_4096 -I -c 4096

# The scenario: a used filesystem as YAFFS itself wrote it, with the listing
# YAFFS reads back after a remount.
scenario() { # name tool options...
    n=$1
    tool=$2
    shift 2
    "$B/$tool" -w "$n.work" -o "$n.img" "$@" > "$OUT/yaffs_$n.manifest"
    rm -f "$n.work"
    emit "$n.img" "$n"
}
scenario y2_scenario scenario -k -H
scenario y2_scenario_noecc_be scenario -N -b -k
scenario y2_scenario_inband scenario -I -k
scenario y2_scenario_inband_be scenario -I -b
scenario y2_scenario_head scenario-head -k
scenario y1_scenario scenario -1

ls -l "$OUT"/yaffs_*

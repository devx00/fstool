#!/bin/sh
# Build the QNX EFS and ETFS fixtures (tests/qnx_efs_*.img.zst,
# tests/qnx_etfs_*.img.zst). Everything runs inside a Linux container; the
# host only receives ordinary files.
#
#   sh tests/qnx_efs_mkfixtures.sh        (from the repository root)
#
# Sources, all pinned:
# * mkefs / mketfs: bigunclemax/mkxfs @ c39802e (Linux port of the published
#   openqnx mkxfs; QNX-licensed, used as a tool only, nothing of it is
#   committed). It lacks the QNX headers <fs/f3s_spec.h> and <fs/etfs.h>;
#   the two minimal headers below were written for this build from the
#   Apache-2.0 Kaitai descriptions in NetherlandsForensicInstitute/qnxmount.
# * flashcmp streams: openqnx utils/d/deflate/deflate.c @ cc95df3 (the
#   `deflate` utility, same container format as flashcmp), linked against
#   Debian liblzo2 2.10 and libucl 1.03. Tool only.
# * QNX-written images: NetherlandsForensicInstitute/qnxmount @ 11c8a7f,
#   Apache-2.0: tests/qnx_efs/test_data/test_image.bin (devf-ram, QNX 6.x)
#   and tests/qnx_etfs/test_data/test_image.bin (fs-etfs-ram, read back
#   with `etfsctl -S -R`), committed unmodified apart from zstd compression.
set -eu
cd "$(dirname "$0")/.." || exit 1
OUT="$PWD/target/qnx-flash-fixtures"
mkdir -p "$OUT"

cat > "$OUT/build.sh" <<'EOS'
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends gcc libc6-dev git ca-certificates curl \
    liblzo2-dev libucl-dev libmd-dev zlib1g-dev zstd mawk >/dev/null
cd /root
git clone -q https://github.com/bigunclemax/mkxfs
git -C mkxfs checkout -q c39802e107e4775aa61bd5ba2c7fad3659914d9e
git clone -q https://github.com/NetherlandsForensicInstitute/qnxmount
git -C qnxmount checkout -q 11c8a7f9ee9b945d584263743f6ea8524e8776d2
curl -fsSL -o deflate.c \
    https://raw.githubusercontent.com/vocho/openqnx/cc95df3543a1c481d4f8ad387e29f0d1ff0c87fe/trunk/utils/d/deflate/deflate.c

mkdir -p h/fs
cat > h/fs/f3s_spec.h <<'EOF'
#include <stdint.h>
#define F3S_SIG_STRING "QSSL_F3S"
#define F3S_SIG_SIZE 8
#define F3S_REV_MAJOR 3
#define F3S_REV_MINOR 0
#define F3S_FIRST_LOGI 1
#define F3S_BOOT_INDEX 2
#define F3S_ROOT_INDEX 3
#define F3S_OFFSET_HI_POW2 16
#define F3S_NAME_MAX 255
#define F3S_PATH_MAX 1024
#define F3S_NAME_ALIGN(n) (((n) + 3) & ~3)
#define F3S_EXT_NO_WRITE 0x0001
#define F3S_EXT_NO_NEXT 0x0002
#define F3S_EXT_NO_SUPER 0x0004
#define F3S_EXT_NO_SPLIT 0x0008
#define F3S_EXT_MASK 0x0070
#define F3S_EXT_FREE 0x0070
#define F3S_EXT_ALLOC 0x0030
#define F3S_EXT_DELETE 0x0010
#define F3S_EXT_BAD 0x0000
#define F3S_EXT_LAST 0x0080
#define F3S_EXT_TYPE 0x0300
#define F3S_EXT_FILE 0x0300
#define F3S_EXT_DIR 0x0200
#define F3S_EXT_SYS 0x0100
/* Used by mkefs in memory only. */
#define F3S_UNIT_MASK 0x0070
#define F3S_UNIT_READY 0x0030
#define F3S_UNIT_SPARE 0x0050
#define F3S_UNIT_NO_LOGI 0x0001
typedef struct { uint16_t logi_unit, index; } f3s_extptr_t;
typedef struct {
    uint32_t status[3];
    uint8_t ecc[6], reserve, text_offset_hi;
    uint16_t text_offset_lo, text_size;
    f3s_extptr_t next, super;
} f3s_head_t;
typedef struct {
    uint16_t struct_size;
    uint8_t endian, pad;
    uint16_t unit_pow2, reserve;
    uint32_t erase_count;
    f3s_extptr_t boot;
} f3s_unit_info_t;
typedef struct { uint16_t struct_size, logi; uint32_t age, md5[4]; } f3s_unit_logi_t;
typedef struct {
    uint16_t struct_size;
    uint8_t rev_major, rev_minor;
    char sig[8];
    uint16_t unit_index, unit_total, unit_spare, align_pow2;
    f3s_extptr_t root;
} f3s_boot_t;
typedef struct { uint16_t struct_size; uint8_t moves, namelen; f3s_extptr_t first; } f3s_dirent_t;
typedef struct { uint16_t struct_size, mode; uint32_t uid, gid, mtime, ctime; } f3s_stat_t;
EOF
cat > h/fs/etfs.h <<'EOF'
#include <stdint.h>
#define ETFS_FNAME_SHORT_LEN 32
#define ETFS_FNAME_EXT_LEN 59
#define ETFS_FTABLE_EXTENSION 0x8000
#define ETFS_FTABLE_TYPE_EXTNAME 0
#define ETFS_TRANS_OK 0
#define FID_ROOT 0
#define FID_FILETABLE 1
#define FID_BADBLKS 2
#define FID_COUNTS 3
#define FID_LOSTFOUND 4
#define FID_RESERVED 5
#define FID_FIRSTFILE 6
struct etfs_trans {
    uint32_t fid, cluster;
    uint16_t nclusters;
    uint8_t tacode, dacode;
    uint32_t sequence;
};
struct etfs_ftable_file {
    uint16_t efid, pfid;
    uint32_t mode, uid, gid, atime, mtime, ctime, size;
    char name[ETFS_FNAME_SHORT_LEN];
};
struct etfs_ftable_extname {
    uint16_t efid, pfid;
    char name[ETFS_FNAME_EXT_LEN];
    uint8_t type;
};
EOF
printf '#define ENDIAN_LE16(x) (x)\n#define ENDIAN_LE32(x) (x)\n' > h/gulliver.h
printf '#include <lzo/lzo1x.h>\n' > h/minilzo.h

M=mkxfs/mkxfs
gcc -O1 -w -std=gnu99 -D__LINUX__ -D__X86__ -DELF_TARGET_ARM -DHAVE_F3S_V3 -DHAVE_ETFS \
    -Ih -Imkxfs/include -Imkxfs -o mkifs \
    $M/mkxfs.c $M/parse_file_attr.c $M/mk_image_fsys.c $M/booter.c $M/mk_flash_fsys_v3.c \
    $M/mk_flash_fsys.c $M/mkffs.c $M/parse_script_attr.c $M/mk_et_fsys.c $M/crc32.c \
    -lz -llzo2 -lucl -lmd
ln -s mkifs mkefs
ln -s mkifs mketfs
gcc -O1 -w -std=gnu99 -D__LINUX__ -D__X86__ -DEOK=0 -DO_BINARY=0 -Ih -Imkxfs/include \
    -o deflate deflate.c -llzo2 -lucl

mkdir -p work/tree/sub/deep
cd work
T=$PWD/tree
printf 'hello efs\n' > $T/hello.txt
: > $T/zero
# 40000 bytes: crosses the 16 KiB extent cap of mkefs, a 32 KiB unit and
# a 16 KiB ETFS block.
mawk 'BEGIN{for(i=0;i<5000;i++)printf "%07d\n",i}' > $T/big.txt
# 3000 incompressible bytes: s = s * 69069 + 1 (mod 2^32), byte = s >> 16.
mawk 'BEGIN{s=12345;for(i=0;i<3000;i++){s=(s*69069+1)%4294967296;printf "%c",int(s/65536)%256}}' > $T/rand.bin
printf 'nested\n' > $T/sub/deep/leaf
L=$(mawk 'BEGIN{for(i=0;i<20;i++)printf "long-name-"; print "end"}')
printf 'long\n' > "$T/$L"
N32=exactly-32-characters-long-name1
N40=a-name-that-needs-an-extension-record.txt
N91=$(mawk 'BEGIN{for(i=0;i<9;i++)printf "0123456789"; print "x"}')
printf 'n32\n' > $T/$N32
printf 'n40\n' > $T/$N40
printf 'n91\n' > $T/$N91
# 54000 bytes of text behind flashcmp-style LZO (-t 1) and UCL (-t 2) streams.
mawk 'BEGIN{for(i=0;i<3000;i++)printf "compress me %05d\n",i}' > plain.txt
/root/deflate -t 1 -b 4K -o $T/lzo.txt plain.txt
/root/deflate -t 2 -b 8K -o $T/ucl.txt plain.txt
find $T -exec touch -h -d @1700000000 {} +

for e in le be; do
    {
        if [ $e = be ]; then echo '[+bigendian]'; fi
        echo "[block_size=32k spare_blocks=1 min_size=192k]"
        echo "[uid=0 gid=0 perms=0644] hello.txt=$T/hello.txt"
        echo "[uid=1000 gid=100 perms=0600] zero=$T/zero"
        echo "[uid=0 gid=0 perms=0755] big.txt=$T/big.txt"
        echo "[uid=0 gid=0 perms=0644] rand.bin=$T/rand.bin"
        echo "lzo.txt=$T/lzo.txt"
        echo "ucl.txt=$T/ucl.txt"
        echo "[type=link] link=sub/deep/leaf"
        echo "[type=dir dperms=0750 uid=7 gid=8] empty"
        echo "[uid=0 gid=0 perms=0444] sub/deep/leaf=$T/sub/deep/leaf"
        echo "[type=fifo perms=0622] sub/pipe"
        echo "$L=$T/$L"
    } > efs-$e.bld
    /root/mkefs efs-$e.bld /out/qnx_efs_$e.img
done
for cs in 1k 2k; do
    {
        echo "[block_size=16k cluster_size=$cs num_blocks=8]"
        echo "[uid=0 gid=0 perms=0644] hello.txt=$T/hello.txt"
        echo "[uid=1000 gid=100 perms=0600] zero=$T/zero"
        echo "[uid=0 gid=0 perms=0755] big.txt=$T/big.txt"
        echo "[uid=0 gid=0 perms=0644] rand.bin=$T/rand.bin"
        echo "[type=link] link=sub/deep/leaf"
        echo "[type=dir dperms=0750 uid=7 gid=8] empty"
        echo "[uid=0 gid=0 perms=0444] sub/deep/leaf=$T/sub/deep/leaf"
        echo "[type=fifo perms=0622] sub/pipe"
        echo "$N32=$T/$N32"
        echo "$N40=$T/$N40"
        echo "sub/$N91=$T/$N91"
    } > etfs-$cs.bld
    /root/mketfs etfs-$cs.bld /out/qnx_etfs_$cs.img
done
cp /root/qnxmount/tests/qnx_efs/test_data/test_image.bin /out/qnx_efs_qnx.img
cp /root/qnxmount/tests/qnx_etfs/test_data/test_image.bin /out/qnx_etfs_qnx.img
cd /out
for f in qnx_*.img; do zstd -q -19 -f --rm "$f"; done
ls -l /out
EOS

docker run --rm -v "$OUT:/out" debian:trixie-slim sh /out/build.sh
cp "$OUT"/qnx_efs_*.img.zst "$OUT"/qnx_etfs_*.img.zst tests/
rm -rf "$OUT"

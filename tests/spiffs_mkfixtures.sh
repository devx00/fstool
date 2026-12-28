#!/bin/bash
# Regenerate the SPIFFS fixtures used by tests/spiffs.rs.
#
# Everything runs inside a Linux container and only writes ordinary files:
#
#   WORK=/path/to/scratch tests/spiffs_mkfixtures.sh
#
# starts `debian:trixie-slim`, which re-runs this script with `inside`,
# and leaves the compressed images in $WORK/out (copy them to tests/).
#
# Generators:
#   - igrr/mkspiffs f2482965703b9b4031a5d4797bfd7458016bf3d2 (0.2.3-7,
#     SPIFFS 0.3.7 submodule f5e26c4), rebuilt per configuration;
#   - ESP-IDF v5.3.1 components/spiffs/spiffsgen.py;
#   - tests/spiffs_churn.c linked against the same SPIFFS sources.
set -euo pipefail

MKSPIFFS_REV=f2482965703b9b4031a5d4797bfd7458016bf3d2
IDF_TAG=v5.3.1

if [ "${1:-}" != inside ]; then
    : "${WORK:?set WORK to a scratch directory}"
    here=$(cd "$(dirname "$0")" && pwd)
    mkdir -p "$WORK/out"
    exec docker run --rm -v "$WORK":/work -v "$here":/src:ro debian:trixie-slim \
        bash /src/spiffs_mkfixtures.sh inside
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends g++ gcc make git python3 zstd curl ca-certificates >/dev/null

B=/build
mkdir -p "$B" /work/out
cd "$B" || exit 1
git clone -q --recurse-submodules https://github.com/igrr/mkspiffs
git -C mkspiffs checkout -q "$MKSPIFFS_REV"
git -C mkspiffs submodule update -q --init
curl -fsSL --retry 5 -o spiffsgen.py \
    "https://raw.githubusercontent.com/espressif/esp-idf/$IDF_TAG/components/spiffs/spiffsgen.py"

# ---- source trees (tests/spiffs.rs regenerates the same bytes) ----------
python3 - <<'EOF'
import os
def w(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, 'wb').write(data)
def pat(seed, n):
    return bytes((i * 7 + seed * 31 + (i >> 8)) & 0xff for i in range(n))
for tree in ('tiny', 'small', 'full'):
    w(f'{tree}/hello.txt', b'hello spiffs\n')
    w(f'{tree}/empty.txt', b'')
    w(f'{tree}/www/index.html', b'<html><body>index</body></html>\n')
    w(f'{tree}/mid.bin', pat(9, 3000))
    if tree == 'tiny':
        continue
    w(f'{tree}/www/css/style.css', b'body { margin: 0 }\n')
    # 31 characters with the leading slash: the longest name that fits.
    w(f'{tree}/name_of_maximum_length_30_.txt', b'long name\n')
    w(f'{tree}/b502.bin', pat(11, 502))
    if tree == 'full':
        w(f'{tree}/big.bin', b''.join(b'%07d\n' % i for i in range(8750)))
EOF

# ---- mkspiffs, one build per configuration ------------------------------
# build <name> <obj_id> <page_ix> <span_ix> <CPPFLAGS>
build() {
    local name=$1 id=$2 pix=$3 span=$4 flags=$5
    rm -rf "mk-$name"
    cp -r mkspiffs "mk-$name"
    sed -i -E \
        -e "s/^typedef u16_t spiffs_obj_id;/typedef $id spiffs_obj_id;/" \
        -e "s/^typedef u16_t spiffs_page_ix;/typedef $pix spiffs_page_ix;/" \
        -e "s/^typedef u16_t spiffs_span_ix;/typedef $span spiffs_span_ix;/" \
        "mk-$name/include/spiffs_config.h"
    make -s -C "mk-$name" mkspiffs CPPFLAGS="$flags" >/dev/null 2>&1
}
# mk <build> <tree> <page> <block> <size> <fixture>
mk() {
    "mk-$1/mkspiffs" -c "$2" -p "$3" -b "$4" -s "$5" "/work/out/spiffs_$6.img" >/dev/null
}

build generic u16_t u16_t u16_t ""
mk generic full 256 4096 131072 mk_p256_b4096
mk generic small 512 8192 131072 mk_p512_b8192
mk generic small 128 4096 65536 mk_p128_b4096
mk generic small 1024 16384 131072 mk_p1024_b16384
mk generic small 256 65536 262144 mk_p256_b65536

build esp8266 u16_t u16_t u16_t "-DSPIFFS_USE_MAGIC_LENGTH=0 -DSPIFFS_ALIGNED_OBJECT_INDEX_TABLES=1"
mk esp8266 full 256 8192 262144 mk_esp8266_p256_b8192

build idf u16_t u16_t u16_t "-DSPIFFS_OBJ_META_LEN=4"
mk idf small 256 4096 65536 mk_idf_meta4

build nomagic u16_t u16_t u16_t "-DSPIFFS_USE_MAGIC=0"
mk nomagic small 256 4096 65536 mk_nomagic

build u32 u32_t u32_t u32_t ""
mk u32 small 256 4096 65536 mk_u32

build u8 u8_t u8_t u8_t ""
mk u8 tiny 128 4096 16384 mk_u8

build span8 u16_t u16_t u8_t "-DSPIFFS_ALIGNED_OBJECT_INDEX_TABLES=1"
mk span8 small 256 4096 65536 mk_span8

# Builds whose typedefs differ in width between spiffs_obj_id and
# spiffs_page_ix (tried: u16/u32 and u32/u16) are not used: that SPIFFS
# writes lookup tables that disagree with its own pages.

# ---- ESP-IDF spiffsgen.py -----------------------------------------------
# gen <fixture> <tree> <size> <options...>
gen() {
    local name=$1 tree=$2 size=$3
    shift 3
    python3 spiffsgen.py "$@" "$size" "$tree" "/work/out/spiffs_gen_$name.img"
}
gen default full 131072
gen nomagic small 65536 --no-magic
gen nomagiclen small 65536 --no-magic-len
gen meta0 small 65536 --meta-len 0
gen be full 131072 --big-endian
gen aligned small 65536 --aligned-obj-ix-tables
gen name64_meta8 small 131072 --page-size 512 --block-size 8192 --obj-name-len 64 --meta-len 8

# ---- churned and power-cut images from the reference implementation -----
S=mkspiffs/spiffs/src
gcc -std=gnu99 -O1 -DSPIFFS_OBJ_META_LEN=4 -D__NO_INLINE__ -Imkspiffs/include -I$S \
    -o spiffs_churn /src/spiffs_churn.c \
    $S/spiffs_cache.c $S/spiffs_check.c $S/spiffs_gc.c $S/spiffs_hydrogen.c $S/spiffs_nucleus.c
./spiffs_churn /work/out/spiffs_churn.img /work/out/spiffs_cut.img

cd /work/out || exit 1
zstd -q -19 --rm -f spiffs_*.img
ls -l

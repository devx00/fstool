#!/bin/bash
# Regenerates the tests/qcow2_read_* fixtures used by tests/qcow2_read.rs.
#
# Everything here is a userspace tool writing ordinary files: no image is
# ever attached or mounted. Tools: qemu-img / qemu-io / qemu-system-x86_64
# 11.1.3 (Homebrew), python3, gzip.
#
#   tests/qcow2_read_fixtures.sh <scratch-dir>
#
# The fixtures land gzip-compressed in tests/; `<scratch-dir>/ref/` gets
# qemu's own raw rendering of every image (`qemu-img convert -O raw`),
# which tests/qcow2_read.rs compares against when QCOW2_REF_DIR is set.
set -euo pipefail

QI=${QEMU_IMG:-/opt/homebrew/bin/qemu-img}
QIO=${QEMU_IO:-/opt/homebrew/bin/qemu-io}
QSYS=${QEMU_SYSTEM:-/opt/homebrew/bin/qemu-system-x86_64}
TESTS=$(cd "$(dirname "$0")" && pwd)
W=${1:?usage: qcow2_read_fixtures.sh <scratch-dir>}
mkdir -p "$W/ref"
cd "$W" || exit 1
PW=fstool-secret
SECRET=(--object "secret,id=s,data=$PW")

# pat SEED SIZE RAND_EVERY OUT — the deterministic source data. 4 KiB
# blocks: every fourth is zeros, every RAND_EVERYth is LCG noise, the
# rest repeat a text line. tests/qcow2_read.rs::pattern is the same.
pat() {
  python3 - "$@" <<'EOF'
import sys
seed, size, rand_every, out = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
buf = bytearray()
b = 0
while len(buf) < size:
    if b % 4 == 3:
        blk = bytes(4096)
    elif b % rand_every == 0:
        x = (seed * 0x9E3779B1 + b * 2654435761 + 12345) & 0xffffffff
        blk = bytearray(4096)
        for i in range(4096):
            x = (x * 1103515245 + 12345) & 0xffffffff
            blk[i] = (x >> 16) & 0xff
    else:
        line = b"seed %d block %08d\n" % (seed, b)
        blk = (line * (4096 // len(line) + 1))[:4096]
    buf += blk
    b += 1
open(out, "wb").write(buf[:size])
EOF
}

# wr IMG SRC OFF LEN [qemu-io image opts…] — copy SRC[OFF, OFF+LEN) to
# the same guest offset of IMG.
wr() {
  local img=$1 src=$2 off=$3 len=$4
  shift 4
  dd if="$src" of=slice.bin bs=1 skip="$off" count="$len" status=none
  "$QIO" "$@" -c "write -q -s slice.bin $off $len" "$img" >/dev/null
}

# keep FILE — commit FILE to tests/ (gzip), and qemu's raw view to ref/.
keep() {
  gzip -9nc "$1" >"$TESTS/qcow2_read_$1.gz"
}
ref() { # ref IMG [convert opts…]
  local img=$1
  shift
  "$QI" convert "$@" -O raw "$img" "ref/$img.raw"
}
both() {
  keep "$1"
  ref "$@"
}

K=1024
pat 1 $((96 * K)) 8 a96.raw
pat 1 $((2112 * K)) 64 a2m.raw
pat 1 $((320 * K)) 16 a320.raw
pat 1 $((6144 * K)) 128 a6m.raw
pat 1 $((192 * K)) 8 a192.raw
pat 1 $((128 * K)) 8 a128.raw
pat 1 $((32 * K)) 2 a32.raw
pat 2 $((1024 * K)) 8 b.raw
pat 3 $((1024 * K)) 8 c.raw

# ---- cluster sizes, versions ------------------------------------------------
"$QI" convert -f raw -O qcow2 -o cluster_size=512 a96.raw c512.qcow2
"$QI" convert -f raw -O qcow2 -o cluster_size=4k,compat=0.10 a2m.raw c4k_v2.qcow2
"$QI" convert -f raw -O qcow2 -o cluster_size=2M a6m.raw c2m.qcow2
# 64 KiB clusters, 1 GiB disk: data under two different L1 entries.
"$QI" create -q -f qcow2 c64k.qcow2 1G
wr c64k.qcow2 a320.raw 0 $((130 * K))
"$QIO" -c "write -q -P 0x5a $((512 * K * K - 4 * K)) $((72 * K))" c64k.qcow2 >/dev/null
for f in c512 c4k_v2 c2m; do both $f.qcow2; done
keep c64k.qcow2

# ---- compression ------------------------------------------------------------
"$QI" convert -c -f raw -O qcow2 -o cluster_size=512 a96.raw zlib_c512.qcow2
"$QI" convert -c -f raw -O qcow2 -o cluster_size=4k a2m.raw zlib_c4k.qcow2
"$QI" convert -c -f raw -O qcow2 a320.raw zlib_c64k.qcow2
"$QI" convert -c -f raw -O qcow2 -o cluster_size=2M a6m.raw zlib_c2m.qcow2
"$QI" convert -c -f raw -O qcow2 -o cluster_size=4k,compression_type=zstd a2m.raw zstd_c4k.qcow2
"$QI" convert -c -f raw -O qcow2 -o compression_type=zstd a320.raw zstd_c64k.qcow2
"$QI" convert -c -f raw -O qcow2 -o cluster_size=2M,compression_type=zstd a6m.raw zstd_c2m.qcow2
for f in zlib_c512 zlib_c4k zlib_c64k zlib_c2m zstd_c4k zstd_c64k zstd_c2m; do both $f.qcow2; done

# ---- extended L2 ------------------------------------------------------------
"$QI" convert -f raw -O qcow2 -o extended_l2=on,cluster_size=64k a320.raw extl2.qcow2
"$QI" convert -c -f raw -O qcow2 -o extended_l2=on,cluster_size=16k,compression_type=zstd \
  a320.raw extl2_zstd.qcow2
for f in extl2 extl2_zstd; do both $f.qcow2; done

# ---- backing chain: raw <- qcow2 (4k, larger) <- qcow2 (extended L2) --------
cp a192.raw chain_base.raw
"$QI" create -q -f qcow2 -b chain_base.raw -F raw -o cluster_size=4k chain_mid.qcow2 256K
wr chain_mid.qcow2 b.raw $((8 * K)) $((12 * K))
wr chain_mid.qcow2 b.raw $((100 * K)) 5000
"$QIO" -c "write -q -z $((40 * K)) $((8 * K))" chain_mid.qcow2 >/dev/null
wr chain_mid.qcow2 b.raw $((200 * K)) $((4 * K))
"$QI" create -q -f qcow2 -b chain_mid.qcow2 -F qcow2 -o extended_l2=on,cluster_size=64k \
  chain_top.qcow2 320K
wr chain_top.qcow2 c.raw $((2 * K)) $((2 * K))
wr chain_top.qcow2 c.raw $((70 * K)) $((10 * K))
"$QIO" -c "write -q -z $((16 * K)) $((6 * K))" chain_top.qcow2 >/dev/null
"$QIO" -c "write -q -z $((300 * K)) $((20 * K))" chain_top.qcow2 >/dev/null
keep chain_base.raw
both chain_mid.qcow2
both chain_top.qcow2

# A parent in another container format.
"$QI" convert -f raw -O vmdk -o subformat=monolithicSparse a192.raw chain_base.vmdk
"$QI" create -q -f qcow2 -b chain_base.vmdk -F vmdk -o cluster_size=4k overvmdk.qcow2
wr overvmdk.qcow2 c.raw $((20 * K)) $((6 * K))
keep chain_base.vmdk
both overvmdk.qcow2

# ---- external data files ----------------------------------------------------
"$QI" convert -f raw -O qcow2 -o cluster_size=4k,data_file=ext.data,data_file_raw=off \
  a128.raw ext.qcow2
"$QIO" -c "write -q -z $((16 * K)) $((8 * K))" ext.qcow2 >/dev/null
"$QI" convert -f raw -O qcow2 -o cluster_size=4k,data_file=extraw.data,data_file_raw=on \
  a128.raw extraw.qcow2
"$QIO" -c "write -q -z $((16 * K)) $((8 * K))" extraw.qcow2 >/dev/null
both ext.qcow2
keep ext.data
both extraw.qcow2
keep extraw.data

# ---- encryption -------------------------------------------------------------
# luks NAME cipher-alg cipher-mode ivgen-alg ivgen-hash-alg hash-alg
luks() {
  local name=$1 opts="encrypt.format=luks,encrypt.key-secret=s,encrypt.iter-time=1"
  opts+=",cluster_size=4k,encrypt.cipher-alg=$2,encrypt.cipher-mode=$3"
  [ "$4" = - ] || opts+=",encrypt.ivgen-alg=$4"
  [ "$5" = - ] || opts+=",encrypt.ivgen-hash-alg=$5"
  opts+=",encrypt.hash-alg=$6"
  if "$QI" convert "${SECRET[@]}" -f raw -O qcow2 -o "$opts" a32.raw "$name.qcow2" 2>"$name.err"; then
    keep "$name.qcow2"
    "$QI" convert "${SECRET[@]}" --image-opts -O raw \
      "driver=qcow2,file.filename=$name.qcow2,encrypt.key-secret=s" "ref/$name.qcow2.raw"
  else
    echo "qemu-img cannot create $name: $(cat "$name.err")" >&2
  fi
}
luks luks_aes256_xts_plain64_sha256 aes-256 xts plain64 - sha256
luks luks_aes128_xts_plain_sha1 aes-128 xts plain - sha1
luks luks_aes128_cbc_essiv_sha256 aes-128 cbc essiv sha256 sha256
luks luks_aes256_cbc_essiv_sha256_sha384 aes-256 cbc essiv sha256 sha384
luks luks_aes128_ecb_sha224 aes-128 ecb - - sha224
luks luks_aes128_cbc_plain_md5 aes-128 cbc plain - md5

# The Homebrew build's crypto backend only has AES in ECB/CBC/XTS. The
# other ciphers, CTR and the remaining hashes come from Debian trixie's
# qemu-utils 10.0.13 (nettle) in a container. Neither build can create a
# 192-bit key outside XTS: 24 × 4000 key-material bytes is not a whole
# number of sectors and qemu-img aborts on its own assertion.
mkdir -p lx
cp a32.raw lx/
cat >lx/run.sh <<'EOF'
set -e
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends qemu-utils >/dev/null 2>&1
cd /w
S="--object secret,id=s,data=fstool-secret"
mk() { # name alg mode ivgen ivhash hash
  local name=$1 o="encrypt.format=luks,encrypt.key-secret=s,encrypt.iter-time=1,cluster_size=4k"
  o+=",encrypt.cipher-alg=$2,encrypt.cipher-mode=$3,encrypt.hash-alg=$6"
  [ "$4" = - ] || o+=",encrypt.ivgen-alg=$4"
  [ "$5" = - ] || o+=",encrypt.ivgen-hash-alg=$5"
  qemu-img convert $S -f raw -O qcow2 -o "$o" a32.raw $name.qcow2
  qemu-img convert $S --image-opts -O raw \
    driver=qcow2,file.filename=$name.qcow2,encrypt.key-secret=s $name.qcow2.raw
}
mk luks_aes192_xts_plain64_sha256 aes-192 xts plain64 - sha256
mk luks_aes128_ctr_plain64_ripemd160 aes-128 ctr plain64 - ripemd160
mk luks_aes128_cbc_plain64_sha512 aes-128 cbc plain64 - sha512
mk luks_serpent128_cbc_plain64_sha256 serpent-128 cbc plain64 - sha256
mk luks_serpent128_xts_plain64_sha256 serpent-128 xts plain64 - sha256
mk luks_twofish128_cbc_essiv_sha256 twofish-128 cbc essiv sha256 sha256
mk luks_twofish256_ecb_sha256 twofish-256 ecb - - sha256
mk luks_cast5_cbc_plain64_sha256 cast5-128 cbc plain64 - sha256
mk luks_sm4_cbc_plain64_sha256 sm4 cbc plain64 - sha256 || echo "no sm4" >&2
EOF
docker run --rm -v "$W/lx:/w" debian:trixie-slim bash /w/run.sh
for f in lx/luks_*.qcow2; do
  n=$(basename "$f")
  cp "$f" "$n"
  keep "$n"
  cp "$f.raw" "ref/$n.raw"
done

IMGOPT() { echo "driver=$1,file.filename=$2,encrypt.key-secret=s"; }
# Legacy AES (crypt_method 1).
"$QI" convert "${SECRET[@]}" -f raw -O qcow2 \
  -o cluster_size=4k,encrypt.format=aes,encrypt.key-secret=s a32.raw aes.qcow2
keep aes.qcow2
"$QI" convert "${SECRET[@]}" --image-opts -O raw "$(IMGOPT qcow2 aes.qcow2)" ref/aes.qcow2.raw

# LUKS + a zstd compression type, and compressed clusters inside an
# encrypted image (qemu-img convert refuses -c here; qemu-io does not).
"$QI" create -q "${SECRET[@]}" -f qcow2 \
  -o cluster_size=4k,compression_type=zstd,encrypt.format=luks,encrypt.key-secret=s,encrypt.iter-time=1,encrypt.cipher-alg=aes-128,encrypt.cipher-mode=cbc,encrypt.ivgen-alg=plain64 \
  luks_zstd.qcow2 32K
dd if=a32.raw of=slice.bin bs=1 skip=0 count=$((12 * K)) status=none
"$QIO" "${SECRET[@]}" --image-opts -c "write -q -s slice.bin 0 $((12 * K))" \
  "$(IMGOPT qcow2 luks_zstd.qcow2)" >/dev/null
for off in 16 20 24; do
  dd if=a32.raw of=slice.bin bs=1 skip=$((off * K)) count=$((4 * K)) status=none
  "$QIO" "${SECRET[@]}" --image-opts -c "write -q -c -s slice.bin $((off * K)) $((4 * K))" \
    "$(IMGOPT qcow2 luks_zstd.qcow2)" >/dev/null ||
    echo "qemu-io refused a compressed write to an encrypted image" >&2
done
keep luks_zstd.qcow2
"$QI" convert "${SECRET[@]}" --image-opts -O raw "$(IMGOPT qcow2 luks_zstd.qcow2)" \
  ref/luks_zstd.qcow2.raw

# ---- QCOW version 1 ---------------------------------------------------------
"$QI" convert -f raw -O qcow a96.raw v1.qcow
# qemu-img exits 1 after writing a complete compressed QCOW image (10.0 and
# 11.1 alike), so the result is checked instead of the exit status.
"$QI" convert -c -f raw -O qcow a96.raw v1c.qcow || true
"$QI" compare -q a96.raw v1c.qcow
"$QI" convert "${SECRET[@]}" -f raw -O qcow -o encrypt.format=aes,encrypt.key-secret=s \
  a32.raw v1aes.qcow
"$QI" create -q -f qcow -b chain_base.raw -F raw v1bk.qcow 224K
wr v1bk.qcow b.raw $((4 * K)) $((9 * K)) -f qcow
wr v1bk.qcow b.raw $((196 * K)) $((20 * K)) -f qcow
"$QI" create -q -f qcow2 -b v1.qcow -F qcow -o cluster_size=4k overqcow.qcow2
wr overqcow.qcow2 c.raw $((20 * K)) $((6 * K))
for f in v1 v1c v1bk; do both $f.qcow; done
keep v1aes.qcow
"$QI" convert "${SECRET[@]}" --image-opts -O raw "$(IMGOPT qcow v1aes.qcow)" ref/v1aes.qcow.raw
both overqcow.qcow2

# ---- internal snapshots: L1 tables of different sizes -----------------------
dd if=a96.raw of=a64.raw bs=1024 count=64 status=none
"$QI" convert -f raw -O qcow2 -o cluster_size=512 a64.raw snap.qcow2
"$QI" snapshot -c s1 snap.qcow2
"$QI" resize -q snap.qcow2 160K
wr snap.qcow2 b.raw $((60 * K)) $((40 * K))
"$QI" snapshot -c s2 snap.qcow2
wr snap.qcow2 c.raw 0 $((8 * K))
"$QIO" -c "write -q -z $((100 * K)) $((30 * K))" snap.qcow2 >/dev/null
both snap.qcow2
"$QI" convert -l snapshot.name=s1 -O raw snap.qcow2 ref/snap.qcow2.s1.raw
"$QI" convert -l snapshot.name=s2 -O raw snap.qcow2 ref/snap.qcow2.s2.raw

# A snapshot with saved VM state (`savevm` in a machine with no devices).
"$QI" convert -f raw -O qcow2 -o cluster_size=4k a32.raw vmstate.qcow2
printf 'savevm vm1\nquit\n' | "$QSYS" -accel tcg -machine none -nodefaults -display none \
  -S -monitor stdio -drive file=vmstate.qcow2,if=none,format=qcow2 >/dev/null
both vmstate.qcow2
"$QI" snapshot -l vmstate.qcow2 >ref/vmstate.snapshots.txt

# ---- refcount widths --------------------------------------------------------
dd if=a96.raw of=a24.raw bs=1024 count=24 status=none
for bits in 1 2 4 8 32 64; do
  "$QI" convert -f raw -O qcow2 -o cluster_size=512,refcount_bits=$bits a24.raw rc$bits.qcow2
  both rc$bits.qcow2
done

# ---- dirty image, bitmaps, preallocation ------------------------------------
"$QI" create -q -f qcow2 -o cluster_size=4k,lazy_refcounts=on dirty.qcow2 64K
dd if=a96.raw of=slice.bin bs=1 skip=$((4 * K)) count=$((40 * K)) status=none
"$QIO" -c "write -q -s slice.bin $((4 * K)) $((40 * K))" -c flush -c "sigraise 9" dirty.qcow2 \
  >/dev/null 2>&1 || true
keep dirty.qcow2
"$QI" convert -O raw dirty.qcow2 ref/dirty.qcow2.raw

"$QI" create -q -f qcow2 -o cluster_size=4k bitmap.qcow2 64K
"$QI" bitmap --add -g 4k bitmap.qcow2 dirty0
"$QI" bitmap --add --disable bitmap.qcow2 second-bitmap
wr bitmap.qcow2 a96.raw $((8 * K)) $((20 * K))
both bitmap.qcow2

"$QI" create -q -f qcow2 -o cluster_size=4k,preallocation=metadata prealloc.qcow2 64K
wr prealloc.qcow2 a96.raw $((8 * K)) $((8 * K))
"$QIO" -c "write -q -z $((32 * K)) $((8 * K))" prealloc.qcow2 >/dev/null
both prealloc.qcow2

rm -f slice.bin ./*.err
ls -l "$TESTS"/qcow2_read_* | awk '{s+=$5} END {print NR " fixtures, " s " bytes"}'

#!/bin/sh
# Regenerates tests/android_block_ota_*.
#
# Tools (plain-file generators; the binaries run in a `--rm` amd64 container,
# nothing is mounted):
# - AOSP otatools.zip, ci.android.com build 17174557, branch
#   aosp-android-latest-release, target aosp_cf_x86_64_only_phone-userdebug:
#   releasetools/blockimgdiff.py (transfer list versions 3 and 4) with
#   bin/bsdiff and bin/imgdiff, bin/mke2fs (`-d`), bin/e2fsdroid (`-B` block
#   maps), bin/img2simg, bin/brotli, lib64/.
# - xpirt/img2sdat 19b4f1c2 (img2sdat.py 1.7 and the Android 7-era AOSP
#   blockimgdiff.py it bundles: versions 1-4, used here for the full OTAs
#   and the version 1 and 2 incrementals) and xpirt/sdat2img 0eec6c26
#   (cross-check), both cloned from GitHub.
# - Debian bookworm python3 (3.11: img2sdat's common.py needs the `imp`
#   module, gone in 3.12) and xz-utils (`xz --format=lzma`); host python3 and
#   zstd for the inputs and for compressing the reference images.
#
# Usage: OTA=/path/to/otatools sh tests/android_block_ota_mkfixtures.sh
set -eu
OTA=${OTA:?set OTA to an unpacked otatools.zip}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$OTA/work-bota
rm -rf "$WORK"
mkdir -p "$WORK"
python3 "$HERE/android_block_ota_inputs.py" "$WORK"
cp "$HERE/android_block_ota_gen.py" "$WORK/gen.py"
git clone -q https://github.com/xpirt/img2sdat "$WORK/img2sdat"
git -C "$WORK/img2sdat" checkout -q 19b4f1c2d330923b0a19453e99d3218d7f9249f1
git clone -q https://github.com/xpirt/sdat2img "$WORK/sdat2img"
git -C "$WORK/sdat2img" checkout -q 0eec6c264645ad610169b3c807175c437e1f3aa4

cat > "$WORK/run.sh" <<'EOS'
#!/bin/sh
set -eu
export PATH=/ota/bin:$PATH LD_LIBRARY_PATH=/ota/lib64 TMPDIR=/ota/work-bota/tmp
cd /ota/work-bota
mkdir -p tmp
apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq python3 xz-utils >/dev/null 2>&1
n=1
for s in old new; do
  mke2fs -q -t ext4 -b 4096 -O ^has_journal,^metadata_csum,^64bit \
    -E root_owner=0:0,hash_seed=11111111-2222-3333-4444-555555555555 \
    -U 11111111-2222-3333-4444-66666666666$n -d ${s}_tree $s.img 128
  e2fsdroid -B $s.map -a / -e $s.img >/dev/null 2>&1
  img2simg $s.img $s.simg
  n=2
done
# Full OTAs, every list version.
for v in 1 2 3 4; do
  python3 img2sdat/img2sdat.py new.simg -o full_v$v -v $v -p system >/dev/null
  python3 sdat2img/sdat2img.py full_v$v/system.transfer.list full_v$v/system.new.dat \
    full_v$v/check.img >/dev/null
  cmp full_v$v/check.img new.img
done
# The order of the commands, and with it of the new data, varies from run to
# run, so every list keeps its own stream.
for v in 1 2 3 4; do
  rm -f full_v$v.new.dat.br
  brotli -q 9 -o full_v$v.new.dat.br full_v$v/system.new.dat
done
rm -f full.new.dat.lzma
xz --format=lzma -9 -c full_v4/system.new.dat > full_v4.new.dat.lzma
# Incrementals.
for v in 1 2; do
  mkdir -p inc_v$v
  python3 gen.py img2sdat $v inc_v$v/system inc >inc_v$v.log 2>&1
done
for v in 3 4; do
  mkdir -p inc_v$v
  python3 gen.py /ota/releasetools $v inc_v$v/system inc >inc_v$v.log 2>&1
done
for v in 1 2 3 4; do
  cut -d' ' -f1 inc_v$v/system.transfer.list | sort | uniq -c | tr '\n' ' '
  echo
  rm -f inc_v$v/system.new.dat.br
  brotli -q 9 -o inc_v$v/system.new.dat.br inc_v$v/system.new.dat
done
chmod -R a+rX .
EOS
chmod +x "$WORK/run.sh"
docker run --rm --platform linux/amd64 -v "$OTA":/ota debian:bookworm-slim /ota/work-bota/run.sh

for v in 1 2 3 4; do
  cp "$WORK/full_v$v/system.transfer.list" "$HERE/android_block_ota_full_v$v.transfer.list"
  cp "$WORK/full_v$v.new.dat.br" "$HERE/android_block_ota_full_v$v.new.dat.br"
  cp "$WORK/inc_v$v/system.transfer.list" "$HERE/android_block_ota_inc_v$v.transfer.list"
  cp "$WORK/inc_v$v/system.new.dat.br" "$HERE/android_block_ota_inc_v$v.new.dat.br"
  cp "$WORK/inc_v$v/system.patch.dat" "$HERE/android_block_ota_inc_v$v.patch.dat"
done
cp "$WORK/full_v4.new.dat.lzma" "$HERE/android_block_ota_full_v4.new.dat.lzma"
for s in old new; do
  zstd -19 -q -f "$WORK/$s.img" -o "$HERE/android_block_ota_$s.img.zst"
done
echo ok

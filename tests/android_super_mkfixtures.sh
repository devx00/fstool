#!/bin/sh
# Regenerates tests/android_super_*.img.
#
# Tools: AOSP otatools.zip, ci.android.com build 17174557, branch
# aosp-android-latest-release, target aosp_cf_x86_64_only_phone-userdebug:
# bin/lpmake, bin/lpunpack, bin/simg2img, lib64/. Run as plain-file
# generators in a `--rm` amd64 container; nothing is mounted.
#
# Usage: OTA=/path/to/otatools sh tests/android_super_mkfixtures.sh
set -eu
OTA=${OTA:?set OTA to an unpacked otatools.zip}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$OTA/work-super
rm -rf "$WORK"
mkdir -p "$WORK"

# Partition payloads: byte i of gen(seed, len) is (x >> 16) & 0xff after
# x = x * 1103515245 + 12345 (mod 2^32), starting from x = seed.
python3 - "$WORK" <<'EOF'
import sys
def gen(seed, n):
    x, out = seed, bytearray()
    for _ in range(n):
        x = (x * 1103515245 + 12345) & 0xffffffff
        out.append((x >> 16) & 0xff)
    return bytes(out)
w = sys.argv[1]
for name, seed, n in [("system", 11, 16384), ("vendor", 12, 8192), ("product", 13, 4096),
                      ("rsystem", 14, 24576), ("rvendor", 15, 12288)]:
    open(f"{w}/{name}", "wb").write(gen(seed, n))
EOF

cat > "$WORK/run.sh" <<'EOF'
#!/bin/sh
set -eu
export PATH=/ota/bin:$PATH LD_LIBRARY_PATH=/ota/lib64
cd /ota/work-super
# 1. Raw image, metadata 1.0, two slots, two groups, one empty partition.
lpmake --device-size 65536 --metadata-size 4096 --metadata-slots 2 --alignment 4096 \
  --group main:40960 --group other:8192 \
  --partition system:readonly:16384:main --image system=system \
  --partition vendor:readonly:12288:main --image vendor=vendor \
  --partition product:none:4096:other --image product=product \
  --partition scratch:none:0:other \
  --output raw.img
# 2. The same layout with three slots, A/B partition names and Virtual A/B
#    (header 1.2), as an Android sparse image.
lpmake --device-size 131072 --metadata-size 8192 --metadata-slots 3 --alignment 4096 \
  --virtual-ab --super-name super \
  --group main_a:65536 --group main_b:65536 \
  --partition system_a:readonly:16384:main_a --image system_a=system \
  --partition vendor_a:none:8192:main_a --image vendor_a=vendor \
  --partition system_b:readonly:0:main_b \
  --sparse --output vab.simg
# 3. Retrofit: the super spans two physical partitions; lpmake writes one
#    sparse image per block device.
mkdir retrofit
lpmake --device system_a:49152:4096:0 --device vendor_a:20480:4096:0 --super-name system_a \
  --metadata-size 4096 --metadata-slots 2 \
  --group main:69632 \
  --partition system_a:readonly:24576:main --image system_a=rsystem \
  --partition vendor_a:readonly:12288:main --image vendor_a=rvendor \
  --sparse --output retrofit
ls -la retrofit
# Reference extraction.
mkdir un_raw un_vab un_retro
lpunpack raw.img un_raw
simg2img vab.simg vab.raw
lpunpack vab.raw un_vab
simg2img retrofit/super_system_a.img rs.raw
simg2img retrofit/super_vendor_a.img rv.raw
lpunpack -i rv.raw rs.raw un_retro
ls -la un_raw un_vab un_retro
EOF
chmod +x "$WORK/run.sh"
docker run --rm --platform linux/amd64 -v "$OTA":/ota amd64/debian:stable-slim /ota/work-super/run.sh

cp "$WORK/raw.img" "$HERE/android_super_raw.img"
cp "$WORK/vab.simg" "$HERE/android_super_vab.simg"
cp "$WORK/retrofit/super_system_a.img" "$HERE/android_super_retrofit_system.simg"
cp "$WORK/retrofit/super_vendor_a.img" "$HERE/android_super_retrofit_vendor.simg"
# lpunpack's output must equal the inputs (the tests check the reader the
# same way). Partitions larger than their image are zero-padded.
cmp "$WORK/un_raw/system.img" "$WORK/system"
cmp -n 8192 "$WORK/un_raw/vendor.img" "$WORK/vendor"
cmp "$WORK/un_raw/product.img" "$WORK/product"
cmp "$WORK/un_vab/system_a.img" "$WORK/system"
cmp "$WORK/un_vab/vendor_a.img" "$WORK/vendor"
cmp "$WORK/un_retro/system_a.img" "$WORK/rsystem"
cmp "$WORK/un_retro/vendor_a.img" "$WORK/rvendor"
echo ok

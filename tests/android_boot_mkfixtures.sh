#!/bin/sh
# Regenerates tests/android_boot_*.img.
#
# Tools (all plain-file generators, run in `--rm` containers, nothing mounted):
# - AOSP otatools.zip, ci.android.com build 17174557, branch
#   aosp-android-latest-release, target aosp_cf_x86_64_only_phone-userdebug:
#   bin/mkbootimg, bin/unpack_bootimg, bin/avbtool (1.4.0), lib64/.
#   Unpack it to $OTA (must be a directory docker can bind-mount).
# - osm0sis/mkbootimg (C, legacy `--dt` support), built from git in
#   debian:trixie-slim, commit recorded in android_boot_legacy.txt by the run.
# - openssl (Debian stable) for the test RSA key used by avbtool.
#
# Usage: OTA=/path/to/otatools sh tests/android_boot_mkfixtures.sh
set -eu
OTA=${OTA:?set OTA to an unpacked otatools.zip}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$OTA/work-boot
rm -rf "$WORK"
mkdir -p "$WORK"

# Section payloads: byte i of gen(seed, len) is (x >> 16) & 0xff after
# x = x * 1103515245 + 12345 (mod 2^32), starting from x = seed. The tests
# regenerate the same bytes instead of committing them.
python3 - "$WORK" <<'EOF'
import sys
def gen(seed, n):
    x, out = seed, bytearray()
    for _ in range(n):
        x = (x * 1103515245 + 12345) & 0xffffffff
        out.append((x >> 16) & 0xff)
    return bytes(out)
w = sys.argv[1]
for name, seed, n in [("kernel", 1, 5000), ("ramdisk", 2, 3001), ("second", 3, 2049),
                      ("recovery_dtbo", 4, 1234), ("dtb", 5, 4097), ("frag_dlkm", 6, 777),
                      ("frag_recovery", 7, 4096), ("vendor_ramdisk", 8, 2500)]:
    open(f"{w}/{name}", "wb").write(gen(seed, n))
# A legacy Qualcomm device-tree table: only the magic matters to the reader.
open(f"{w}/dt", "wb").write(b"QCDT" + gen(9, 3000))
open(f"{w}/bootconfig", "w").write("androidboot.hardware=fstool\nandroidboot.slot_suffix=_a\n")
EOF

cat > "$WORK/run.sh" <<'EOF'
#!/bin/sh
set -eu
export PATH=/ota/bin:$PATH LD_LIBRARY_PATH=/ota/lib64
cd /ota/work-boot
apt-get update -qq >/dev/null && apt-get install -y -qq openssl >/dev/null 2>&1
LONG=$(printf 'console=ttyS0 %0600d' 7)
mkbootimg --header_version 0 --kernel kernel --ramdisk ramdisk --second second \
  --cmdline "$LONG" --base 0x10000000 --kernel_offset 0x8000 --ramdisk_offset 0x1000000 \
  --second_offset 0xf00000 --tags_offset 0x100 --os_version 11.0.0 --os_patch_level 2021-05 \
  --board fstoolv0 --pagesize 2048 -o v0.img
mkbootimg --header_version 1 --kernel kernel --ramdisk ramdisk --recovery_dtbo recovery_dtbo \
  --cmdline "v1 cmdline" --os_version 9.0.0 --os_patch_level 2019-01 --board fstoolv1 \
  --pagesize 4096 -o v1.img
mkbootimg --header_version 2 --kernel kernel --ramdisk ramdisk --second second \
  --recovery_acpio recovery_dtbo --dtb dtb --dtb_offset 0x1f00000 --cmdline "v2 cmdline" \
  --os_version 10.1.2 --os_patch_level 2020-12 --board fstoolv2 --pagesize 8192 -o v2.img
mkbootimg --header_version 3 --kernel kernel --ramdisk ramdisk --cmdline "v3 cmdline" \
  --os_version 12.0.0 --os_patch_level 2022-03 -o v3.img
openssl genrsa -out key.pem 2048 2>/dev/null
# v4 with a boot signature slot (mkbootimg reserves 4096 zero bytes) ...
mkbootimg --header_version 4 --kernel kernel --ramdisk ramdisk --cmdline "v4 cmdline" \
  --os_version 13.0.0 --os_patch_level 2023-06 --gki_signing_algorithm SHA256_RSA2048 \
  --gki_signing_key key.pem -o v4.img
# ... filled the way AOSP certify_bootimg does: a vbmeta blob over the image
# without its signature slot, written into the slot.
cp v4.img v4.tmp
truncate -s 16384 v4.tmp
avbtool add_hash_footer --image v4.tmp --partition_name boot --partition_size 131072 \
  --salt a1b2c3d4 --algorithm SHA256_RSA2048 --key key.pem --do_not_append_vbmeta_image \
  --output_vbmeta_image v4.sig --prop gki:certified --rollback_index 7
dd if=v4.sig of=v4.img bs=4096 seek=4 conv=notrunc 2>/dev/null
mkbootimg --header_version 4 --ramdisk ramdisk -o init_boot.img
mkbootimg --header_version 3 --vendor_boot vendor_v3.img --vendor_ramdisk vendor_ramdisk \
  --dtb dtb --vendor_cmdline "vendor v3 cmdline" --base 0x20000000 --board vendorv3 \
  --pagesize 4096
mkbootimg --header_version 4 --vendor_boot vendor_v4.img --vendor_ramdisk vendor_ramdisk \
  --ramdisk_type DLKM --ramdisk_name dlkm --board_id0 0x11 --board_id15 0xff \
  --vendor_ramdisk_fragment frag_dlkm \
  --ramdisk_type RECOVERY --ramdisk_name recovery --vendor_ramdisk_fragment frag_recovery \
  --dtb dtb --vendor_cmdline "vendor v4 cmdline" --vendor_bootconfig bootconfig \
  --board vendorv4 --pagesize 2048
# AVB: a signed hash footer on a 88 KiB partition, and an unsigned footer.
cp v3.img v3_avb.img
avbtool add_hash_footer --image v3_avb.img --partition_name boot --partition_size 90112 \
  --salt 00112233 --algorithm SHA256_RSA2048 --key key.pem --prop com.android.build.boot.os_version:12
cp init_boot.img init_boot_avb.img
avbtool add_hash_footer --image init_boot_avb.img --partition_name init_boot \
  --partition_size 81920 --salt cafe
# A bare vbmeta blob appended after the image, no footer.
avbtool make_vbmeta_image --output bare.vbmeta --algorithm SHA256_RSA2048 --key key.pem \
  --rollback_index 3 --padding_size 4096
cat v3.img bare.vbmeta > v3_vbmeta.img
# Reference extraction for cross-checking.
for i in v0 v1 v2 v3 v4 init_boot vendor_v3 vendor_v4; do
  unpack_bootimg --boot_img $i.img --out unpack_$i > unpack_$i.txt
done
rm -f key.pem
EOF
chmod +x "$WORK/run.sh"
docker run --rm --platform linux/amd64 -v "$OTA":/ota amd64/debian:stable-slim /ota/work-boot/run.sh

# Legacy device-tree image (pre-versioning header, dt size at offset 40).
cat > "$WORK/legacy.sh" <<'EOF'
#!/bin/sh
set -eu
apt-get update -qq >/dev/null && apt-get install -y -qq git gcc make libc6-dev >/dev/null 2>&1
git clone -q https://github.com/osm0sis/mkbootimg /tmp/mk
cd /tmp/mk && git rev-parse HEAD > /w/legacy_commit.txt
# Current gcc trips -Werror in the bundled libmincrypt.
sed -i "s/-Werror//" Makefile libmincrypt/Makefile
make -s mkbootimg >/dev/null 2>&1
cd /w
/tmp/mk/mkbootimg --kernel kernel --ramdisk ramdisk --second second --dt dt \
  --cmdline "legacy dt cmdline" --board legacydt --base 0x80000000 --pagesize 2048 \
  --os_version 6.0.1 --os_patch_level 2016-08 -o legacy_dt.img
EOF
chmod +x "$WORK/legacy.sh"
docker run --rm -v "$WORK":/w debian:trixie-slim /w/legacy.sh

for i in v0 v1 v2 v3 v4 init_boot vendor_v3 vendor_v4 v3_avb init_boot_avb v3_vbmeta legacy_dt; do
  cp "$WORK/$i.img" "$HERE/android_boot_$i.img"
done
cp "$WORK/legacy_commit.txt" "$HERE/android_boot_legacy.txt"
# Compare unpack_bootimg's extraction with the inputs (the tests do the same
# against the reader).
for i in v0 v1 v2 v3 v4; do cmp "$WORK/unpack_$i/kernel" "$WORK/kernel"; done
cmp "$WORK/unpack_vendor_v4/vendor_ramdisk01" "$WORK/frag_dlkm"
echo ok

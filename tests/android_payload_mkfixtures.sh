#!/bin/sh
# Regenerates tests/android_payload_*.{bin,zst,patch,br,sig}.
#
# Tools (plain-file generators in a `--rm` amd64 container, nothing mounted):
# AOSP otatools.zip, ci.android.com build 17174557, branch
# aosp-android-latest-release, target aosp_cf_x86_64_only_phone-userdebug:
# bin/delta_generator, bin/mke2fs (`-d`, userspace population), bin/avbtool
# 1.4.0 with bin/fec, bin/zucchini, bin/brotli, lib64/; openssl (Debian
# stable) for the signing key; host python3 and zstd for inputs/compression.
#
# Usage: OTA=/path/to/otatools sh tests/android_payload_mkfixtures.sh
set -eu
OTA=${OTA:?set OTA to an unpacked otatools.zip}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$OTA/work-payload
rm -rf "$WORK"
mkdir -p "$WORK"
python3 "$HERE/android_payload_inputs.py" "$WORK"

cat > "$WORK/run.sh" <<'EOS'
#!/bin/sh
set -eu
export PATH=/ota/bin:$PATH LD_LIBRARY_PATH=/ota/lib64
cd /ota/work-payload
apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq openssl >/dev/null 2>&1
# Full payloads: REPLACE, REPLACE_BZ, REPLACE_XZ; and REPLACE_ZSTD.
delta_generator --out_file=full.bin --partition_names=boot:vendor \
  --new_partitions=full/boot.img:full/vendor.img --chunk_size=8192 >full.log 2>&1
delta_generator --out_file=full_zstd.bin --partition_names=boot:vendor \
  --new_partitions=full/boot.img:full/vendor.img --chunk_size=16384 \
  --enable_replace_zstd >full_zstd.log 2>&1
# Two ext4 images for the deltas.
n=1
for s in old new; do
  mke2fs -q -t ext4 -b 4096 -O ^has_journal,^metadata_csum,^64bit \
    -E root_owner=0:0,hash_seed=11111111-2222-3333-4444-555555555555 \
    -U 11111111-2222-3333-4444-55555555555$n -d ${s}_tree $s.img 128
  n=2
done
# Minor version 3: SOURCE_COPY, SOURCE_BSDIFF (BSDIFF40), REPLACE_BZ.
delta_generator --out_file=delta_m3.bin --partition_names=system \
  --old_partitions=old.img --new_partitions=new.img --minor_version=3 >delta_m3.log 2>&1
# Minor version 9: SOURCE_COPY, ZERO, BROTLI_BSDIFF (BSDF2), PUFFDIFF, REPLACE_BZ.
delta_generator --out_file=delta_m9.bin --partition_names=system \
  --old_partitions=old.img --new_partitions=new.img --minor_version=9 >delta_m9.log 2>&1
# Verity: hash tree and FEC are left to the updater (hash_tree_* / fec_*).
for s in old new; do
  avbtool add_hashtree_footer --image verity_$s.img --partition_size 1441792 \
    --partition_name odm --hash_algorithm sha256 --salt 0123456789abcdef --fec_num_roots 2
done
delta_generator --out_file=delta_verity_unsigned.bin --partition_names=odm \
  --old_partitions=verity_old.img --new_partitions=verity_new.img --minor_version=9 \
  >delta_verity.log 2>&1
# Sign it the way brillo_update_payload does.
openssl genrsa -out key.pem 2048 2>/dev/null
delta_generator --in_file=delta_verity_unsigned.bin --signature_size=256 \
  --out_hash_file=payload.hash --out_metadata_hash_file=meta.hash >/dev/null 2>&1
openssl pkeyutl -sign -inkey key.pem -pkeyopt digest:sha256 -in payload.hash -out payload.sig
openssl pkeyutl -sign -inkey key.pem -pkeyopt digest:sha256 -in meta.hash -out meta.sig
delta_generator --in_file=delta_verity_unsigned.bin --out_file=delta_verity.bin \
  --signature_size=256 --payload_signature_file=payload.sig \
  --metadata_signature_file=meta.sig >/dev/null 2>&1
rm -f key.pem
# A raw (no executable elements) zucchini patch, brotli-compressed as puffin
# embeds it; the test wraps it in a ZUCCHINI operation.
zucchini -gen zucc_old.bin zucc_new.bin zucc.patch -raw >/dev/null 2>&1
rm -f zucc.patch.br
brotli -q 9 -o zucc.patch.br zucc.patch
chmod 644 zucc.patch zucc.patch.br
grep -hE '^ *[0-9.]+% ' full.log full_zstd.log delta_m3.log delta_m9.log delta_verity.log \
  | awk '{print $3}' | sort | uniq -c
EOS
chmod +x "$WORK/run.sh"
docker run --rm --platform linux/amd64 -v "$OTA":/ota amd64/debian:stable-slim /ota/work-payload/run.sh

for f in full full_zstd delta_m3 delta_m9 delta_verity; do
  cp "$WORK/$f.bin" "$HERE/android_payload_$f.bin"
done
for f in old new verity_old verity_new; do
  zstd -19 -q -f "$WORK/$f.img" -o "$HERE/android_payload_$f.img.zst"
done
cp "$WORK/payload.sig" "$HERE/android_payload_payload.sig"
cp "$WORK/meta.sig" "$HERE/android_payload_meta.sig"
cp "$WORK/zucc.patch.br" "$HERE/android_payload_zucchini_raw.patch.br"
echo ok

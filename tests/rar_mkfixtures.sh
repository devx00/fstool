#!/usr/bin/env bash
# Regenerates the RAR fixtures (tests/rar_*) used by tests/rar.rs.
#
# The inputs are produced by the test file itself (`dump_inputs`), so the
# tests can compare every member byte for byte without committing them.
# Every archive is written by a RARLAB tool:
#
#   RAR 7.20  macOS arm64    https://www.rarlab.com/rar/rarmacos-arm-720.tar.gz   (RAR 5 format)
#   RAR 6.24  macOS arm64    https://www.rarlab.com/rar/rarmacos-arm-624.tar.gz   (`-ma4`: RAR 4 format)
#   RAR 5.30  Linux i386     https://www.rarlab.com/rar/rarlinux-5.3.0.tar.gz     (last line that emits the RAR 5 ARM filter)
#   RAR 4.20  Linux i386     https://www.rarlab.com/rar/rarlinux-4.2.0.tar.gz     (Itanium filter, small PPMd arena)
#   RAR 3.93  Linux i386     https://www.rarlab.com/rar/rarlinux-3.9.3.tar.gz     (a RAR 3.x era encoder)
#   RAR 2.50  DOS            https://www.rarlab.com/rar/rar250.exe                (RAR 2.0 method, multimedia mode, RAR 2.0 cipher)
#   RAR 1.55  DOS            https://www.infania.net/misc1/shareware/Simtel-MSDOS-Jun1996-CD2/DISC2/ARCERS/RAR155.EXE
#                                                                                 (RAR 1.5 method and cipher)
#
# The macOS builds run on the host as plain-file tools (on Linux, point RAR7
# and RAR6 at the matching rarlinux builds instead). The i386 Linux builds
# run under qemu-user and the DOS builds under dosbox, both inside one
# `--rm` debian:trixie-slim container; nothing is mounted or attached.
#
# Usage:  RAR_WORK=/big/scratch/dir tests/rar_mkfixtures.sh
# (cargo is run with the caller's environment to dump the inputs.)
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
WORK=${RAR_WORK:?set RAR_WORK to a scratch directory}
# Bind-mounted into the container, so it must be a path docker can share.
SHARE=${RAR_SHARE:-$REPO/target/rar-fixtures}
PW=secret
LONGPW=a-password-of-sixty-characters-to-cross-the-sha1-block-size-x
export TZ=UTC
# Everything below removes and recreates directories under these two.
case "$WORK$SHARE" in /*) ;; *) echo "RAR_WORK must be absolute" >&2; exit 1 ;; esac
case "$SHARE" in /*) ;; *) echo "RAR_SHARE must be absolute" >&2; exit 1 ;; esac

mkdir -p "$WORK/dl" "$WORK/out"
rm -rf "$WORK/in" "$WORK/tree" "$WORK/out"/* "$SHARE"
mkdir -p "$WORK/in" "$SHARE"

fetch() { [ -s "$WORK/dl/$(basename "$1")" ] || curl -sSL -o "$WORK/dl/$(basename "$1")" "$1"; }
for u in rarmacos-arm-720.tar.gz rarmacos-arm-624.tar.gz rarlinux-5.3.0.tar.gz \
         rarlinux-4.2.0.tar.gz rarlinux-3.9.3.tar.gz rar250.exe; do
    fetch "https://www.rarlab.com/rar/$u"
done
fetch "https://www.infania.net/misc1/shareware/Simtel-MSDOS-Jun1996-CD2/DISC2/ARCERS/RAR155.EXE"
for t in rarmacos-arm-720 rarmacos-arm-624 rarlinux-5.3.0 rarlinux-4.2.0 rarlinux-3.9.3; do
    mkdir -p "$WORK/dl/$t" && tar xzf "$WORK/dl/$t.tar.gz" -C "$WORK/dl/$t"
done
RAR7=${RAR7:-$WORK/dl/rarmacos-arm-720/rar/rar}
RAR6=${RAR6:-$WORK/dl/rarmacos-arm-624/rar/rar}
UNRAR=${UNRAR:-$WORK/dl/rarmacos-arm-720/rar/unrar}

# ── inputs ────────────────────────────────────────────────────────────────
(cd "$REPO" && RAR_INPUT_DIR="$WORK/in" cargo test --no-default-features \
    --features rar,ramfs --test rar -- --ignored dump_inputs >/dev/null)
find "$WORK/in" -exec touch -t 202103040506.08 {} +

BASIC="text.txt x86.bin random.bin empty"
MIXED="text.txt x86.bin random.bin audio.wav image.bmp dir"
OUT=$WORK/out

# ── RAR 5 format (RAR 7.20) ───────────────────────────────────────────────
cd "$WORK/in"
for m in 0 1 2 3 4 5; do "$RAR7" a -idq -m$m "$OUT/v5_m$m.rar" $BASIC; done
"$RAR7" a -idq -m5 -s "$OUT/v5_solid.rar" text.txt x86.bin audio.wav image.bmp dir
"$RAR7" a -idq -m5 "$OUT/v5_filters.rar" code.bin audio.wav image.bmp
"$RAR7" a -idq -m5 -mce+ "$OUT/v5_e8.rar" code.bin
"$RAR7" a -idq -m3 "$OUT/v5_names.rar" long-name-*.txt ünï-*.txt
"$RAR7" a -idq -m3 -p$PW "$OUT/v5_pass.rar" $BASIC
"$RAR7" a -idq -m0 -p$PW "$OUT/v5_pass_m0.rar" text.txt random.bin
"$RAR7" a -idq -m5 -s -p$PW "$OUT/v5_pass_solid.rar" text.txt x86.bin dir
"$RAR7" a -idq -m3 -hp$PW "$OUT/v5_hp.rar" $BASIC
"$RAR7" a -idq -m3 -htb "$OUT/v5_blake.rar" $BASIC
"$RAR7" a -idq -m3 -htb -p$PW "$OUT/v5_blake_pass.rar" text.txt x86.bin
"$RAR7" a -idq -m3 -v8k "$OUT/v5_vol.rar" $MIXED
"$RAR7" a -idq -m0 -v8k "$OUT/v5_vol_m0.rar" text.txt random.bin x86.bin
"$RAR7" a -idq -m5 -s -v8k -p$PW "$OUT/v5_vol_ps.rar" $MIXED
"$RAR7" a -idq -m3 -v8k -hp$PW "$OUT/v5_vol_hp.rar" text.txt x86.bin random.bin image.bmp

# ── RAR 4 format (RAR 6.24 -ma4) ──────────────────────────────────────────
for m in 0 1 2 3 4 5; do "$RAR6" a -idq -ma4 -m$m "$OUT/v4_m$m.rar" $BASIC; done
"$RAR6" a -idq -ma4 -m5 -s "$OUT/v4_solid.rar" text.txt x86.bin audio.wav image.bmp dir
"$RAR6" a -idq -ma4 -m5 -mct+ "$OUT/v4_ppmd.rar" text.txt dir
"$RAR6" a -idq -ma4 -m5 -s -mct+ "$OUT/v4_ppmd_solid.rar" text.txt dir audio.wav
"$RAR6" a -idq -ma4 -m5 "$OUT/v4_filters.rar" code.bin audio.wav image.bmp
"$RAR6" a -idq -ma4 -m5 -mce+ "$OUT/v4_e8.rar" code.bin
"$RAR6" a -idq -ma4 -m5 -mcd+ "$OUT/v4_delta.rar" audio.wav image.bmp
"$RAR6" a -idq -ma4 -m5 -mcc+ "$OUT/v4_rgb.rar" image.bmp
"$RAR6" a -idq -ma4 -m3 "$OUT/v4_names.rar" long-name-*.txt ünï-*.txt
"$RAR6" a -idq -ma4 -m3 -p$PW "$OUT/v4_pass.rar" $BASIC
"$RAR6" a -idq -ma4 -m0 -p$PW "$OUT/v4_pass_m0.rar" text.txt random.bin
"$RAR6" a -idq -ma4 -m5 -s -p$PW "$OUT/v4_pass_solid.rar" text.txt x86.bin dir
"$RAR6" a -idq -ma4 -m3 -p$LONGPW "$OUT/v4_pass_long.rar" text.txt x86.bin
"$RAR6" a -idq -ma4 -m3 -hp$PW "$OUT/v4_hp.rar" $BASIC
"$RAR6" a -idq -ma4 -m3 -v8k "$OUT/v4_vol.rar" $MIXED
"$RAR6" a -idq -ma4 -m3 -v8k -vn "$OUT/v4_old.rar" $MIXED
"$RAR6" a -idq -ma4 -m5 -s -v8k -p$PW "$OUT/v4_vol_ps.rar" $MIXED
"$RAR6" a -idq -ma4 -m3 -v8k -hp$PW "$OUT/v4_vol_hp.rar" text.txt x86.bin random.bin image.bmp
"$RAR6" a -idq -ma4 -m0 -v8k -p$PW "$OUT/v4_vol_m0p.rar" text.txt random.bin x86.bin

# ── links, modes, owners, times ───────────────────────────────────────────
mkdir -p "$WORK/tree/dir/sub"
cd "$WORK/tree"
cp "$WORK/in/text.txt" text.txt
cp "$WORK/in/text.txt" copy-of-text.txt
cp "$WORK/in/dir/second.txt" dir/second.txt
cp "$WORK/in/dir/sub/deep.txt" dir/sub/deep.txt
ln -s text.txt link-to-text
ln -s dir/sub link-to-dir
ln -s ../nowhere/missing dangling
ln text.txt hard-to-text
chmod 600 dir/second.txt
chmod 755 dir/sub/deep.txt
find . -exec touch -h -t 202103040506.08 {} +
touch -t 202001020304.05 text.txt dir
"$RAR7" a -idq -m3 -r -ol -oh -oi:1000 -ow -tsm -tsc -tsa "$OUT/v5_links.rar" .
"$RAR6" a -idq -ma4 -m3 -r -ol -ow -tsm -tsc -tsa "$OUT/v4_links.rar" .

# ── tools that need an emulator ───────────────────────────────────────────
mkdir -p "$SHARE/in" "$SHARE/o" "$SHARE/dos/IN/DIR/SUB" "$SHARE/dos/O" "$SHARE/x"
cp -Rp "$WORK/in/." "$SHARE/in/"
cp "$WORK/dl/rarlinux-5.3.0/rar/rar_static" "$SHARE/rar530"
cp "$WORK/dl/rarlinux-4.2.0/rar/rar_static" "$SHARE/rar420"
cp "$WORK/dl/rarlinux-3.9.3/rar/rar_static" "$SHARE/rar393"
# The DOS distributions are RAR self-extracting archives.
"$UNRAR" e -idq -o+ "$WORK/dl/RAR155.EXE" RAR.EXE "$SHARE/x/" && mv "$SHARE/x/RAR.EXE" "$SHARE/dos/RAR155.EXE"
"$UNRAR" e -idq -o+ "$WORK/dl/rar250.exe" RAR.EXE "$SHARE/x/" && mv "$SHARE/x/RAR.EXE" "$SHARE/dos/RAR250.EXE"
(cd "$WORK/in" &&
    cp -p text.txt "$SHARE/dos/IN/TEXT.TXT" && cp -p x86.bin "$SHARE/dos/IN/X86.BIN" &&
    cp -p random.bin "$SHARE/dos/IN/RANDOM.BIN" && cp -p empty "$SHARE/dos/IN/EMPTY" &&
    cp -p audio.wav "$SHARE/dos/IN/AUDIO.WAV" && cp -p image.bmp "$SHARE/dos/IN/IMAGE.BMP" &&
    cp -p dir/second.txt "$SHARE/dos/IN/DIR/SECOND.TXT" &&
    cp -p dir/sub/deep.txt "$SHARE/dos/IN/DIR/SUB/DEEP.TXT")

DOS_BASIC="TEXT.TXT X86.BIN RANDOM.BIN EMPTY"
DOS_MIXED="TEXT.TXT X86.BIN AUDIO.WAV IMAGE.BMP DIR"
{
    printf 'c:\r\ncd \\IN\r\n'
    for v in 15:RAR155 20:RAR250; do
        n=${v%%:*} exe=${v##*:}
        for m in 0 1 3 5; do
            printf '..\\%s.EXE a -m%s ..\\O\\R%sM%s.RAR %s >> ..\\O\\LOG.TXT\r\n' "$exe" "$m" "$n" "$m" "$DOS_BASIC"
        done
        printf '..\\%s.EXE a -m5 -s -r ..\\O\\R%sSOL.RAR %s >> ..\\O\\LOG.TXT\r\n' "$exe" "$n" "$DOS_MIXED"
        printf '..\\%s.EXE a -m5 -p%s ..\\O\\R%sP.RAR TEXT.TXT X86.BIN RANDOM.BIN >> ..\\O\\LOG.TXT\r\n' "$exe" "$PW" "$n"
        printf '..\\%s.EXE a -m0 -p%s ..\\O\\R%sP0.RAR TEXT.TXT RANDOM.BIN >> ..\\O\\LOG.TXT\r\n' "$exe" "$PW" "$n"
        printf '..\\%s.EXE a -m5 -s -p%s ..\\O\\R%sPS.RAR TEXT.TXT X86.BIN AUDIO.WAV >> ..\\O\\LOG.TXT\r\n' "$exe" "$PW" "$n"
        printf '..\\%s.EXE a -m3 -v8 -y -r ..\\O\\R%sV.RAR %s >> ..\\O\\LOG.TXT\r\n' "$exe" "$n" "$DOS_MIXED"
    done
    printf '..\\RAR250.EXE a -m5 -mmf ..\\O\\R20MM.RAR AUDIO.WAV IMAGE.BMP TEXT.TXT >> ..\\O\\LOG.TXT\r\n'
    printf '..\\RAR250.EXE a -m5 -mmf -s ..\\O\\R20MMS.RAR AUDIO.WAV IMAGE.BMP TEXT.TXT X86.BIN >> ..\\O\\LOG.TXT\r\n'
    printf 'exit\r\n'
} > "$SHARE/dos/MK.BAT"

cat > "$SHARE/run.sh" <<'EOF'
set -eu
export DEBIAN_FRONTEND=noninteractive TZ=UTC
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends qemu-user dosbox >/dev/null
cd /work/in
qemu-i386 /work/rar530 a -idq -ma5 -m5 /work/o/v5_arm.rar arm.bin
qemu-i386 /work/rar420 a -idq -m5 -mci+ /work/o/v4_itanium.rar itanium.bin
qemu-i386 /work/rar420 a -idq -m5 -mc32:1t+ /work/o/v4_ppmd_arena.rar big.bin
qemu-i386 /work/rar393 a -idq -m3 /work/o/v4_r393.rar text.txt x86.bin random.bin empty
qemu-i386 /work/rar393 a -idq -m5 -mct+ /work/o/v4_r393_ppmd.rar text.txt dir
cd /work/dos
SDL_VIDEODRIVER=dummy SDL_AUDIODRIVER=dummy HOME=/tmp timeout 1200 \
    dosbox -c "mount c /work/dos" -c "c:\\MK.BAT" -c "exit" >/dev/null 2>&1
chmod -R a+rwX /work/o /work/dos/O
EOF
docker run --rm -v "$SHARE":/work debian:trixie-slim sh /work/run.sh
cp "$SHARE/o"/*.rar "$OUT/"
for f in "$SHARE/dos/O"/R*.R*; do
    n=$(basename "$f" | tr 'A-Z' 'a-z')
    cp "$f" "$OUT/$n"
done

# ── install ───────────────────────────────────────────────────────────────
rm -f "$REPO"/tests/rar_*.rar "$REPO"/tests/rar_*.r0?
for f in "$OUT"/*; do cp "$f" "$REPO/tests/rar_$(basename "$f")"; done
rm -rf "$SHARE"
ls -l "$REPO"/tests/rar_* | awk '{ total += $5 } END { print NR " files, " total " bytes" }'

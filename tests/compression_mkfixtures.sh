#!/bin/sh
# Regenerates the tests/compression_* fixtures for tests/compression_wrappers.rs.
#
# Only userspace compressors writing ordinary files; nothing is attached or
# mounted. Run from the repository root on a host with the tools on PATH.
# Versions used for the committed fixtures (macOS arm64, Homebrew):
#   gzip 1.14, xz 5.8.4, bzip2 1.0.8, zstd 1.5.7, lz4 1.10.0, brotli 1.2.1,
#   lzip 1.25, compress (macOS /usr/bin/compress, ncompress-compatible LZW).
#
# Sources (already in tests/): erofs_plain.img (4096 bytes, "small") and
# minix_v3_4k.img (196608 bytes, "big": spans several 64 KiB decoder windows).
set -eu
cd "$(dirname "$0")" || exit 1

S=erofs_plain.img
B=minix_v3_4k.img
P=compression
# Two halves of the small image: concatenated members must decode to S.
A1=$(mktemp) && A2=$(mktemp)
trap 'rm -f "$A1" "$A2"' EXIT
head -c 1500 "$S" >"$A1"
tail -c +1501 "$S" >"$A2"

# --- gzip: plain; big; two members (the first with FNAME, the second
# without name/timestamp); a member followed by zero padding.
gzip -9 -n -c "$S" >${P}_small.gz
gzip -9 -n -c "$B" >${P}_big.gz
{ cp "$A1" part1.bin && gzip -9 -N -c part1.bin && rm -f part1.bin && gzip -1 -n -c "$A2"; } >${P}_multi.gz
{ gzip -9 -n -c "$S" && head -c 512 /dev/zero; } >${P}_padded.gz

# --- xz: plain (CRC64); big with a 64 KiB block size (many blocks) and
# SHA-256 check; two streams with stream padding between and after, the
# second using the ARM64 BCJ filter + CRC32.
xz -9 -c "$S" >${P}_small.xz
xz -6 --check=sha256 --block-size=65536 -c "$B" >${P}_big.xz
{ xz -c "$A1" && head -c 8 /dev/zero &&
  xz --check=crc32 --arm64 --lzma2=preset=6 -c "$A2" && head -c 4 /dev/zero; } >${P}_multi.xz

# --- bzip2: plain; big at block size 1 (several blocks); two streams.
bzip2 -9 -c "$S" >${P}_small.bz2
bzip2 -1 -c "$B" >${P}_big.bz2
{ bzip2 -c "$A1" && bzip2 -c "$A2"; } >${P}_multi.bz2

# --- zstd: plain; big with checksum; a skippable frame, a frame, another
# skippable frame, a frame.
zstd -19 -q -c "$S" >${P}_small.zst
zstd -3 -q --check -c "$B" >${P}_big.zst
{ printf '\120\052\115\030\005\000\000\000hello' && zstd -q -c "$A1" &&
  printf '\137\052\115\030\000\000\000\000' && zstd -q --no-check -c "$A2"; } >${P}_multi.zst

# --- LZ4: frame (content checksum); big frame with linked 64 KiB blocks,
# block checksums and content size; frame + skippable + frame; legacy
# (`-l`); big legacy; two legacy streams; legacy + frame + legacy mixed; a
# skippable frame leading a frame.
lz4 -9 -q -c "$S" >${P}_small.lz4
lz4 -9 -q -B4 -BD -BX --content-size -c "$B" >${P}_big.lz4
{ lz4 -q -c "$A1" && printf '\121\052\115\030\003\000\000\000abc' &&
  lz4 -q --no-frame-crc -c "$A2"; } >${P}_multi.lz4
lz4 -l -q -c "$S" >${P}_legacy.lz4
lz4 -l -9 -q -c "$B" >${P}_big_legacy.lz4
{ lz4 -l -q -c "$A1" && lz4 -l -q -c "$A2"; } >${P}_multi_legacy.lz4
{ head -c 700 "$S" | lz4 -l -q -c && head -c 1500 "$S" | tail -c 800 | lz4 -q -c &&
  lz4 -l -q -c "$A2"; } >${P}_mixed.lz4
{ printf '\125\052\115\030\002\000\000\000zz' && lz4 -q -c "$S"; } >${P}_skip_first.lz4

# --- LZMA alone: xz writes the unknown-size header with an end marker.
xz --format=lzma -9 -c "$S" >${P}_small.lzma
xz --format=lzma -6 -c "$B" >${P}_big.lzma
# Known uncompressed size: patch the header's size field (bytes 5..13) of
# the same stream; the end marker stays, which a decoder must accept.
{ head -c 5 ${P}_small.lzma && printf '\000\020\000\000\000\000\000\000' &&
  tail -c +14 ${P}_small.lzma; } >${P}_sized.lzma

# --- compress: default (16 bits, block mode); 12 bits; big; 9 bits.
compress -c <"$S" >${P}_small.Z
compress -b 12 -c <"$S" >${P}_b12.Z
compress -c <"$B" >${P}_big.Z
compress -b 9 -c <"$A1" >${P}_b9.Z

# --- brotli: no magic, opened by the `.br` name or an explicit choice.
brotli -q 11 -c "$S" >${P}_small.br
brotli -q 5 -w 16 -c "$B" >${P}_big.br

# --- lzip: one member; big with a 64 KiB dictionary; two small members; the
# big image as two members (4 KiB and 32 MiB dictionaries); a member
# followed by trailing data.
lzip -9 -c "$S" >${P}_small.lz
lzip -s 64KiB -c "$B" >${P}_big.lz
{ lzip -c "$A1" && lzip -0 -c "$A2"; } >${P}_multi.lz
{ head -c 100000 "$B" | lzip -s 4KiB -c && tail -c +100001 "$B" | lzip -9 -c; } >${P}_members.lz
{ lzip -c "$S" && printf 'trailing data'; } >${P}_trailing.lz
# Version 0 (lzip < 1.4, no tool writes it any more): the same member
# with the version byte cleared and the 8-byte member-size field cut off
# the trailer. Hand-derived from the v1 fixture.
{ printf 'LZIP\000' && tail -c +6 ${P}_small.lz | head -c $(($(wc -c <${P}_small.lz) - 13)); } >${P}_v0.lz

# --- a decompression bomb: 64 MiB of zeros in a few KiB.
head -c 67108864 /dev/zero | zstd -19 -q -c >${P}_bomb.zst

ls -l ${P}_*

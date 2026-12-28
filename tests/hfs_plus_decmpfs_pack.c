/* Builds the on-disk pieces of one HFSCompression (decmpfs) file for the
 * fixture of tests/hfs_plus_decmpfs.rs: the `com.apple.decmpfs` extended
 * attribute and, for the resource-fork types, the resource fork.
 *
 * The compressed payloads come from the open-source LZFSE reference
 * implementation (https://github.com/lzfse/lzfse): `lzfse_encode_buffer`
 * for LZFSE and its `lzvn_encode_buffer` for raw LZVN streams. The
 * framing follows what macOS stores:
 *
 *   xattr:  "fpmc", u32 LE type, u64 LE uncompressed size, inline payload
 *   type 7  (LZVN inline):  raw LZVN stream, or 0x06 + the bytes as they
 *                           are when the stream would not be shorter
 *   type 11 (LZFSE inline): LZFSE stream (which stores bytes that do not
 *                           compress in a `bvx-` block)
 *   type 8 / 12 (resource fork): N + 1 u32 LE fork offsets, then N chunks
 *                           of up to 64 KiB of file data each, every one
 *                           encoded like an inline payload
 *
 * usage: pack lzvn|lzfse inline|rsrc|bare SRC XATTR_OUT RSRC_OUT
 *   `bare` writes the 16-byte header alone.
 *
 * Built by tests/hfs_plus_decmpfs_build.sh. Not part of the crate.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lzfse.h"
#include "lzvn_encode_base.h"

#define CHUNK 65536u
#define MAX_INLINE_XATTR 3802u

static void le32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8), p[2] = (uint8_t)(v >> 16), p[3] = (uint8_t)(v >> 24);
}

static void die(const char *what) {
  fprintf(stderr, "pack: %s\n", what);
  exit(1);
}

/* Encode `n` bytes at `src` into `dst` (room for n + 16); returns the
 * payload length. */
static size_t encode(int lzfse, uint8_t *dst, const uint8_t *src, size_t n) {
  if (lzfse) {
    /* With room for the input plus a `bvx-` header and the `bvx$`
     * marker, the encoder itself falls back to a stored block. */
    size_t z = lzfse_encode_buffer(dst, n + 12, src, n, NULL);
    if (z == 0) die("lzfse_encode_buffer failed");
    return z;
  }
  void *work = malloc(lzvn_encode_scratch_size());
  if (!work) die("out of memory");
  /* Only a stream shorter than the stored form (marker + data) is kept. */
  size_t z = n ? lzvn_encode_buffer(dst, n, src, n, work) : 0;
  free(work);
  if (z == 0) {
    dst[0] = 0x06;
    memcpy(dst + 1, src, n);
    z = n + 1;
  }
  return z;
}

static void put(const char *path, const uint8_t *p, size_t n) {
  FILE *f = fopen(path, "wb");
  if (!f || fwrite(p, 1, n, f) != n || fclose(f)) die("cannot write output");
}

int main(int argc, char **argv) {
  if (argc != 6) die("usage: pack lzvn|lzfse inline|rsrc|bare SRC XATTR_OUT RSRC_OUT");
  int lzfse = !strcmp(argv[1], "lzfse");
  int rsrc = !strcmp(argv[2], "rsrc");
  int bare = !strcmp(argv[2], "bare");

  FILE *f = fopen(argv[3], "rb");
  if (!f) die("cannot open source");
  fseek(f, 0, SEEK_END);
  size_t n = (size_t)ftell(f);
  rewind(f);
  uint8_t *src = malloc(n + 1);
  if (!src || fread(src, 1, n, f) != n) die("cannot read source");
  fclose(f);

  uint32_t type = lzfse ? (rsrc ? 12 : 11) : (rsrc ? 8 : 7);
  uint8_t *xattr = malloc(16 + n + 32);
  memcpy(xattr, "fpmc", 4);
  le32(xattr + 4, type);
  le32(xattr + 8, (uint32_t)n);
  le32(xattr + 12, 0);
  size_t xlen = 16;

  size_t chunks = (n + CHUNK - 1) / CHUNK;
  uint8_t *fork = malloc(4 * (chunks + 1) + n + 32 * (chunks + 1));
  size_t flen = 0;
  if (rsrc) {
    flen = 4 * (chunks + 1);
    le32(fork, (uint32_t)flen);
    for (size_t i = 0; i < chunks; i++) {
      size_t off = i * CHUNK, len = n - off < CHUNK ? n - off : CHUNK;
      size_t z = encode(lzfse, fork + flen, src + off, len);
      fprintf(stderr, "  chunk %zu: %zu -> %zu (first bytes %02x %02x %02x %02x)\n", i, len, z,
              fork[flen], fork[flen + 1], fork[flen + 2], fork[flen + 3]);
      flen += z;
      le32(fork + 4 * (i + 1), (uint32_t)flen);
    }
  } else if (!bare) {
    xlen += encode(lzfse, xattr + 16, src, n);
    fprintf(stderr, "  inline: %zu -> %zu (first byte %02x)\n", n, xlen - 16, xattr[16]);
    if (xlen > MAX_INLINE_XATTR) die("inline payload too large for an attribute record");
  }
  put(argv[4], xattr, xlen);
  put(argv[5], fork, flen);
  return 0;
}

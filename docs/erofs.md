# Reading EROFS

The `erofs` feature enables a native, read-only EROFS reader: flat,
chunk-based and compressed files, multi-device images, metabox and packed
inodes, extended attributes. It is included in the `filesystems` feature
group. No mount, privileges or external utilities are required to read an
image.

```sh
fstool info tests/erofs_plain.img
fstool ls tests/erofs_plain.img /
fstool cat tests/erofs_plain.img /conf/message
```

The same reader is available through `inspect::open`, `AnyFs::open` and
`fs::erofs::Erofs::open`. Pass a block device starting at the volume.
When reading a partition, slice the device first.

```rust
use fstool::{block::MemoryBackend, inspect};
use std::{io::Read, path::Path};

let bytes = std::fs::read("tests/erofs_plain.img")?;
let mut dev = MemoryBackend::from_bytes(bytes);
let mut fs = inspect::open(&mut dev)?;
let mut file = fs.open_file_ro(&mut dev, Path::new("/conf/message"))?;
let mut text = String::new();
file.read_to_string(&mut text)?;
assert_eq!(text, "example\n");
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Coverage and limits

- **Inodes and directories.** Compact and extended inodes, 48-bit block
  addresses and root NIDs, directories of any size and data layout
  (including compressed ones and those without a `.` entry), hard-link
  identities, device numbers and symbolic link targets. Names and link
  targets that are not UTF-8 are returned lossily. Read links explicitly
  with `read_symlink`, as lookup never follows them.
- **Block sizes** from 512 bytes to 64 KiB. Custom directory block sizes
  (`dirblkbits`) are `Unsupported`, as in Linux.
- **Uncompressed data.** Flat blocks, inline tails, holes, and chunk-based
  files in both the 4-byte block-map and the 8-byte chunk-index form,
  with holes and device IDs.
- **Compressed data.** Compact (2-byte and 4-byte packed) and full
  cluster indexes and the encoded-extents layout of 48-bit images (4, 8,
  16 and 32-byte records); big pclusters; tail-packing inline pclusters;
  fragments and whole files in the packed inode; deduplicated extents
  that share or partially reference a pcluster; interlaced and shifted
  plain pclusters; a per-file choice of two algorithms. Seeking decodes
  only the extent that holds the requested bytes.
- **Algorithms.** LZ4 and LZ4HC are decoded by the reader itself, with
  and without `0padding`. MicroLZMA needs the `lzma` feature, DEFLATE
  `gzip` and Zstandard `zstd`; without it, reading such a file returns
  `Unsupported` naming the feature, while the rest of the image stays
  readable.
- **Multi-device images.** Pass the blob devices of `mkfs.erofs --blobdev`
  in device-table order through `Erofs::open_with` and
  `OpenOptions::extra_devices`. Blobs appended to the primary device at
  their unified address need nothing extra. Without its blob, a chunk
  read returns `Unsupported`; metadata and inline data still read.
  `inspect::open` and the CLI open the primary device only.
- **Metabox.** Inodes, directories, shared xattrs and long xattr name
  prefixes stored in the (compressed) metabox inode are read
  transparently.
- **Extended attributes** (`Filesystem::list_xattrs`, `Erofs::xattrs`):
  inline and shared entries, the `user.`, `trusted.`, `security.` and
  POSIX ACL namespaces, and long name prefixes wherever mkfs stored them.
  Entries under a name index without a namespace are skipped, as in Linux.
- **Validation.** Opening checks the superblock checksum when present,
  the device table, the compression configuration and the root inode.
  Offsets, sizes and indexes are checked when used; a decoded extent is
  limited to 12 MiB and a pcluster to 1 MiB, the limits of the format.
  This is not a whole-volume consistency check, and file data carries no
  checksum in EROFS.
- **Verified by hand-built images only**, because no released
  `mkfs.erofs` writes them: HEAD2 clusters (the second per-file
  algorithm), 32-byte extent records, index entries flagged as holes.
  LZ4 images from before Linux 5.3 without `0padding` are decoded the
  same way but are untested: no current tool produces them.
- The filesystem is immutable. There is no EROFS formatter or writer.

## Reproducing the fixture

`tests/erofs_plain.img` was made with erofs-utils 1.8.10. The image contains
a small file with a hard link and a relative symbolic link.

```sh
root=$(mktemp -d)
mkdir "$root/conf"
printf 'example\n' >"$root/conf/message"
ln "$root/conf/message" "$root/alias"
ln -s conf/message "$root/current"
chmod 755 "$root" "$root/conf"
chmod 644 "$root/conf/message"
mkfs.erofs -T1700000000 --all-root -b4096 -Lfstool \
  -U12345678-9abc-def0-1234-56789abcdef0 tests/erofs_plain.img "$root"
cargo test --locked --no-default-features --features erofs --test erofs
```

The integration suite also generates multi-block directories and files
with `mkfs.erofs` when it is on PATH.

## Other fixtures

`tests/erofs_mkfixtures.sh` builds erofs-utils 1.9.4 in a Debian container
and writes one image of the same source tree per layout: every compressor,
big pclusters, tail packing, fragments, deduplication, full indexes,
encoded extents, metabox, chunk-based files, a blob device, several block
sizes. The images are packed into `tests/erofs_*.pack.zst` next to the
recorded tree, `tests/erofs_tree.bin.zst`; the tests compare every path,
attribute, xattr and file byte, and need the `zstd` feature to unpack them
(plus `lzma` and `gzip` for the images using those algorithms).

```sh
tests/erofs_mkfixtures.sh    # needs docker; mounts nothing
cargo test --no-default-features --features erofs,ramfs,zstd,lzma,gzip --test erofs
```

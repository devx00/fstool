# Reading QCOW and qcow2 images

`fstool::block::qcow2::Qcow2Reader` is a read-only `BlockDevice` over a
QCOW (version 1) or qcow2 (version 2 or 3) image. It reads from a path or
from any `BlockDevice` the caller already holds:

```rust
use fstool::block::qcow2::{ExternalPolicy, Qcow2Options, Qcow2Reader};

// From a path, like qemu would.
let disk = Qcow2Reader::open("disk.qcow2")?;

// An image from an untrusted source.
let opts = Qcow2Options::new().external(ExternalPolicy::ImageDirectory);
let disk = Qcow2Reader::open_with("upload/disk.qcow2", opts)?;

// From a device (a partition, a member of an archive, memory, …).
let disk = Qcow2Reader::from_device(device)?;
# Ok::<(), fstool::Error>(())
```

`qcow2::probe(&mut dev)` recognises the magic and versions 1 to 3;
`qcow2::open(dev)` / `qcow2::open_with(dev, opts)` are the same
constructors as free functions.

## What is read

| Area | Coverage |
|------|----------|
| Versions | QCOW 1; qcow2 2 and 3 |
| Cluster sizes | 512 B to 2 MiB (version 1: 512 B to 64 KiB, independent L2 size) |
| L2 entries | standard; extended (32 subclusters with allocation and zero bitmaps) |
| Zero clusters | plain and preallocated |
| Compression | zlib (`gzip` feature), zstd (`zstd` feature); descriptors spanning host clusters or reaching past the end of the file |
| External data file | normal and `data-file-raw` (read straight from the data file) |
| Backing files | qcow2, qcow, raw, or any container `open_image_read_only` detects; any size; chains up to 32 deep |
| Encryption (`qcow2-crypto`) | method 1 (AES-128-CBC, key = passphrase) and method 2 (LUKS1 header in the image; every cipher, mode, IV generator and hash the `luks` module implements) |
| Internal snapshots | listing, opening by ID or name (`Qcow2Options::snapshot`), L1 tables of any size, saved VM state (`vm_state_size`, `read_vm_state`) |
| Refcounts | not needed for reading; `cluster_refcount` decodes every width from 1 to 64 bits |
| Header extensions | backing format, feature name table, bitmap directory (`bitmaps`), crypto header, data file name; unknown ones are ignored |
| Feature bits | dirty: read normally; corrupt: refused unless `allow_corrupt(true)`; unknown incompatible bits: refused |

Compressed clusters are never encrypted, in an encrypted image too.
Persistent bitmaps are listed, never interpreted: they do not change what
the disk reads as.

## Names inside an image

A header can name a backing file and an external data file. The names
are whatever the image's author wrote. `Qcow2Options::external` selects
what is done with them:

| Policy | Effect |
|--------|--------|
| `ExternalPolicy::Unrestricted` (default) | qemu's rule: an absolute name is opened as it is, a relative one relative to the image's directory |
| `ExternalPolicy::ImageDirectory` | only a relative name without `..` that resolves, symlinks followed, to a file inside the image's directory |
| `ExternalPolicy::Refuse` | an image that refers to another file does not open |

The default is kept for compatibility: it is what `Qcow2Backend` and the
command line have always done. **Do not use it for images you did not
make** — such an image can name any file the process can read and have it
served as disk contents.

The policy applies to every image in the chain. `json:` and
`protocol://` pseudo-filenames are refused under every policy.
Independently of it:

- `backing_device(dev)` and `data_file_device(dev)` supply the two files
  of the opened image directly;
- `resolver(|r| …)` is called for every reference in the chain with the
  role, the name, the declared format, the referring image's directory
  and the depth, and returns the device to use. With a resolver no path
  from an image is opened by fstool.

An image opened from a device has no directory. Unless
`Qcow2Options::image_dir` supplies one, a relative name fails to open.

## The read-write backend

`Qcow2Backend` writes the plain version 2/3 layout with 16-bit refcounts.
Opened read-write it refuses QCOW version 1, other refcount widths,
dirty or corrupt images, external data files, extended L2 entries and
images with persistent bitmaps. `Qcow2Backend::open_read_only` reads all
of those through `Qcow2Reader`, with the `Unrestricted` policy; reclaim,
verification and other operations that walk the metadata report
`Unsupported` for them.

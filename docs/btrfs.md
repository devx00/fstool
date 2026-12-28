# Reading Btrfs

The `btrfs` feature includes a native, read-only Btrfs reader. It is part
of the `filesystems` feature group. You can list and read files in images
without mounting them, installing Btrfs utilities or using administrator
privileges.

```sh
fstool info disk.btrfs
fstool ls disk.btrfs /
fstool cat disk.btrfs /sub/hello
```

Use `inspect::open` for the common filesystem API. It opens one device and
presents the default subvolume. The device must start at the volume. For a
partition, pass a slice of the underlying disk.

```rust
use fstool::{block::FileBackend, inspect};
use std::{io::{Read, Seek, SeekFrom}, path::Path};

let mut dev = FileBackend::open_read_only("disk.btrfs")?;
let mut fs = inspect::open(&mut dev)?;
let mut file = fs.open_file_ro(&mut dev, Path::new("/sub/hello"))?;
file.seek(SeekFrom::Start(1))?;
let mut buffer = [0; 256];
let n = file.read(&mut buffer)?;
println!("Read {n} bytes");
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Member devices and subvolumes

`fs::btrfs::Btrfs::open_with` takes what one device cannot supply: the
other members of a multi-device volume and the subvolume to present.

```rust
use fstool::block::{BlockDevice, FileBackend};
use fstool::fs::btrfs::{Btrfs, Options, SubvolumeSelector};

let mut dev = FileBackend::open_read_only("member-1.img")?;
let others: Vec<Box<dyn BlockDevice>> = vec![
    Box::new(FileBackend::open_read_only("member-2.img")?),
    Box::new(FileBackend::open_read_only("member-3.img")?),
];
let mut fs = Btrfs::open_with(&mut dev, Options {
    devices: others,
    subvolume: SubvolumeSelector::TopLevel,
})?;
for subvolume in fs.subvolumes(&mut dev)? {
    println!("{} {}", subvolume.id, subvolume.path);
}
fs.set_subvolume(&mut dev, &SubvolumeSelector::Path("snapshots/monday".into()))?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

- Any member can be the device you pass to each call. The others go in
  `Options::devices` in any order. Each is matched by the filesystem UUID
  and device id in its own superblock. A device from another filesystem,
  or the same device id twice, is rejected.
- You may leave members out. Reads succeed as far as the profile's
  redundancy allows and fail with `Error::Unsupported` naming the missing
  device id otherwise. `missing_devices` lists the absent ids.
- `SubvolumeSelector::Default` (what `open` uses) presents the volume's
  default subvolume, as `mount` does without options. `TopLevel`, `Id` and
  `Path` select any other subvolume or snapshot. `Path` is relative to the
  top-level subvolume.
- `subvolumes` lists every linked subvolume and snapshot with its id,
  parent id, path, UUIDs, read-only flag and whether it is the default.
- Subvolumes and snapshots appear as directories where they are linked.
  A snapshot does not include the subvolumes nested in its source. As on
  Linux, such a subvolume shows as an empty directory inside the snapshot.

## Coverage and limits

- Block-group profiles: SINGLE, DUP, RAID0, RAID1, RAID1C3, RAID1C4,
  RAID10, RAID5 and RAID6, for data, metadata and mixed block groups.
  Mirrored profiles read from any copy whose device is present. RAID5
  rebuilds a stripe from parity with one member missing, and RAID6 with
  two.
- Metadata checksums: CRC32C, xxHash64, SHA-256 and BLAKE2b. The
  superblock and every tree block are verified, along with the block's
  address, filesystem UUID, generation, level and key order. A tree block
  that fails is read again from each other mirror, or rebuilt from
  parity. File data checksums are not verified, so file data falls back
  to another copy only when a device is missing or a read fails.
- Node sizes from 4 KiB to 64 KiB, skinny and non-skinny metadata,
  no-holes and explicit hole extents, a changed metadata UUID, the
  free-space tree and the block-group tree are all accepted.
- Extents: inline and regular, uncompressed or compressed with zlib, LZO
  or zstd, partially referenced (after an overwrite, clone or snapshot),
  preallocated and sparse. The codecs need the `gzip`, `lzo` and `zstd`
  features. Without one, reading a file that uses it returns
  `Error::Unsupported` naming the feature. A compressed extent larger than
  1 MiB, stored or decoded, is rejected. Linux writes at most 128 KiB.
- Extents are located by key as a file is read, so neither opening nor
  seeking depends on the size of the file or the number of its extents.
- Attributes: mode, owner, times, link count, size, allocated blocks,
  device numbers and inode numbers. Inode numbers are per subvolume, so
  two files in different subvolumes can share one. An inode number above
  32 bits is reported as 0. Times are clamped to unsigned 32-bit seconds.
- Extended attributes are reported through `list_xattrs`.
- `statfs` reports the volume's total size and the unused remainder from
  the superblock. It does not account for profile overhead.

Remaining limits:

- An unreplayed tree log is ignored. The volume reads as of its last full
  commit, like `mount -o ro,nologreplay`. Files that were only `fsync`ed
  before a crash are missing or stale.
- Only the primary superblock at 64 KiB is used. A volume whose primary
  superblock is damaged does not open from the backup copies.
- Zoned volumes, the experimental extent-tree-v2 and raid-stripe-tree
  formats, and encrypted (fscrypt) data are unsupported.
- Seed and sprout volumes are unsupported: every member must carry the
  same filesystem UUID.
- A device being replaced or removed is read through the chunk map as
  committed. The reader does not follow an unfinished balance or replace.
- Names that are not valid UTF-8 are listed with replacement characters
  and cannot be opened by path. A symlink target that is not UTF-8 is an
  error.
- At most 1,048,576 chunks are accepted.
- The reader does not scrub, repair or write.

## Testing with btrfs-progs

The integration tests read committed fixtures made with `mkfs.btrfs` and
the Linux Btrfs driver by `tests/btrfs_mkfixtures.sh`. The script runs
only in a privileged Linux container. The fixtures cover each codec, the
checksum algorithms, subvolumes and snapshots, a default subvolume, every
profile with members missing, and damaged or truncated images. Two more
tests generate temporary images with `mkfs.btrfs` when it is on PATH.

```sh
cargo test --locked --no-default-features \
    --features btrfs,gzip,lzo,zstd --test btrfs
```

To create a small example in a fresh temporary directory on Linux, run

```sh
d=$(mktemp -d)
mkdir -p "$d/root/sub"
printf 'hello\n' >"$d/root/sub/hello"
ln -s sub/hello "$d/root/link"
truncate -s 128M "$d/disk.btrfs"
mkfs.btrfs --rootdir "$d/root" "$d/disk.btrfs"
fstool cat "$d/disk.btrfs" /sub/hello
```

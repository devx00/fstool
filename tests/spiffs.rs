//! SPIFFS reader tests against images written by the reference tools.
//!
//! Fixtures (`tests/spiffs_*.img.zst`, `zstd -19`) are produced by
//! `tests/spiffs_mkfixtures.sh` inside a `debian:trixie-slim` container:
//!
//! - `spiffs_mk_*`: igrr/mkspiffs f2482965703b9b4031a5d4797bfd7458016bf3d2
//!   (0.2.3-7, SPIFFS 0.3.7 submodule f5e26c4), `mkspiffs -c <tree> -p <page>
//!   -b <block> -s <size>`, rebuilt per configuration:
//!   - `p256_b4096`, `p512_b8192`, `p128_b4096`, `p1024_b16384`,
//!     `p256_b65536`: default build (magic + magic length, no meta);
//!   - `esp8266_p256_b8192`: `-DSPIFFS_USE_MAGIC_LENGTH=0
//!     -DSPIFFS_ALIGNED_OBJECT_INDEX_TABLES=1` (the Arduino ESP8266 build);
//!   - `idf_meta4`: `-DSPIFFS_OBJ_META_LEN=4`; `nomagic`: `-DSPIFFS_USE_MAGIC=0`;
//!   - `u32` / `u8`: every `spiffs_*` index typedef changed to `u32_t` / `u8_t`;
//!   - `span8`: `spiffs_span_ix` u8 with aligned object index tables.
//!     Builds where `spiffs_obj_id` and `spiffs_page_ix` differ in width
//!     (tried u16/u32 and u32/u16) were dropped: that SPIFFS writes lookup
//!     tables that disagree with its own pages.
//! - `spiffs_gen_*`: ESP-IDF v5.3.1 `spiffsgen.py <size> <tree> <image>` with
//!   no options (`default`), `--no-magic`, `--no-magic-len`, `--meta-len 0`,
//!   `--big-endian`, `--aligned-obj-ix-tables`, and `--page-size 512
//!   --block-size 8192 --obj-name-len 64 --meta-len 8`.
//! - `spiffs_churn`, `spiffs_cut`: `tests/spiffs_churn.c` linked against the
//!   same SPIFFS 0.3.7 sources (`-DSPIFFS_OBJ_META_LEN=4`): rewrites, appends,
//!   an in-place patch, delete, rename, garbage collection and ESP-IDF style
//!   mtime metadata; `cut` is the flash after writes start failing mid-update.
//!
//! The duplicate-index-page cases are hand-made from a tool-written image
//! (an interrupted update cannot be produced on demand by the tools).

#![cfg(all(feature = "spiffs", feature = "zstd"))]

use fstool::block::MemoryBackend;
use fstool::compression::{Algo, decompress};
use fstool::fs::spiffs::{self, Config, IntWidth, Options, Spiffs};
use fstool::fs::{EntryKind, Filesystem};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

fn image(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(format!("spiffs_{name}.img.zst"));
    let packed = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    decompress(Algo::Zstd, &packed, 1 << 20).expect("fixture decompresses")
}

/// The generators' byte pattern (same formula in the script and the C tool).
fn pat(seed: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i * 7 + seed * 31 + (i >> 8)) as u8)
        .collect()
}

#[derive(Clone, Copy, PartialEq)]
enum Tree {
    Tiny,
    Small,
    Full,
}

/// The source tree a fixture was built from, by path.
fn source(tree: Tree) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut add = |path: &str, data: Vec<u8>| {
        files.insert(path.to_string(), data);
    };
    add("hello.txt", b"hello spiffs\n".to_vec());
    add("empty.txt", Vec::new());
    add(
        "www/index.html",
        b"<html><body>index</body></html>\n".to_vec(),
    );
    add("mid.bin", pat(9, 3000));
    if tree != Tree::Tiny {
        add("www/css/style.css", b"body { margin: 0 }\n".to_vec());
        add("name_of_maximum_length_30_.txt", b"long name\n".to_vec());
        add("b502.bin", pat(11, 502));
    }
    if tree == Tree::Full {
        let big: String = (0..8750).map(|i| format!("{i:07}\n")).collect();
        add("big.bin", big.into_bytes());
    }
    files
}

/// Every file reachable from `dir`, by path, read through the reader.
fn collect(fs: &Spiffs, dev: &mut MemoryBackend, dir: &str, out: &mut BTreeMap<String, Vec<u8>>) {
    for e in fs.list_path(dev, dir).unwrap() {
        assert!(e.name != "." && e.name != ".." && !e.name.contains('/'));
        let path = if dir.is_empty() {
            e.name.clone()
        } else {
            format!("{dir}/{}", e.name)
        };
        match e.kind {
            EntryKind::Dir => collect(fs, dev, &path, out),
            EntryKind::Regular => {
                let mut data = Vec::new();
                let mut r = fs.open_file_reader(dev, &path).unwrap();
                r.read_to_end(&mut data).unwrap();
                assert_eq!(e.size, data.len() as u64, "{path}");
                out.insert(path, data);
            }
            other => panic!("unexpected {other:?} at {path}"),
        }
    }
}

fn config(page: u32, block: u32) -> Config {
    Config {
        page_size: page,
        block_size: block,
        obj_name_len: 32,
        meta_len: 0,
        use_magic: true,
        use_magic_length: true,
        aligned_object_index_tables: false,
        obj_id_width: IntWidth::U16,
        page_ix_width: IntWidth::U16,
        span_ix_width: IntWidth::U16,
        block_ix_width: IntWidth::U16,
        big_endian: false,
    }
}

/// Probe and open without options, check the detected configuration and
/// compare every file with the source tree.
fn check(name: &str, tree: Tree, want: Config) -> (Spiffs, MemoryBackend) {
    let mut dev = MemoryBackend::from_bytes(image(name));
    assert!(spiffs::probe(&mut dev).unwrap(), "{name}: probe");
    let fs = spiffs::open(&mut dev).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(fs.config(), want, "{name}");
    let mut got = BTreeMap::new();
    collect(&fs, &mut dev, "", &mut got);
    let want = source(tree);
    assert_eq!(
        got.keys().collect::<Vec<_>>(),
        want.keys().collect::<Vec<_>>(),
        "{name}"
    );
    for (path, data) in &want {
        assert!(got[path] == *data, "{name}: {path} differs");
    }
    assert_eq!(fs.objects().len(), want.len(), "{name}");
    (fs, dev)
}

#[test]
fn mkspiffs_page_and_block_sizes() {
    check("mk_p256_b4096", Tree::Full, config(256, 4096));
    check("mk_p512_b8192", Tree::Small, config(512, 8192));
    check("mk_p128_b4096", Tree::Small, config(128, 4096));
    check("mk_p1024_b16384", Tree::Small, config(1024, 16384));
    // Two lookup pages per block.
    check("mk_p256_b65536", Tree::Small, config(256, 65536));
}

#[test]
fn mkspiffs_build_configurations() {
    check(
        "mk_esp8266_p256_b8192",
        Tree::Full,
        Config {
            use_magic_length: false,
            aligned_object_index_tables: true,
            ..config(256, 8192)
        },
    );
    check(
        "mk_idf_meta4",
        Tree::Small,
        Config {
            meta_len: 4,
            ..config(256, 4096)
        },
    );
    check(
        "mk_nomagic",
        Tree::Small,
        Config {
            use_magic: false,
            use_magic_length: false,
            ..config(256, 4096)
        },
    );
}

#[test]
fn mkspiffs_integer_widths() {
    check(
        "mk_u32",
        Tree::Small,
        Config {
            obj_id_width: IntWidth::U32,
            page_ix_width: IntWidth::U32,
            span_ix_width: IntWidth::U32,
            block_ix_width: IntWidth::U32,
            ..config(256, 4096)
        },
    );
    check(
        "mk_u8",
        Tree::Tiny,
        Config {
            obj_id_width: IntWidth::U8,
            page_ix_width: IntWidth::U8,
            span_ix_width: IntWidth::U8,
            block_ix_width: IntWidth::U8,
            ..config(128, 4096)
        },
    );
    check(
        "mk_span8",
        Tree::Small,
        Config {
            span_ix_width: IntWidth::U8,
            aligned_object_index_tables: true,
            ..config(256, 4096)
        },
    );
}

#[test]
fn spiffsgen_variants() {
    let idf = Config {
        meta_len: 4,
        ..config(256, 4096)
    };
    check("gen_default", Tree::Full, idf);
    check(
        "gen_nomagic",
        Tree::Small,
        Config {
            use_magic: false,
            use_magic_length: false,
            ..idf
        },
    );
    check(
        "gen_nomagiclen",
        Tree::Small,
        Config {
            use_magic_length: false,
            ..idf
        },
    );
    check("gen_meta0", Tree::Small, config(256, 4096));
    check(
        "gen_be",
        Tree::Full,
        Config {
            big_endian: true,
            ..idf
        },
    );
    check(
        "gen_aligned",
        Tree::Small,
        Config {
            aligned_object_index_tables: true,
            ..idf
        },
    );
}

#[test]
fn name_and_meta_length() {
    // Only the sum of name and meta length shows in the image; without a
    // hint an unusual pair is reported as one long name field. Reading is
    // unaffected.
    let auto = Config {
        obj_name_len: 72,
        ..config(512, 8192)
    };
    check("gen_name64_meta8", Tree::Small, auto);

    let mut dev = MemoryBackend::from_bytes(image("gen_name64_meta8"));
    let opts = Options {
        obj_name_len: Some(64),
        ..Options::default()
    };
    let fs = Spiffs::open_with(&mut dev, opts).unwrap();
    assert_eq!((fs.config().obj_name_len, fs.config().meta_len), (64, 8));
    let objects = fs.objects();
    assert!(objects.iter().all(|o| o.meta == [0; 8] && o.obj_type == 1));
    assert!(objects.iter().any(|o| o.name == b"/www/css/style.css"));
}

#[test]
fn explicit_options_match_detection() {
    let mut dev = MemoryBackend::from_bytes(image("gen_be"));
    let opts = Options {
        page_size: Some(256),
        block_size: Some(4096),
        obj_name_len: Some(32),
        meta_len: Some(4),
        use_magic: Some(true),
        use_magic_length: Some(true),
        aligned_object_index_tables: Some(false),
        obj_id_width: Some(IntWidth::U16),
        page_ix_width: Some(IntWidth::U16),
        span_ix_width: Some(IntWidth::U16),
        block_ix_width: Some(IntWidth::U16),
        big_endian: Some(true),
    };
    let fs = Spiffs::open_with(&mut dev, opts.clone()).unwrap();
    let auto = Spiffs::open(&mut dev).unwrap();
    assert_eq!(fs.config(), auto.config());
    let mut got = BTreeMap::new();
    collect(&fs, &mut dev, "", &mut got);
    assert!(got == source(Tree::Full));

    // A pinned geometry is trusted even with nothing to confirm it: an
    // erased flash is an empty file system.
    let mut blank = MemoryBackend::from_bytes(vec![0xff; 65536]);
    assert!(!spiffs::probe(&mut blank).unwrap());
    assert!(Spiffs::open(&mut blank).is_err());
    let fs = Spiffs::open_with(&mut blank, opts.clone()).unwrap();
    assert!(fs.list_path(&mut blank, "").unwrap().is_empty());

    // The wrong byte order or page size finds no consistent layout or no
    // files; it must not invent any.
    for wrong in [
        Options {
            big_endian: Some(false),
            ..Options::default()
        },
        Options {
            page_size: Some(512),
            ..Options::default()
        },
    ] {
        assert!(Spiffs::open_with(&mut dev, wrong).is_err());
    }
}

#[test]
fn listings_attributes_and_statfs() {
    let (mut fs, mut dev) = check("mk_p256_b4096", Tree::Full, config(256, 4096));
    let names = |fs: &Spiffs, dev: &mut MemoryBackend, dir: &str| -> Vec<(String, EntryKind)> {
        fs.list_path(dev, dir)
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.kind))
            .collect()
    };
    let file = |n: &str| (n.to_string(), EntryKind::Regular);
    let dir = |n: &str| (n.to_string(), EntryKind::Dir);
    assert_eq!(
        names(&fs, &mut dev, "/"),
        [
            file("b502.bin"),
            file("big.bin"),
            file("empty.txt"),
            file("hello.txt"),
            file("mid.bin"),
            file("name_of_maximum_length_30_.txt"),
            dir("www"),
        ]
    );
    assert_eq!(
        names(&fs, &mut dev, "www"),
        [dir("css"), file("index.html")]
    );
    assert_eq!(names(&fs, &mut dev, "/www/css/"), [file("style.css")]);
    assert_eq!(
        names(&fs, &mut dev, "www/css/../.."),
        names(&fs, &mut dev, "")
    );
    assert!(fs.list_path(&mut dev, "hello.txt").is_err());
    assert!(fs.list_path(&mut dev, "nope").is_err());
    assert!(fs.open_file_reader(&mut dev, "www").is_err());
    assert!(fs.open_file_reader(&mut dev, "www/nope").is_err());
    assert!(fs.read_symlink(&mut dev, "hello.txt").is_err());

    let a = fs.getattr(&mut dev, Path::new("/big.bin")).unwrap();
    assert_eq!((a.kind, a.size, a.nlink), (EntryKind::Regular, 70000, 1));
    assert_eq!((a.mode, a.uid, a.gid, a.mtime), (0o644, 0, 0, 0));
    // 70000 bytes in 251-byte data pages.
    assert_eq!(a.blocks, 279 * 256 / 512);
    let id = a.inode;
    let object = fs.objects().into_iter().find(|o| o.id == id).unwrap();
    assert_eq!(object.name, b"/big.bin");
    assert_eq!(object.size, 70000);
    let mut by_id = Vec::new();
    fs.open_object_reader(&mut dev, id)
        .unwrap()
        .read_to_end(&mut by_id)
        .unwrap();
    assert!(by_id == source(Tree::Full)["big.bin"]);
    assert!(fs.open_object_reader(&mut dev, 0x7000).is_err());

    let root = fs.getattr(&mut dev, Path::new("/")).unwrap();
    assert_eq!(
        (root.kind, root.mode, root.nlink),
        (EntryKind::Dir, 0o755, 3)
    );
    let www = fs.getattr(&mut dev, Path::new("/www")).unwrap();
    assert_eq!((www.kind, www.nlink), (EntryKind::Dir, 3));
    assert_ne!(www.inode, root.inode);

    let st = fs.statfs(&mut dev).unwrap();
    assert_eq!(st.block_size, 256);
    // 32 blocks of 15 data pages each.
    assert_eq!(st.blocks, 32 * 15);
    assert_eq!(st.inodes, 8);
    assert_eq!(st.name_max, 31);
    // mkspiffs leaves deleted pages behind (every index update relocates
    // the index page), so some pages are neither used nor free.
    assert!(st.blocks_free < st.blocks - 279 - 8 - 2 && st.blocks_free > 0);

    // spiffsgen writes each page once: one index header per file, the
    // data pages, and two more index pages for big.bin (105 + 124 + 50).
    let (mut fs, mut dev) = check(
        "gen_default",
        Tree::Full,
        Config {
            meta_len: 4,
            ..config(256, 4096)
        },
    );
    let st = fs.statfs(&mut dev).unwrap();
    let data: u64 = source(Tree::Full)
        .values()
        .map(|d| d.len().div_ceil(251) as u64)
        .sum();
    assert_eq!(st.blocks_free, st.blocks - data - 8 - 2);
}

#[test]
fn seeking_across_index_pages() {
    for name in ["mk_p256_b4096", "gen_be", "mk_esp8266_p256_b8192"] {
        let mut dev = MemoryBackend::from_bytes(image(name));
        let fs = Spiffs::open(&mut dev).unwrap();
        let want = &source(Tree::Full)["big.bin"];
        let mut r = fs.open_file_reader(&mut dev, "/big.bin").unwrap();
        // The index header maps the first 105 (104 when aligned) data
        // pages, each further index page 124: probe around both seams.
        for at in [
            0u64,
            250,
            251,
            104 * 251 - 3,
            105 * 251 - 3,
            229 * 251 - 5,
            69_990,
            40_000,
            7,
        ] {
            let mut buf = [0u8; 700];
            r.seek(SeekFrom::Start(at)).unwrap();
            let mut n = 0;
            while n < buf.len() {
                match r.read(&mut buf[n..]).unwrap() {
                    0 => break,
                    k => n += k,
                }
            }
            let end = (at as usize + 700).min(want.len());
            assert_eq!(&buf[..n], &want[at as usize..end], "{name} at {at}");
        }
        assert_eq!(r.seek(SeekFrom::End(-8)).unwrap(), 69_992);
        let mut tail = String::new();
        r.read_to_string(&mut tail).unwrap();
        assert_eq!(tail, "0008749\n");
        assert_eq!(r.seek(SeekFrom::End(10)).unwrap(), 70_010);
        assert_eq!(r.read(&mut [0; 8]).unwrap(), 0);
        assert!(r.seek(SeekFrom::Current(-80_000)).is_err());
    }
}

fn churn_expected() -> BTreeMap<String, Vec<u8>> {
    let mut patch = pat(6, 1000);
    patch[300..307].copy_from_slice(b"PATCHED");
    let log: String = (0..40).map(|i| format!("line {i:03}\n")).collect();
    BTreeMap::from([
        ("keep.txt".to_string(), pat(1, 9)),
        ("over.bin".to_string(), pat(3, 1500)),
        ("app.log".to_string(), log.into_bytes()),
        ("dir/new.name".to_string(), pat(5, 600)),
        ("churn.bin".to_string(), pat(159, 3000)),
        ("patch.bin".to_string(), patch),
    ])
}

#[test]
fn churned_image_shows_only_live_versions() {
    let mut dev = MemoryBackend::from_bytes(image("churn"));
    assert!(spiffs::probe(&mut dev).unwrap());
    let mut fs = Spiffs::open(&mut dev).unwrap();
    assert_eq!(
        fs.config(),
        Config {
            meta_len: 4,
            ..config(256, 4096)
        }
    );
    let mut got = BTreeMap::new();
    collect(&fs, &mut dev, "", &mut got);
    assert!(got == churn_expected());
    // ESP-IDF style modification times in the metadata.
    for (path, mtime) in [
        ("keep.txt", 1_700_000_001),
        ("over.bin", 1_700_000_002),
        ("app.log", 1_700_000_003),
        ("dir/new.name", 1_700_000_004),
        ("churn.bin", 1_700_000_005),
        ("patch.bin", 1_700_000_006),
    ] {
        let a = fs.getattr(&mut dev, Path::new(path)).unwrap();
        assert_eq!(a.mtime, mtime, "{path}");
    }
    let meta: Vec<_> = fs.objects().into_iter().map(|o| o.meta).collect();
    assert!(meta.contains(&1_700_000_004u32.to_le_bytes().to_vec()));
}

#[test]
fn power_cut_image_keeps_untouched_files() {
    let mut dev = MemoryBackend::from_bytes(image("cut"));
    assert!(spiffs::probe(&mut dev).unwrap());
    let fs = Spiffs::open(&mut dev).unwrap();
    let want = churn_expected();
    for path in ["keep.txt", "app.log", "dir/new.name", "patch.bin"] {
        let mut data = Vec::new();
        fs.open_file_reader(&mut dev, path)
            .unwrap()
            .read_to_end(&mut data)
            .unwrap();
        assert!(data == want[path], "{path}");
    }
    // The files being rewritten may be in any state, but never panic.
    walk(&fs, &mut dev, "", 0);
}

// ---- hand-made stale and duplicate pages (256/4096, 16-bit, LE) ---------

const PAGE: usize = 256;
const BLOCK: usize = 4096;

fn u16_at(img: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([img[off], img[off + 1]])
}

/// Offset of the lookup entry of page `pix`.
fn lookup_entry(pix: usize) -> usize {
    let (block, page) = (pix / 16, pix % 16);
    assert!(page >= 1);
    block * BLOCK + (page - 1) * 2
}

/// The index header page of the object called `name`.
fn header_page(img: &[u8], name: &[u8]) -> usize {
    (0..img.len() / PAGE)
        .find(|&pix| {
            let p = &img[pix * PAGE..(pix + 1) * PAGE];
            pix % 16 != 0
                && u16_at(img, lookup_entry(pix)) & 0x8000 != 0
                && u16_at(p, 2) == 0
                && p[13..].starts_with(name)
                && p[13 + name.len()] == 0
        })
        .unwrap()
}

fn free_page(img: &[u8]) -> usize {
    (0..img.len() / PAGE)
        .rev()
        .find(|&pix| pix % 16 != 0 && u16_at(img, lookup_entry(pix)) == 0xffff)
        .unwrap()
}

fn read_all(img: &[u8], path: &str) -> Option<Vec<u8>> {
    let mut dev = MemoryBackend::from_bytes(img.to_vec());
    let fs = Spiffs::open(&mut dev).unwrap();
    let mut data = Vec::new();
    fs.open_file_reader(&mut dev, path)
        .ok()?
        .read_to_end(&mut data)
        .unwrap();
    Some(data)
}

#[test]
fn duplicate_index_pages_resolve_to_the_live_one() {
    let base = image("mk_nomagic");
    let hello = b"hello spiffs\n".to_vec();
    let hdr = header_page(&base, b"/hello.txt");
    let entry = u16_at(&base, lookup_entry(hdr));
    let spare = free_page(&base);

    // A second header for the same object whose table points at a page
    // that is not the object's data: the original must win.
    let mut img = base.clone();
    img.copy_within(hdr * PAGE..(hdr + 1) * PAGE, spare * PAGE);
    img[lookup_entry(spare)..][..2].copy_from_slice(&entry.to_le_bytes());
    img[spare * PAGE + 45..][..2].copy_from_slice(&(hdr as u16).to_le_bytes());
    img[spare * PAGE + 8..][..4].copy_from_slice(&5u32.to_le_bytes());
    assert_eq!(read_all(&img, "hello.txt"), Some(hello.clone()));

    // The other way round: the original went stale, the copy is current.
    let mut img = base.clone();
    img.copy_within(hdr * PAGE..(hdr + 1) * PAGE, spare * PAGE);
    img[lookup_entry(spare)..][..2].copy_from_slice(&entry.to_le_bytes());
    img[hdr * PAGE + 45..][..2].copy_from_slice(&(spare as u16).to_le_bytes());
    assert_eq!(read_all(&img, "hello.txt"), Some(hello.clone()));

    // Same for an index page past the header (span 1 of mid.bin is absent
    // at this page size, so use the multi-index file of the full tree).
    let base = image("mk_p256_b4096");
    let big = &source(Tree::Full)["big.bin"];
    let id = u16_at(&base, lookup_entry(header_page(&base, b"/big.bin")));
    let second = (0..base.len() / PAGE)
        .find(|&pix| {
            pix % 16 != 0
                && u16_at(&base, lookup_entry(pix)) == id
                && u16_at(&base, pix * PAGE) == id
                && u16_at(&base, pix * PAGE + 2) == 1
        })
        .unwrap();
    let spare = free_page(&base);
    let mut img = base.clone();
    img.copy_within(second * PAGE..(second + 1) * PAGE, spare * PAGE);
    img[lookup_entry(spare)..][..2].copy_from_slice(&id.to_le_bytes());
    // Stale copy: its entries all point at the lookup page.
    for e in 0..124 {
        img[second * PAGE + 8 + e * 2..][..2].copy_from_slice(&0u16.to_le_bytes());
    }
    assert!(read_all(&img, "big.bin").as_ref() == Some(big));
}

#[test]
fn deleted_objects_are_hidden() {
    let base = image("mk_nomagic");
    let hdr = header_page(&base, b"/hello.txt");
    assert!(read_all(&base, "hello.txt").is_some());

    // Lookup entry marked deleted.
    let mut img = base.clone();
    img[lookup_entry(hdr)..][..2].copy_from_slice(&[0, 0]);
    assert_eq!(read_all(&img, "hello.txt"), None);
    // Page header flagged deleted (bit 7 cleared).
    let mut img = base.clone();
    img[hdr * PAGE + 4] &= 0x7f;
    assert_eq!(read_all(&img, "hello.txt"), None);
    // Index header being deleted (bit 6 cleared).
    let mut img = base.clone();
    img[hdr * PAGE + 4] &= 0xbf;
    assert_eq!(read_all(&img, "hello.txt"), None);
    // Not finalized.
    let mut img = base.clone();
    img[hdr * PAGE + 4] |= 0x02;
    assert_eq!(read_all(&img, "hello.txt"), None);
    // The other files are unaffected.
    assert_eq!(read_all(&img, "mid.bin"), Some(pat(9, 3000)));

    // A size that was never committed reads as an empty file.
    let mut img = base.clone();
    img[hdr * PAGE + 8..][..4].copy_from_slice(&[0xff; 4]);
    assert_eq!(read_all(&img, "hello.txt"), Some(Vec::new()));

    // A freed index entry inside the file reads as zeros; an entry that
    // points at another object's page is an error, not foreign data.
    let mid = header_page(&base, b"/mid.bin");
    let mut img = base.clone();
    img[mid * PAGE + 45 + 2..][..2].copy_from_slice(&[0xff, 0xff]);
    let mut want = pat(9, 3000);
    want[251..502].fill(0);
    assert_eq!(read_all(&img, "mid.bin"), Some(want));
    let mut img = base.clone();
    img[mid * PAGE + 45 + 2..][..2].copy_from_slice(&(hdr as u16).to_le_bytes());
    let mut dev = MemoryBackend::from_bytes(img);
    let fs = Spiffs::open(&mut dev).unwrap();
    let mut r = fs.open_file_reader(&mut dev, "mid.bin").unwrap();
    assert!(r.read_to_end(&mut Vec::new()).is_err());
}

#[test]
fn names_become_paths() {
    // Rename objects in place to exercise the path mapping.
    let base = image("mk_nomagic");
    let rename = |img: &mut [u8], from: &[u8], to: &[u8]| {
        let at = header_page(img, from) * PAGE + 13;
        img[at..at + 32].fill(0);
        img[at..at + to.len()].copy_from_slice(to);
    };
    let mut img = base.clone();
    // No leading slash, doubled slashes, a file that is also a directory
    // prefix, dot components and a non-UTF-8 name.
    rename(&mut img, b"/hello.txt", b"a//b///hello.txt");
    rename(&mut img, b"/empty.txt", b"/a");
    rename(&mut img, b"/b502.bin", b"/x/../escape");
    rename(&mut img, b"/mid.bin", b"/m\xffd.bin");
    let mut dev = MemoryBackend::from_bytes(img);
    let fs = Spiffs::open(&mut dev).unwrap();
    let mut got = BTreeMap::new();
    collect(&fs, &mut dev, "", &mut got);
    assert_eq!(
        got.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "a/b/hello.txt",
            "m\u{fffd}d.bin",
            "name_of_maximum_length_30_.txt",
            "www/css/style.css",
            "www/index.html",
        ]
    );
    assert_eq!(got["a/b/hello.txt"], b"hello spiffs\n");
    assert!(got["m\u{fffd}d.bin"] == pat(9, 3000));
    // Hidden objects stay reachable by id.
    let objects = fs.objects();
    assert_eq!(objects.len(), 7);
    let hidden = objects.iter().find(|o| o.name == b"/x/../escape").unwrap();
    let mut data = Vec::new();
    fs.open_object_reader(&mut dev, hidden.id)
        .unwrap()
        .read_to_end(&mut data)
        .unwrap();
    assert!(data == pat(11, 502));
}

#[test]
fn probe_rejects_foreign_data() {
    let reject = |data: Vec<u8>, what: &str| {
        let mut dev = MemoryBackend::from_bytes(data);
        assert!(!spiffs::probe(&mut dev).unwrap(), "{what}");
        assert!(Spiffs::open(&mut dev).is_err(), "{what}");
    };
    reject(Vec::new(), "empty");
    reject(vec![0xff; 5], "tiny");
    for size in [4096, 65536, 1 << 20] {
        reject(vec![0xff; size], "erased");
        reject(vec![0x00; size], "zeros");
        for fill in [0x01, 0x04, 0x44, 0x78, 0xf8, 0xfc, 0x80] {
            reject(vec![fill; size], "constant");
        }
        let mut state = 0x1234_5678_u32;
        let noise: Vec<u8> = (0..size)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        reject(noise, "noise");
        let text: Vec<u8> = (0..size / 8)
            .flat_map(|i| format!("{i:07}\n").into_bytes())
            .collect();
        reject(text, "text");
        let counter: Vec<u8> = (0..size / 2)
            .flat_map(|i| (i as u16).to_le_bytes())
            .collect();
        reject(counter, "counter");
    }
    for other in ["romfs_basic.img", "erofs_plain.img"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(other);
        reject(std::fs::read(path).unwrap(), other);
    }
    // A file system image is not SPIFFS just because it contains one file's
    // worth of SPIFFS-looking bytes in the middle of other data.
    let mut mixed = vec![0u8; 1 << 20];
    let img = image("mk_u8");
    mixed[300_000..300_000 + img.len()].copy_from_slice(&img);
    reject(mixed, "embedded at an unaligned offset");
}

#[test]
fn formatted_empty_image_is_detected_by_magic() {
    // Blocks holding nothing but the magic: what a freshly formatted
    // partition looks like. Taken from the unused tail of a real image.
    let img = image("gen_default");
    let tail = img[img.len() - 8 * BLOCK..].to_vec();
    assert!(tail.iter().filter(|&&b| b != 0xff).count() <= 8 * 4);
    // The magic encodes the distance to the end, so the tail is consistent
    // on its own.
    let mut dev = MemoryBackend::from_bytes(tail);
    assert!(spiffs::probe(&mut dev).unwrap());
    let fs = Spiffs::open(&mut dev).unwrap();
    assert!(fs.config().use_magic && fs.config().use_magic_length);
    assert_eq!(fs.config().page_size, 256);
    assert!(fs.list_path(&mut dev, "/").unwrap().is_empty());
}

// ---- robustness ----------------------------------------------------------

/// Exercise every read path; any outcome but a panic or hang is fine.
fn walk(fs: &Spiffs, dev: &mut MemoryBackend, path: &str, depth: u32) {
    let Ok(entries) = fs.list_path(dev, path) else {
        return;
    };
    for e in entries {
        let child = format!("{path}/{}", e.name);
        match e.kind {
            EntryKind::Dir if depth < 40 => walk(fs, dev, &child, depth + 1),
            EntryKind::Regular => {
                if let Ok(mut r) = fs.open_file_reader(dev, &child) {
                    let mut buf = [0; 1024];
                    let _ = r.read(&mut buf);
                    let _ = r.seek(SeekFrom::End(-1));
                    let _ = r.read(&mut buf);
                    let _ = r.seek(SeekFrom::Start(e.size / 2));
                    let _ = r.read(&mut buf);
                }
            }
            EntryKind::Symlink => {
                let _ = fs.read_symlink(dev, &child);
            }
            _ => {}
        }
    }
}

fn exercise(img: Vec<u8>, opts: Option<&Options>) {
    let mut dev = MemoryBackend::from_bytes(img);
    if opts.is_none() {
        let _ = spiffs::probe(&mut dev);
    }
    let opened = match opts {
        Some(o) => Spiffs::open_with(&mut dev, o.clone()),
        None => Spiffs::open(&mut dev),
    };
    if let Ok(mut fs) = opened {
        let _ = fs.statfs(&mut dev);
        let _ = fs.getattr(&mut dev, Path::new("/www/../www/index.html"));
        let _ = fs.objects();
        walk(&fs, &mut dev, "", 0);
    }
}

fn pinned(page: u32, block: u32, width: IntWidth) -> Options {
    Options {
        page_size: Some(page),
        block_size: Some(block),
        obj_id_width: Some(width),
        span_ix_width: Some(width),
        page_ix_width: Some(width),
        big_endian: Some(false),
        ..Options::default()
    }
}

#[test]
fn truncated_images_never_panic() {
    let small = image("mk_u8");
    let o8 = pinned(128, 4096, IntWidth::U8);
    for len in (0..small.len()).step_by(61) {
        exercise(small[..len].to_vec(), Some(&o8));
    }
    for len in (0..small.len()).step_by(509) {
        exercise(small[..len].to_vec(), None);
    }
    let big = image("gen_default");
    let o16 = pinned(256, 4096, IntWidth::U16);
    for len in (0..big.len()).step_by(1777) {
        exercise(big[..len].to_vec(), Some(&o16));
    }
    for len in (0..big.len()).step_by(9973) {
        exercise(big[..len].to_vec(), None);
    }
}

#[test]
fn corrupted_metadata_never_panics() {
    // Every byte of every lookup table and index page of the 8-bit image
    // (page headers and index tables are one byte wide: any value is a
    // plausible reference), with the geometry pinned so damage is parsed.
    let small = image("mk_u8");
    let o8 = pinned(128, 4096, IntWidth::U8);
    let meta8: Vec<usize> = (0..small.len() / 128)
        .filter(|p| p % 32 == 0 || small[p * 128 + 2] & 0x04 == 0)
        .flat_map(|p| p * 128..(p + 1) * 128)
        .filter(|&pos| small[pos] != 0xff || pos % 128 < 48)
        .collect();
    assert!(meta8.len() > 200);
    for &pos in &meta8 {
        for value in [0x00, 0xff, small[pos] ^ 0x01, small[pos] ^ 0x80, 0x7f] {
            let mut img = small.clone();
            img[pos] = value;
            exercise(img, Some(&o8));
        }
    }
    for &pos in meta8.iter().step_by(23) {
        let mut img = small.clone();
        img[pos] ^= 0x10;
        exercise(img, None);
    }

    // The multi-index image: lookup tables, headers of all pages and whole
    // index pages, pseudo-random damage including multi-byte values.
    let big = image("mk_p256_b4096");
    let o16 = pinned(256, 4096, IntWidth::U16);
    let mut state = 0x9e37_79b9_u32;
    let mut next = || {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        state >> 8
    };
    let used = big.len() / PAGE;
    let meta16: Vec<usize> = (0..used)
        .flat_map(|p| {
            let index = p % 16 == 0 || big[p * PAGE + 4] & 0x04 == 0;
            p * PAGE..p * PAGE + if index { PAGE } else { 5 }
        })
        .filter(|&pos| big[pos] != 0xff || pos % PAGE < 64)
        .collect();
    for (n, &pos) in meta16.iter().enumerate() {
        if n % 3 != 0 {
            continue;
        }
        let mut img = big.clone();
        img[pos] ^= (next() as u8) | 1;
        exercise(img, Some(&o16));
    }
    for &pos in meta16.iter().step_by(41) {
        for word in [0u16, 0xffff, 0x8001, 0x0001, 0x7fff, 0x01ff] {
            let mut img = big.clone();
            if pos + 2 <= img.len() {
                img[pos..pos + 2].copy_from_slice(&word.to_le_bytes());
            }
            exercise(img, Some(&o16));
        }
    }
    for &pos in meta16.iter().step_by(197) {
        let mut img = big.clone();
        img[pos] ^= (next() as u8) | 1;
        exercise(img, None);
    }
    // Hostile sizes in every index header.
    for p in 0..used {
        if p % 16 != 0 && big[p * PAGE + 4] & 0x04 == 0 && u16_at(&big, p * PAGE + 2) == 0 {
            for size in [0u32, 1, 0x7fff_ffff, 0xffff_fffe, 70_001, 1 << 24] {
                let mut img = big.clone();
                img[p * PAGE + 8..][..4].copy_from_slice(&size.to_le_bytes());
                exercise(img, Some(&o16));
            }
        }
    }
}

#[test]
fn oversized_declared_size_is_bounded() {
    let base = image("mk_nomagic");
    let hdr = header_page(&base, b"/hello.txt");
    let mut img = base.clone();
    img[hdr * PAGE + 8..][..4].copy_from_slice(&0xffff_fff0_u32.to_le_bytes());
    let mut dev = MemoryBackend::from_bytes(img);
    let mut fs = Spiffs::open(&mut dev).unwrap();
    let a = fs.getattr(&mut dev, Path::new("hello.txt")).unwrap();
    // Never more than the device could hold.
    assert!(a.size <= base.len() as u64);
    let mut data = Vec::new();
    fs.open_file_reader(&mut dev, "hello.txt")
        .unwrap()
        .read_to_end(&mut data)
        .unwrap();
    assert_eq!(data.len() as u64, a.size);
    assert!(data.starts_with(b"hello spiffs\n"));
}

#[test]
fn detected_through_inspect() {
    use fstool::inspect::{self, AnyFs, FsKind};
    let mut dev = fstool::block::MemoryBackend::from_bytes(image("churn"));
    assert_eq!(inspect::detect_fs(&mut dev).unwrap(), FsKind::Spiffs);
    let mut any = AnyFs::open(&mut dev).unwrap();
    assert_eq!(any.kind_string(), "spiffs");
    assert!(!any.list(&mut dev, "/").unwrap().is_empty());
    // Blank flash is not claimed.
    let mut blank = fstool::block::MemoryBackend::from_bytes(vec![0xff; 1 << 20]);
    assert!(inspect::detect_fs(&mut blank).is_err());
}

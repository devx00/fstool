#!/bin/sh
# Build the NILFS2 fixtures of tests/nilfs2.rs.
#
# Runs inside a privileged Linux container, never on the host:
#
#   docker run --rm -i --privileged ubuntu:24.04 sh -s \
#       < tests/nilfs2_mkfixtures.sh > nilfs2_fixtures.tar
#   tar -xf nilfs2_fixtures.tar -C tests
#
# The images are formatted by mkfs.nilfs2 (nilfs-utils) and populated
# through the kernel's nilfs2 module, loaded from linux-modules-extra of the
# running kernel and unloaded again on exit. Each `*_expect.txt` records what
# the kernel itself reports for the tree (read-only mounts of the latest
# state and of every snapshot), so the test compares against the source.
#
# The tar also holds `nilfs2_versions.txt` (tool and kernel versions of the
# run), which is not a fixture.
#
# Set CACHE to a directory to keep the downloaded module package between
# runs (kernel packages, the two patched mkfs builds described below). Set
# HOST=0 to build only the images that are populated inside the qemu guest
# (block sizes above 4 KiB and the 256-byte-inode image): that part loads
# no module and mounts nothing in the kernel the container runs on, and
# needs no --privileged. Set KEEP to a directory to receive the images of a
# guest run that failed.
set -eu
exec 3>&1 1>&2
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
HOST=${HOST:-1}
apt-get update -qq
apt-get install -y -qq nilfs-tools kmod zstd >/dev/null

KVER=$(uname -r)
T=/tmp/nilfs2-fixtures
M=$T/mnt
OUT=$T/out
mkdir -p "$T" "$M" "$OUT"
LOADED=0
LOOP=

cleanup() {
    umount "$M" 2>/dev/null || true
    [ -n "$LOOP" ] && losetup -d "$LOOP" 2>/dev/null || true
    [ "$LOADED" = 1 ] && rmmod nilfs2 || true
}
trap cleanup EXIT

# Everything that needs the nilfs2 module of the kernel this container runs
# on is under HOST=1.
if [ "$HOST" = 1 ]; then
    if ! grep -qw nilfs2 /proc/filesystems; then
        ko=$(find "/lib/modules/$KVER" -name 'nilfs2.ko*' 2>/dev/null | head -n 1)
        if [ -z "$ko" ]; then
            C=${CACHE:-$T/cache}
            mkdir -p "$C"
            if [ ! -d "$C/ext" ]; then
                (cd "$C" && apt-get download "linux-modules-extra-$KVER" &&
                    dpkg-deb -x linux-modules-extra-*.deb ext)
            fi
            ko=$(find "$C/ext" -name 'nilfs2.ko*' | head -n 1)
        fi
        case "$ko" in
        *.zst) zstd -dfq "$ko" -o "$T/nilfs2.ko" ;;
        *) cp "$ko" "$T/nilfs2.ko" ;;
        esac
        insmod "$T/nilfs2.ko"
        LOADED=1
    fi
fi

{
    echo "kernel $KVER, page size $(getconf PAGESIZE)"
    mkfs.nilfs2 -V 2>&1 | head -n 1
    dpkg-query -W nilfs-tools zstd
} >"$OUT/nilfs2_versions.txt"

# attach IMAGE [losetup options]
attach() {
    img=$1
    shift
    LOOP=$(losetup -f --show "$@" "$img")
}

# mount_rw: no mount helper and so no cleaner daemon: nothing is reclaimed behind our back.
mount_rw() {
    mount -i -t nilfs2 "$LOOP" "$M"
}

detach() {
    umount "$M" 2>/dev/null || true
    losetup -d "$LOOP"
    LOOP=
}

# One line per file below the mount point, as the kernel reports it:
# mode(hex) uid gid size nlink mtime ctime inode rdev-major(hex)
# rdev-minor(hex) 512-byte-blocks crc32-of-content path[<TAB>link target]
# The CRC is the zlib one (taken from a gzip trailer); "-" when not a
# regular file or too large to read through.
manifest() {
    (
        cd "$M" || exit 1
        find . -mindepth 1 -name 'raw-*' -prune -o -mindepth 1 -print | sort |
            while IFS= read -r p; do
                crc=-
                if [ -f "$p" ] && [ ! -L "$p" ] &&
                    [ "$(stat -c %s "$p")" -le 100000000 ]; then
                    crc=$(gzip -1c "$p" | tail -c 8 | od -An -tx4 | awk '{print $1}')
                fi
                line="$(stat -c '%f %u %g %s %h %Y %Z %i %t %T %b' "$p") $crc ${p#./}"
                if [ -L "$p" ]; then
                    printf '%s\t%s\n' "$line" "$(readlink "$p")"
                else
                    printf '%s\n' "$line"
                fi
            done
    )
}

# section LABEL CNO: header with statfs figures, then the manifest.
section() {
    echo "== $1 cno=$2 $(stat -f -c 'bsize=%S blocks=%b bfree=%f bavail=%a files=%c ffree=%d namelen=%l' "$M")"
    manifest
}

# expect IMAGE NAME: checkpoint list, then the tree of every snapshot and
# of the latest state, each read by the kernel from a read-only mount.
expect() {
    img=$1
    out=$OUT/$2_expect.txt
    attach "$img" -r
    # lscp talks to a mounted filesystem.
    mount -i -t nilfs2 -o ro "$LOOP" "$M"
    lscp -a "$LOOP" >"$T/lscp.txt"
    awk 'NR > 1 { print "cp", $1, $4, $6, $7 }' "$T/lscp.txt" >"$out"
    last=$(awk 'END { print $1 }' "$T/lscp.txt")
    section latest "$last" >"$T/latest.txt"
    umount "$M"
    for cno in $(awk 'NR > 1 && $4 == "ss" { print $1 }' "$T/lscp.txt"); do
        mount -i -t nilfs2 -o ro,cp="$cno" "$LOOP" "$M"
        section snapshot "$cno" >>"$out"
        umount "$M"
    done
    cat "$T/latest.txt" >>"$out"
    detach
}

pack() {
    zstd -19 -q -f "$1" -o "$OUT/$2.img.zst"
}

lines() {
    seq -f "$1 %08.0f" "$2" "$3"
}

name255=$(printf 'n%.0s' $(seq 1 255))
target200=$(printf 'dir/sub/%.0s' $(seq 1 25))

if [ "$HOST" = 1 ]; then
    # ---------------------------------------------------------------------------
    # main: 1 KiB blocks, 16-block segments. Three states: snapshot, snapshot,
    # latest, with plain checkpoints in between.
    # ---------------------------------------------------------------------------
    img=$T/main.img
    truncate -s 6M "$img"
    mkfs.nilfs2 -q -b 1024 -B 16 -L fstool-main "$img"
    attach "$img"
    mount_rw
    (
        cd "$M" || exit 1
        # 350 KiB: 342 blocks, a three-level B-tree at 63 pointers per node.
        lines 'line' 1 25000 >big.txt
        # Holes between and around data; 64 MiB apparent.
        printf 'head of the sparse file\n' >sparse.bin
        lines 'sparse-a' 1 100 | dd of=sparse.bin bs=1 seek=5000 conv=notrunc status=none
        lines 'sparse-b' 1 300 | dd of=sparse.bin bs=1024 seek=70000 conv=notrunc status=none
        printf 'tail' | dd of=sparse.bin bs=1 seek=67108860 conv=notrunc status=none
        # One block of data behind a terabyte of hole.
        printf 'far away\n' | dd of=far.bin bs=1024 seek=1073741824 conv=notrunc status=none
        : >empty
        mkdir -p dir/sub/deep many devices
        echo 'deep file, first version' >dir/sub/deep/file
        for i in $(seq 0 199); do
            n=$(printf 'f%03d' "$i")
            echo "$n" >"many/$n"
        done
        echo 'long name' >"$name255"
        ln -s big.txt link
        ln -s "$target200" longlink
        echo 'hard linked' >hard1
        ln hard1 hard2
        ln hard1 dir/hard3
        mknod devices/char c 4 5
        mknod devices/block b 259 70000
        mknod devices/bigchar c 4000 1048575
        mkfifo devices/fifo
        perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Local => "devices/sock", Listen => 1) or die'
        echo 'owned' >owned
        chown 1000:2000 owned
        chmod 4750 owned
        chmod 1777 many
        touch -d '2001-02-03 04:05:06 UTC' owned dir/sub
        echo 'only in the first snapshot' >only_in_a.txt
    )
    sync -f "$M"
    mkcp -s "$LOOP"
    (
        cd "$M" || exit 1
        echo 'between snapshots' >transient
    )
    sync -f "$M"
    mkcp "$LOOP"
    (
        cd "$M" || exit 1
        rm only_in_a.txt transient many/f00* many/f15*
        lines 'REWRITTEN' 1 500 | dd of=big.txt bs=1024 seek=100 conv=notrunc status=none
        lines 'appended' 1 2000 >>big.txt
        echo 'deep file, second version, longer than the first' >dir/sub/deep/file
        lines 'sparse-c' 1 50 | dd of=sparse.bin bs=1024 seek=30000 conv=notrunc status=none
        mv hard2 renamed
        rm hard1
        chmod 600 owned
        echo 'only in the second snapshot' >only_in_b.txt
        ln -sfn dir/sub link
    )
    sync -f "$M"
    mkcp -s "$LOOP"
    (
        cd "$M" || exit 1
        rm only_in_b.txt far.bin
        rm -r many
        lines 'third' 1 3000 >big.txt
        truncate -s 1048576 sparse.bin
        mkdir -p latest/dir
        echo 'only in the latest state' >latest/dir/file
        for i in $(seq 0 39); do
            echo "$i" >"latest/entry-with-a-rather-long-name-$i"
        done
    )
    sync -f "$M"
    detach
    expect "$img" nilfs2_main
    pack "$img" nilfs2_main

    # ---------------------------------------------------------------------------
    # dsync: an image taken from a live mount right after fdatasync, so the
    # rewritten blocks sit in a data-only log behind the newest super root. The
    # expectation comes from a copy that the kernel mounted and recovered.
    # ---------------------------------------------------------------------------
    img=$T/dsync.img
    truncate -s 2M "$img"
    mkfs.nilfs2 -q -b 1024 -B 16 -L fstool-dsync "$img"
    attach "$img"
    mount_rw
    lines 'before fdatasync' 1 400 >"$M/file"
    echo 'untouched' >"$M/other"
    sync -f "$M"
    lines 'AFTER FDATASYNC' 1 150 | dd of="$M/file" bs=1024 seek=2 conv=notrunc,fdatasync status=none
    cp "$img" "$T/dsync-crashed.img"
    detach
    cp "$T/dsync-crashed.img" "$T/dsync-recovered.img"
    attach "$T/dsync-recovered.img"
    mount -i -t nilfs2 "$LOOP" "$M"
    detach
    expect "$T/dsync-recovered.img" nilfs2_dsync
    pack "$T/dsync-crashed.img" nilfs2_dsync

    # ---------------------------------------------------------------------------
    # b2048 / b4096: the other block sizes this kernel (4 KiB pages) can mount.
    # ---------------------------------------------------------------------------
    for bs in 2048 4096; do
        img=$T/b$bs.img
        truncate -s 3M "$img"
        mkfs.nilfs2 -q -b "$bs" -B 16 -L "fstool-$bs" "$img"
        attach "$img"
        mount_rw
        (
            cd "$M" || exit 1
            lines "block size $bs" 1 12000 >tree.txt
            printf 'x' | dd of=holes.bin bs="$bs" seek=5 conv=notrunc status=none
            printf 'y' | dd of=holes.bin bs="$bs" seek=700 conv=notrunc status=none
            mkdir -p d/e
            for i in $(seq 0 99); do
                echo "$i" >"d/a-directory-entry-number-$i"
            done
            ln -s ../tree.txt d/e/up
            mknod d/null c 1 3
            # Not UTF-8; left out of the manifest and checked by name.
            echo 'raw' >"$(printf 'raw-\377\376')"
        )
        sync -f "$M"
        mkcp -s "$LOOP"
        rm "$M/tree.txt"
        lines "second $bs" 1 300 >"$M/tree.txt"
        sync -f "$M"
        detach
        expect "$img" "nilfs2_b$bs"
        pack "$img" "nilfs2_b$bs"
    done
fi

# ---------------------------------------------------------------------------
# Variants stock mkfs.nilfs2 cannot make: nilfs-utils v2.2.9 rebuilt twice,
# each with a one-line change.
#   mkfs256: `struct nilfs_inode` padded to 256 bytes, so s_inode_size is
#            256 (and s_checkpoint_size 320, and the super root is laid out
#            accordingly); the kernel honours all three.
#   mkfs64k: the "block size <= page size of this host" check raised to
#            64 KiB, i.e. what the stock tool accepts on a 64 KiB-page host.
# ---------------------------------------------------------------------------
C=${CACHE:-$T/cache}
mkdir -p "$C"
if [ ! -x "$C/mkfs256" ] || [ ! -x "$C/mkfs64k" ]; then
    apt-get install -y -qq git ca-certificates build-essential autoconf automake \
        libtool pkg-config uuid-dev libblkid-dev libmount-dev libselinux1-dev >/dev/null
    for variant in mkfs256 mkfs64k; do
        src=$T/src-$variant
        git clone -q --depth 1 --branch v2.2.9 \
            https://github.com/nilfs-dev/nilfs-utils.git "$src"
        case $variant in
        mkfs256)
            h=$(grep -rl '__le32[[:space:]]*i_pad;' --include='*.h' "$src" | head -n 1)
            sed -i 's/\(__le32[[:space:]]*i_pad;\)/\1\n\t__le64\ti_fstool_pad[16];/' "$h"
            ;;
        mkfs64k)
            sed -i 's/blocksize > sysconf(_SC_PAGESIZE)/blocksize > 65536/' \
                "$src/sbin/mkfs/mkfs.c"
            ;;
        esac
        (cd "$src" && ./autogen.sh && ./configure --disable-shared --enable-static &&
            make -j4) >"$T/build-$variant.log" 2>&1
        cp "$src/sbin/mkfs/mkfs.nilfs2" "$C/$variant"
    done
fi

# ---------------------------------------------------------------------------
# b8192 .. b65536 and inode256: what the kernel of this container cannot
# mount (block sizes above its page size) or need not (inode256). Formatted
# here by mkfs64k / mkfs256, then populated and read back by Ubuntu's
# 64 KiB-page arm64 kernel (linux-image-unsigned-*-generic-64k and its
# unmodified nilfs2.ko) booted in qemu-system-aarch64 (TCG) with a busybox
# initramfs. The images are the guest's virtio disks; no loop device is
# involved and nothing is mounted outside the guest.
# ---------------------------------------------------------------------------
K64=${K64:-$KVER-64k}
apt-get install -y -qq --no-install-recommends qemu-system-arm busybox-static cpio >/dev/null
if [ ! -d "$C/k64" ]; then
    mkdir -p "$C/k64.tmp"
    (cd "$C/k64.tmp" &&
        apt-get download "linux-image-unsigned-$K64" "linux-modules-$K64" &&
        for deb in *.deb; do dpkg-deb -x "$deb" .; done && rm -f ./*.deb)
    mv "$C/k64.tmp" "$C/k64"
fi

R=$T/initramfs
mkdir -p "$R/bin" "$R/proc" "$R/sys" "$R/dev" "$R/tmp" "$R/etc" "$R/usr/bin"
cp /bin/busybox "$R/bin/busybox"
ln -sf busybox "$R/bin/sh"
zstd -dfq "$(find "$C/k64/lib/modules" -name 'nilfs2.ko.zst')" -o "$R/nilfs2.ko"
# mkcp and lscp with the shared objects they load.
for tool in mkcp lscp; do
    cp "$(command -v $tool)" "$R/usr/bin/$tool"
    ldd "$(command -v $tool)" | grep -o '/[^ ]*' | while read -r lib; do
        mkdir -p "$R$(dirname "$lib")"
        cp -L "$lib" "$R$lib"
    done
done
cat >"$R/init" <<'INIT'
#!/bin/sh
/bin/busybox --install -s /bin
export PATH=/bin:/usr/bin LC_ALL=C
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
# libnilfs takes a POSIX semaphore.
mkdir -p /dev/shm
mount -t tmpfs shm /dev/shm
ln -s /proc/mounts /etc/mtab
trap 'echo "guest: exit $?"; poweroff -f' EXIT
set -eu
for w in $(cat /proc/cmdline); do
    case $w in
    fstool_epoch=*) date -s "@${w#*=}" >/dev/null ;;
    esac
done
insmod /nilfs2.ko
M=/tmp/m
OUT=/tmp/out
mkdir -p $M $OUT

lines() {
    awk -v p="$1" -v a="$2" -v b="$3" \
        'BEGIN { for (i = a; i <= b; i++) printf "%s %08d\n", p, i }'
}

# Same format as the container side of this script. Emulation makes every
# process costly, so there is one `stat` per file and the CRC pipeline runs
# only for regular files with content (mode 8xxx, size > 0); an empty file
# has the CRC of no data.
manifest() {
    (
        cd "$M" || exit 1
        find . -mindepth 1 | sort |
            while IFS= read -r p; do
                # shellcheck disable=SC2046
                set -- $(stat -c '%f %u %g %s %h %Y %Z %i %t %T %b' "$p")
                crc=-
                case $1 in
                8*)
                    if [ "$4" = 0 ]; then
                        crc=00000000
                    else
                        crc=$(gzip -1c "$p" | tail -c 8 | od -An -tx4 | awk '{print $1}')
                    fi
                    ;;
                esac
                line="$* $crc ${p#./}"
                case $1 in
                a*) printf '%s\t%s\n' "$line" "$(readlink "$p")" ;;
                *) printf '%s\n' "$line" ;;
                esac
            done
    )
}

section() {
    echo "== $1 cno=$2 $(stat -f -c 'bsize=%S blocks=%b bfree=%f bavail=%a files=%c ffree=%d namelen=%l' "$M")"
    manifest
}

# expect_guest DEVICE NAME: as `expect` on the container side.
expect_guest() {
    out=$OUT/$2_expect.txt
    mount -t nilfs2 -o ro "$1" $M
    lscp -a "$1" >/tmp/lscp.txt
    awk 'NR > 1 { print "cp", $1, $4, $6, $7 }' /tmp/lscp.txt >"$out"
    last=$(awk 'END { print $1 }' /tmp/lscp.txt)
    section latest "$last" >/tmp/latest.txt
    umount $M
    for cno in $(awk 'NR > 1 && $4 == "ss" { print $1 }' /tmp/lscp.txt); do
        mount -t nilfs2 -o ro,cp="$cno" "$1" $M
        section snapshot "$cno" >>"$out"
        umount $M
    done
    cat /tmp/latest.txt >>"$out"
}

# Device, block size, files in directory `d`. With 64 KiB blocks this
# kernel (6.8.0-100-generic-64k) keeps only the first block of a directory:
# entries past it are neither listed nor written, without any error, so
# that image gets a directory that fits in one block.
set -- vda 8192 3000 vdb 16384 3000 vdc 32768 3000 vdd 65536 1200
while [ $# -gt 0 ]; do
    dev=/dev/$1
    bs=$2
    entries=$3
    shift 3
    echo "guest: $dev, $bs-byte blocks, $(awk '/Hugepagesize|^Mapped/' /proc/meminfo | tr -s ' \n' ' ')"
    mount -t nilfs2 "$dev" $M
    (
        cd $M || exit 1
        # More than six blocks at any of these sizes: a B-tree.
        lines "block size $bs" 1 22000 >tree.txt
        printf 'x' | dd of=holes.bin bs="$bs" seek=5 conv=notrunc 2>/dev/null
        printf 'y' | dd of=holes.bin bs="$bs" seek=40 conv=notrunc 2>/dev/null
        # Empty files: several directory blocks where the count is 3000.
        mkdir -p d/e
        i=0
        while [ $i -lt "$entries" ]; do
            : >d/a-directory-entry-number-$i
            i=$((i + 1))
        done
        ln -s ../tree.txt d/e/up
        mknod d/null c 1 3
    )
    sync
    mkcp -s "$dev"
    # The kernel must list what was created (see the note above).
    listed=$(ls $M/d | wc -l)
    if [ "$listed" != $((entries + 2)) ]; then
        echo "guest: $dev lists $listed of $((entries + 2)) entries in d"
        exit 1
    fi
    (
        cd $M || exit 1
        # Whole directory blocks become one empty record each.
        rm d/a-directory-entry-number-1???
        if [ "$entries" -gt 2000 ]; then
            rm d/a-directory-entry-number-2???
        fi
        rm tree.txt
        lines "second $bs" 1 300 >tree.txt
    )
    sync
    umount $M

    expect_guest "$dev" "nilfs2_b$bs"
done

# inode256 (formatted by mkfs256): 256-byte inodes, 1 KiB blocks.
dev=/dev/vde
echo "guest: $dev, 256-byte inodes"
mount -t nilfs2 "$dev" $M
(
    cd $M || exit 1
    lines 'wide inodes' 1 2000 >tree.txt
    mkdir -p a/b
    i=0
    while [ $i -lt 60 ]; do
        echo $i >a/file-$i
        i=$((i + 1))
    done
    ln -s tree.txt sym
    mknod a/b/tty c 5 0
)
sync
mkcp -s "$dev"
echo 'after the snapshot' >$M/later
rm $M/a/file-7
sync
umount $M
expect_guest "$dev" nilfs2_inode256
getconf PAGESIZE >$OUT/pagesize 2>/dev/null || true
uname -r >$OUT/guest-kernel
tar -cf /dev/vdf -C $OUT .
sync
echo "guest: done"
INIT
chmod +x "$R/init"
(cd "$R" && find . | cpio -o -H newc 2>/dev/null | gzip -1) >"$T/initramfs.gz"

drives=
for spec in 8192:12M 16384:16M 32768:32M 65536:48M; do
    bs=${spec%:*}
    img=$T/b$bs.img
    truncate -s "${spec#*:}" "$img"
    "$C/mkfs64k" -q -b "$bs" -B 16 -L "fstool-$bs" "$img"
    drives="$drives -drive file=$img,format=raw,if=virtio"
done
# inode256, the fifth disk: 32-block segments, because the initial log of
# wide inodes outgrows 16 blocks.
truncate -s 2M "$T/inode256.img"
"$C/mkfs256" -q -b 1024 -B 32 -L fstool-inode256 "$T/inode256.img"
drives="$drives -drive file=$T/inode256.img,format=raw,if=virtio"
truncate -s 16M "$T/guest-out.img"
# shellcheck disable=SC2086
timeout 2400 qemu-system-aarch64 -M virt -cpu max -m 1536 -nographic -no-reboot -nic none \
    -kernel "$C/k64/boot/vmlinuz-$K64" -initrd "$T/initramfs.gz" \
    -append "console=ttyAMA0 panic=-1 loglevel=4 fstool_epoch=$(date +%s)" \
    $drives -drive "file=$T/guest-out.img,format=raw,if=virtio" </dev/null |
    tee "$T/qemu.log" | grep -a 'guest:\|NILFS\|rror' || true
grep -aq 'guest: done' "$T/qemu.log" || {
    tail -n 40 "$T/qemu.log"
    # KEEP: a directory that receives the images of a failed guest run.
    if [ -n "${KEEP:-}" ]; then
        for kept in "$T"/b*.img "$T/inode256.img"; do
            zstd -3 -q -f "$kept" -o "$KEEP/$(basename "$kept").failed.zst"
        done
    fi
    exit 1
}
mkdir -p "$T/guest-out"
tar -xf "$T/guest-out.img" -C "$T/guest-out"
echo "guest kernel $(cat "$T/guest-out/guest-kernel"), qemu $(qemu-system-aarch64 --version | head -n 1)" \
    >>"$OUT/nilfs2_versions.txt"
for bs in 8192 16384 32768 65536; do
    # Thousands of near-identical lines: committed compressed.
    zstd -19 -q -f "$T/guest-out/nilfs2_b${bs}_expect.txt" -o "$OUT/nilfs2_b${bs}_expect.txt.zst"
    pack "$T/b$bs.img" "nilfs2_b$bs"
done
cp "$T/guest-out/nilfs2_inode256_expect.txt" "$OUT/"
pack "$T/inode256.img" nilfs2_inode256

ls -l "$OUT"
tar -C "$OUT" -cf - . >&3

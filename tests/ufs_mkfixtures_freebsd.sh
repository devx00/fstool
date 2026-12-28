#!/bin/sh
# Build the FreeBSD-made fixtures of tests/ufs.rs: filesystems written by
# a real FreeBSD kernel and newfs (UFS1; UFS2 with soft-updates journal,
# extended attributes and a snapshot; UFS2 left unclean).
#
# This script runs as root INSIDE a FreeBSD 14.5-RELEASE guest
# (FreeBSD-14.5-RELEASE-arm64-aarch64-ufs.raw from download.freebsd.org),
# emulated by QEMU 11.1.3 without acceleration. QEMU only reads and writes
# ordinary files; nothing is attached to or mounted on the host. The guest
# sees the fixtures as blank virtio disks:
#
#   truncate -s 4m a.img; truncate -s 32m b.img c.img; truncate -s 4m out.img
#   tar cf script.tar ufs_mkfixtures_freebsd.sh; truncate -s 1m script.tar
#   qemu-system-aarch64 -M virt -accel tcg -cpu cortex-a72 -smp 2 -m 2048 \
#       -bios edk2-aarch64-code.fd -nographic -nic none \
#       -drive if=none,id=d0,file=fbsd.raw,format=raw,snapshot=on \
#       -device virtio-blk-pci,drive=d0 \
#       ... the same pair for a.img, b.img, c.img, script.tar, out.img,
#           with cache=writethrough and without snapshot=on
#
# and, on the serial console, logged in as root:
#
#   mkdir /tmp/x; cd /tmp/x; tar xf /dev/vtbd4
#   sh ufs_mkfixtures_freebsd.sh > out.txt 2>&1; tar cf /dev/vtbd5 out.txt
#
# QEMU is then killed (not shut down) so that c.img stays mounted and
# unclean. out.txt carries the `stat` and `df` reports the tests quote.
#
#   zstd -19 a.img -o ufs_fbsd_ufs1.img.zst
#   zstd -19 b.img -o ufs_fbsd_ufs2.img.zst
#   zstd -19 c.img -o ufs_fbsd_dirty.img.zst
set -x
uname -a
populate() {
    cd /mnt || exit 1
    printf 'hello freebsd\n' > hello.txt
    awk 'BEGIN{for(i=0;i<625;i++) printf "%07d\n", i}' > frag.bin
    awk 'BEGIN{for(i=0;i<6400;i++) printf "%07d\n", i}' > indirect.bin
    mkdir -p dir/sub
    printf 'deep\n' > dir/sub/leaf
    ln hello.txt dir/hard
    ln -s hello.txt short-link
    ln -s "/long/$(jot -b e -s '' 200)" long-link
    mkfifo fifo
    mknod cdev c 1 3 || mknod cdev c 0x103
    printf 'owned\n' > owned
    chown 1001:2002 owned
    chmod 4750 owned
    printf 'locked\n' > locked
    chflags uchg locked
    touch -t 200102030405.06 hello.txt
    # Markers at chosen blocks, holes everywhere else: direct, single,
    # double and triple indirect ($1 = first block of the triple tree).
    for blk in 0 20 1500 $(($1 + 7)); do
        printf 'marker %d\n' $blk | dd of=sparse.bin bs=4096 seek=$blk conv=notrunc 2>/dev/null
    done
    # A hole in the middle of the direct blocks.
    printf 'tail\n' | dd of=holed.bin bs=4096 seek=3 2>/dev/null
    cd /
}
report() {
    cd /mnt || exit 1
    echo "== report $1"
    find . -exec stat -f '%N|%HT|%p|%u|%g|%z|%b|%l|%i|%r|%m|%Fm|%B|%FB|%f|%Y' {} +
    for f in hello.txt frag.bin indirect.bin holed.bin dir/sub/leaf; do echo "md5 $f $(md5 -q $f)"; done
    df -i /mnt
    cd /
}

newfs -O1 -b 4096 -f 512 -L fbsdufs1 /dev/vtbd1 || exit 1
mount /dev/vtbd1 /mnt || exit 1
populate 1049612
report ufs1
umount /mnt
dumpfs /dev/vtbd1 | head -30

newfs -O2 -U -j -b 4096 -f 512 -L fbsdufs2 /dev/vtbd2 || exit 1
mount /dev/vtbd2 /mnt || exit 1
populate 262668
cd /mnt
setextattr user comment 'hello attr' hello.txt
setextattr user second 'two' hello.txt
setextattr system sysattr 'system value' hello.txt
setextattr user empty '' hello.txt
# Larger than one 4096-byte block: the attribute area takes both slots.
awk 'BEGIN{for(i=0;i<750;i++) printf "%07d\n", i}' > /tmp/bigattr
setextattr -i user big hello.txt < /tmp/bigattr
setextattr user dirattr 'on a directory' dir
setextattr -h user linkattr 'on a symlink' short-link
lsextattr user hello.txt dir; lsextattr -h user short-link; lsextattr system hello.txt
getextattr user comment hello.txt; getextattr -q user big hello.txt | md5
mkdir .snap
mksnap_ffs /mnt/.snap/s1; echo "mksnap rc=$?"
cd /
report ufs2
umount /mnt
dumpfs /dev/vtbd2 | head -40

newfs -O2 -U -j -b 4096 -f 512 -L dirty /dev/vtbd3 || exit 1
mount /dev/vtbd3 /mnt || exit 1
populate 262668
sync; sleep 40; sync
report dirty
# Unsynced work for the journal; the disk stays mounted when the VM dies.
printf 'late\n' > /mnt/late.txt
rm /mnt/dir/sub/leaf
mkdir /mnt/newdir
sleep 3
echo ALL-DONE

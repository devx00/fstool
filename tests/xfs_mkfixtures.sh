#!/bin/bash
# Builds the fixtures of tests/xfs.rs. Runs INSIDE a privileged Linux
# container (never on a macOS host): it loads the xfs module, loop-mounts
# images kept in the container's own filesystem, and copies the compressed
# images and their manifests to /out.
#
#   docker build -t xfsfix - <<'EOF'
#   FROM debian:trixie-slim
#   RUN apt-get update && apt-get install -y --no-install-recommends \
#       xfsprogs attr python3 kmod xz-utils util-linux coreutils
#   EOF
#   docker run --rm --privileged -v /lib/modules:/lib/modules:ro \
#       -v "$PWD/tests":/scripts:ro -v "$PWD/tests":/out xfsfix \
#       bash /scripts/xfs_mkfixtures.sh [all|v5|v4|v4ft|rt]
set -euo pipefail
modprobe xfs
export TEST_DIR=1 TEST_DEV=1 QA_CHECK_FS=1   # lets mkfs.xfs >= 5.19 make < 300 MiB filesystems
W=/build; mkdir -p $W /mnt/x; cd $W || exit 1
which=${1:-all}
cleanup() { umount /mnt/x 2>/dev/null || true; for l in $(losetup -a | grep "/build/" | cut -d: -f1); do losetup -d $l || true; done; }
trap cleanup EXIT

build() { # name profile size mkfs-args...
  local name=$1 profile=$2 size=$3; shift 3
  rm -f $name.img; truncate -s $size $name.img
  mkfs.xfs -f -q "$@" $name.img
  local lo; lo=$(losetup --find --show $name.img)
  mount -t xfs -o noatime $lo /mnt/x
  python3 /scripts/xfs_populate.py fill /mnt/x $profile
  if [ "$profile" = v5 ]; then sparse_inodes; fi
  umount /mnt/x
  mount -t xfs -o ro,norecovery $lo /mnt/x 2>/dev/null || mount -t xfs -o ro $lo /mnt/x
  python3 /scripts/xfs_populate.py manifest /mnt/x $profile /out/$name.manifest
  umount /mnt/x; losetup -d $lo
  info $name
  echo "xz size with the used log: $(xz -9e -c $name.img | wc -c)"
  xfs_db -x -c "logformat -c 9" $name.img >/dev/null   # a clean log of zeros compresses away
  xfs_repair -n -o force_geometry $name.img >/dev/null 2>&1 && echo "repair after logformat: clean" || echo "repair after logformat: COMPLAINS"
  xz -9e -k -f $name.img; cp $name.img.xz /out/
  ls -l $name.img.xz /out/$name.manifest
}

sparse_inodes() {
  # Fill the filesystem, then free 31-block pieces (room for an aligned 16-block sparse chunk): new inode chunks
  # (32 blocks) can only be allocated sparse.
  mkdir /mnt/x/spino
  xfs_io -x -c "resblks 0" /mnt/x >/dev/null
  local free; free=$(( $(stat -f -c '%a*%S' /mnt/x) ))
  xfs_io -f -c "falloc 0 $(( free - 1500000 ))" /mnt/x/filler
  dd if=/dev/zero of=/mnt/x/filler2 bs=65536 conv=fsync 2>/dev/null || true
  # Direct I/O leaves no speculative preallocation to be handed back.
  dd if=/dev/zero of=/mnt/x/filler2b bs=1024 oflag=direct 2>/dev/null || true
  sync
  local args=() sz; sz=$(stat -c %s /mnt/x/filler)
  for ((o=0; o+31744<=sz; o+=65536)); do args+=(-c "fpunch $o 31744"); done
  xfs_io "${args[@]}" /mnt/x/filler
  sync
  xfs_spaceman -c "freesp -s" /mnt/x | tail -12
  # The first few hundred use up what whole-chunk space is left.
  for i in $(seq 0 1099); do : > /mnt/x/spino/$(printf 's%05d_' $i); done
  sync
  rm -f /mnt/x/filler /mnt/x/filler2 /mnt/x/filler2b
}

info() {
  local img=$1.img
  echo "== $1"; xfs_db -r -c "sb 0" -c "p versionnum features2 features_incompat features_ro_compat rblocks dblocks blocksize dirblklog inodesize" $img
  for path in / /sf /blockdir /leafdir /nodedir /btdir /files/frag /attrs/short /attrs/leaf /attrs/node /attrs/deep /attrs/remote /attrs/btfork /links/remote /files/prealloc /spino; do
    echo "-- $path: $(xfs_db -r -c "path $path" -c "p core.version" -c "p core.format" -c "p core.aformat" -c "p core.nextents" -c "p core.naextents" -c "p core.forkoff" -c "p core.flags2" -c "p u3.bmbt.level" -c "p u.bmbt.level" -c "p a.bmbt.level" $img 2>&1 | grep -v "not found\|no current" | tr '\n' ' ')"
  done
  xfs_db -r -c "path /attrs/deep" -c "ablock 0" -c "p hdr.level" -c "p nhdr.level" $img 2>&1 | { grep -v "not found" || true; } | tr '\n' ' ' || true; echo
  for ag in 0 1; do
    echo "inobt ag $ag: $(xfs_db -r -c "agi $ag" -c "addr root" -c "p" $img 2>&1 | grep "^level\|^[0-9]*:\[[0-9]*,0x[0-9a-f]*[1-9a-f]" | tr '\n' ' ')"
    for i in 1 2 3 4 5 6 7 8; do xfs_db -r -c "agi $ag" -c "addr root" -c "addr ptrs[$i]" -c "p recs" $img 2>/dev/null | grep -o "holemask:0x[0-9a-f]*[1-9a-f][0-9a-f]*" | sort | uniq -c | head -3 || true; done
  done
  xfs_repair -n -o force_geometry $img >/dev/null 2>&1 && echo "repair: clean" || echo "repair: COMPLAINS"
}

case $which in all|v5)
build xfs_v5 v5 40m -b size=1024 -n size=4096 -m crc=1,reflink=1,bigtime=1,inobtcount=1,rmapbt=0,finobt=1 -i size=512,nrext64=1,sparse=1 -d agcount=2 -L v5fix ;; esac
case $which in all|v4)
build xfs_v4 v4 34m -b size=512 -n size=4096,ftype=0 -m crc=0 -i size=256 -d agcount=2 -L v4fix ;; esac
case $which in all|v4ft)
build xfs_v4ft v4ft 20m -b size=4096 -n size=8192,ftype=1 -m crc=0 -i size=256 -L v4ftfix ;; esac
case $which in all|rt)
  rm -f xfs_rt.img rtdev.img; truncate -s 20m xfs_rt.img; truncate -s 4m rtdev.img
  mkfs.xfs -f -q -b size=4096 -m crc=1,reflink=0 -r rtdev=rtdev.img,extsize=4096 -L rtfix xfs_rt.img
  lo=$(losetup --find --show xfs_rt.img); lr=$(losetup --find --show rtdev.img)
  mount -t xfs -o noatime,rtdev=$lr $lo /mnt/x
  echo "on the data device" > /mnt/x/normal.txt
  xfs_io -f -c "chattr +r" -c "pwrite -q -S 0x52 0 20000" -c fsync /mnt/x/realtime.bin
  mkdir /mnt/x/dir; echo nested > /mnt/x/dir/nested.txt
  sync; xfs_io -c "lsattr" /mnt/x/realtime.bin
  umount /mnt/x; losetup -d $lo; losetup -d $lr
  xfs_db -r -c "sb 0" -c "p rblocks rextsize versionnum" xfs_rt.img
  xfs_db -r -c "path /realtime.bin" -c "p core.flags core.format core.size" xfs_rt.img | tr '\n' ' '; echo
  xz -9e -k -f xfs_rt.img; cp xfs_rt.img.xz /out/; ls -l xfs_rt.img.xz
;; esac
mkfs.xfs -V; uname -r

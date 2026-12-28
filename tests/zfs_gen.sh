#!/bin/bash
# Builds the tests/zfs_* fixtures with real OpenZFS on file vdevs.
set -eux
modprobe zfs; for p in $(zpool list -H -o name); do zpool destroy -f $p; done
rm -rf /zfs2fx/*; mkdir -p /mnt; cd /zfs2fx || exit 1
P=/sys/module/zfs/parameters
text() { python3 -c 'import sys; t,n=sys.argv[1],int(sys.argv[2]); sys.stdout.write("".join(f"{t} line {i:06d}\n" for i in range(n)))' "$1" "$2"; }
rnd() { python3 -c '
import sys
x,n=int(sys.argv[1]),int(sys.argv[2]); o=bytearray()
for _ in range(n):
    x=(x*1103515245+12345)&0xffffffff; o.append((x>>16)&0xff)
sys.stdout.buffer.write(o)' "$1" "$2"; }
mix() { for k in 0 1 2 3 4 5 6 7; do rnd $k 700; head -c 3000 /dev/zero; done; }
xattr() { python3 -c 'import os,sys; os.setxattr(sys.argv[1], sys.argv[2], sys.argv[3].encode(), follow_symlinks=False)' "$@"; }
longnames() { # dir target count
  python3 -c '
import os,sys
d,t,n=sys.argv[1],sys.argv[2],int(sys.argv[3])
for i in range(n): os.link(t, os.path.join(d, f"entry-{i:05d}-" + "n"*48))' "$@"; }
mkpool() { name=$1; shift; zpool create -o cachefile=none -O atime=off -O mountpoint=/mnt/$name "$@"; }
done_pool() { zpool sync $1; zpool export $1; }

################ single ################
truncate -s 64M single.img
mkpool tank -o ashift=9 tank /zfs2fx/single.img
R=/mnt/tank
printf 'hello zfs\n' > $R/hello.txt
touch -d @1000000000 $R/hello.txt
mkdir -p $R/dir/sub; printf 'deep\n' > $R/dir/sub/deep.txt
text root 3000 > $R/text.txt
python3 -c 'print("A"*2000, end="")' > $R/emb.txt
ln -s hello.txt $R/link
ln -s "$(python3 -c 'print("long/"*60, end="")')" $R/longlink
ln $R/hello.txt $R/hard.txt
mknod $R/chr c 5 1; mknod $R/blk b 7 300; mkfifo $R/fifo
python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.bind("/mnt/tank/sock")'
printf 'suid\n' > $R/suid; chmod 4755 $R/suid
printf 'own\n' > $R/own.txt; chown 1000:2000 $R/own.txt; chmod 640 $R/own.txt
python3 -c '
f=open("/mnt/tank/holes.bin","wb"); f.write(b"START"); f.seek(1<<20); f.write(b"MIDDLE"); f.seek(5*(1<<20)-3); f.write(b"END"); f.close()'
xattr $R/hello.txt user.dirattr 'stored in the xattr directory'
xattr $R/dir user.ondir yes
mkdir $R/bigdir; printf 'target\n' > $R/bigdir/target; longnames $R/bigdir $R/bigdir/target 300
# Two names whose ZAP hashes collide in the 28 bits a directory uses, whatever its salt.
printf 'first\n' > $R/bigdir/coll-guezxztplx; printf 'second\n' > $R/bigdir/coll-yozbypahzx
mkdir $R/middir; for i in $(seq 1 40); do ln $R/bigdir/target $R/middir/f$i; done

zfs create -o recordsize=512 -o compression=off tank/rs512
python3 -c '
import sys
f=open("/mnt/tank/rs512/deep.bin","wb")
f.write("".join(f"rs512 line {i:06d}\n" for i in range(1000)).encode())
f.seek(700000000); f.write(b"DEEP"); f.close()'
zfs create -o xattr=sa tank/xsa
printf 'x\n' > $R/xsa/f; xattr $R/xsa/f user.small v; xattr $R/xsa/f user.big "$(python3 -c 'print("B"*300, end="")')"
ln -s "$(python3 -c 'print("spill/"*40, end="")')" $R/xsa/longlink; xattr $R/xsa/longlink trusted.onlink l
zfs create -o xattr=sa -o dnodesize=2k tank/bigdn
printf 'y\n' > $R/bigdn/f; for i in 1 2 3 4 5; do xattr $R/bigdn/f user.k$i "$(python3 -c "print('$i'*200, end='')")"; done
zfs create -o casesensitivity=insensitive tank/ci
printf 'ci\n' > $R/ci/File.TXT; longnames $R/ci $R/ci/File.TXT 30
zfs create -o normalization=formD tank/norm
printf 'norm\n' > "$R/norm/caf$(printf '\xc3\xa9').txt"; longnames $R/norm "$R/norm/caf$(printf '\xc3\xa9').txt" 30
if zfs create -o version=4 tank/zplv4; then
  printf 'legacy znode\n' > $R/zplv4/old.txt; ln -s old.txt $R/zplv4/lnk
  ln -s "$(python3 -c 'print("legacy/"*40, end="")')" $R/zplv4/longlnk
  xattr $R/zplv4/old.txt user.legacy dirbased; mkdir $R/zplv4/d; mknod $R/zplv4/chr c 1 3
fi
zfs get -H -o name,property,value all tank > /zfs2fx/props_single.txt
zpool get -H all tank > /zfs2fx/zpool_single.txt
ls -lanR --time-style=+%s /mnt/tank > /zfs2fx/ls_single.txt
done_pool tank
python3 /clean.py tank stripe /zfs2fx/single.img

################ algos ################
truncate -s 64M algos.img
mkpool algos -o ashift=9 -O redundant_metadata=none algos /zfs2fx/algos.img
R=/mnt/algos
for c in lzjb gzip-1 gzip-9 zle lz4 zstd zstd-19 off; do
  d=c_$(echo $c | tr -d -)
  zfs create -o compression=$c algos/$d
  text $d 1000 > $R/$d/data.txt; mix > $R/$d/mix.bin
done
for k in fletcher2 fletcher4 sha256 sha512 skein edonr blake3; do
  zfs create -o checksum=$k algos/k_$k
  text k_$k 300 > $R/k_$k/data.txt; mkdir $R/k_$k/d; printf '%s\n' $k > $R/k_$k/d/name.txt
done
done_pool algos
python3 /clean.py algos stripe /zfs2fx/algos.img

################ extra ################
truncate -s 64M extra.img
mkpool pond -o ashift=9 pond /zfs2fx/extra.img
R=/mnt/pond
printf 'pond root\n' > $R/root.txt
zfs create -o recordsize=16M -o compression=zstd pond/big
python3 -c '
line=(b"big block pattern "*4)[:63]+b"\n"; mib=line*16384
f=open("/mnt/pond/big/big.bin","wb")
for i in range(20): f.write(b"MiB%04d.........." [:16] % i + mib[16:])
f.close()'
zfs create -o compression=off pond/gang
cat $P/metaslab_force_ganging $P/metaslab_force_ganging_pct || true
echo 100 > $P/metaslab_force_ganging_pct; echo 16384 > $P/metaslab_force_ganging
text gang 6000 > $R/gang/gang.txt; zpool sync pond
echo 16777217 > $P/metaslab_force_ganging; echo 3 > $P/metaslab_force_ganging_pct
zfs create -o copies=2 -o compression=off pond/copies2
text ditto 500 > $R/copies2/ditto.txt
zfs create pond/snap
printf 'version one\n' > $R/snap/a.txt; printf 'only in s1\n' > $R/snap/b.txt
zfs snapshot pond/snap@s1
printf 'version two\n' > $R/snap/a.txt; rm $R/snap/b.txt; printf 'new\n' > $R/snap/c.txt
zfs snapshot pond/snap@s2
printf 'version three\n' > $R/snap/a.txt
zfs clone pond/snap@s1 pond/clone
printf 'clone version\n' > $R/clone/a.txt; printf 'clone only\n' > $R/clone/clone.txt
zfs create -V 1M -o volblocksize=4096 -o compression=lz4 pond/vol
sleep 1; zd=$(ls /sys/block | grep '^zd' | head -1); mknod /dev/zvtmp b $(tr : ' ' < /sys/block/$zd/dev)
python3 -c '
f=open("/dev/zvtmp","r+b")
f.write("".join(f"vol line {i:06d}\n" for i in range(2000)).encode()); f.seek(900000); f.write(b"VOLEND"); f.flush()
import os; os.fsync(f.fileno()); f.close()'
rm /dev/zvtmp
zpool sync pond
dobj=$(stat -c %i $R/copies2/ditto.txt); gobj=$(stat -c %i $R/gang/gang.txt)
zfs list -t all -o name,type,origin,encryption,keyformat,guid,creation -Hp -r pond > /zfs2fx/list_extra.txt
ls -lanR --time-style=+%s /mnt/pond > /zfs2fx/ls_extra.txt
done_pool pond
python3 /clean.py pond stripe /zfs2fx/extra.img
zdb -e -p /zfs2fx -ddddd pond/copies2 $dobj > /zfs2fx/zdb_ditto.txt 2>&1 || true
zdb -e -p /zfs2fx -ddddd pond/gang $gobj > /zfs2fx/zdb_gang.txt 2>&1 || true

################ crypt ################
truncate -s 64M crypt.img
mkpool vault -o ashift=9 vault /zfs2fx/crypt.img
R=/mnt/vault
printf 'vault root\n' > $R/root.txt
python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(32)))' > /zfs2fx/raw.key
python3 -c 'print("a5"*32, end="")' > /zfs2fx/hex.key
printf 'correct horse battery' > /zfs2fx/pass.key
fill() { d=$1; printf 'secret of %s\n' "$(basename $d)" > $d/secret.txt; mkdir $d/dir; text enc 400 > $d/dir/inner.txt
  ln -s secret.txt $d/lnk; ln -s "$(python3 -c 'print("enc/"*50, end="")')" $d/longlnk
  xattr $d/secret.txt user.enc hidden
  python3 -c 'import sys; f=open(sys.argv[1]+"/sparse.bin","wb"); f.seek(300000); f.write(b"TAIL"); f.close()' $d; }
zfs create -o encryption=aes-256-gcm -o keyformat=passphrase -o pbkdf2iters=100000 -o keylocation=file:///zfs2fx/pass.key -o xattr=sa vault/enc_pass
fill $R/enc_pass
zfs create vault/enc_pass/child; printf 'inherited key\n' > $R/enc_pass/child/c.txt
zfs create -o encryption=aes-256-ccm -o keyformat=raw -o keylocation=file:///zfs2fx/raw.key vault/enc_raw; fill $R/enc_raw
zfs create -o encryption=aes-128-ccm -o keyformat=hex -o keylocation=file:///zfs2fx/hex.key vault/enc_hex; fill $R/enc_hex
for s in aes-192-ccm aes-128-gcm aes-192-gcm; do
  zfs create -o encryption=$s -o keyformat=raw -o keylocation=file:///zfs2fx/raw.key vault/e_$(echo $s | tr -d -)
  printf 'suite %s\n' $s > $R/e_$(echo $s | tr -d -)/s.txt
done
zfs list -t all -o name,type,encryption,keyformat,guid -Hp -r vault > /zfs2fx/list_crypt.txt
done_pool vault
python3 /clean.py vault stripe /zfs2fx/crypt.img

################ old pool versions ################
old() { R=$1; printf 'old pool\n' > $R/f.txt; mkdir -p $R/d/e; text $2 500 > $R/d/e/t.txt; ln -s f.txt $R/lnk
  ln -s "$(python3 -c 'print("old/"*50, end="")')" $R/longlnk; mknod $R/chr c 4 64; ln $R/f.txt $R/hard; xattr $R/f.txt user.old attr; }
truncate -s 64M old28.img old1.img
mkpool o28 -o version=28 o28 /zfs2fx/old28.img; old /mnt/o28 o28; zfs snapshot o28@s; zpool get -H -o value version o28; zfs get -H -o value version o28
done_pool o28; python3 /clean.py o28 stripe /zfs2fx/old28.img
mkpool o1 -o version=1 o1 /zfs2fx/old1.img; old /mnt/o1 o1; zpool get -H -o value version o1; zfs get -H -o value version o1
done_pool o1; python3 /clean.py o1 stripe /zfs2fx/old1.img

################ mirror / raidz / multi ################
pop() { R=$1; text $2 3000 > $R/text.txt; printf 'small %s\n' $2 > $R/small.txt; mkdir $R/d; rnd 7 20000 > $R/d/rnd.bin; ln -s text.txt $R/lnk; }
truncate -s 64M mir0.img mir1.img
mkpool mir -o ashift=9 -O compression=off mir mirror /zfs2fx/mir0.img /zfs2fx/mir1.img; pop /mnt/mir mir
mobj=$(stat -c %i /mnt/mir/small.txt)
done_pool mir; python3 /clean.py mir mirror /zfs2fx/mir0.img /zfs2fx/mir1.img
zdb -e -p /zfs2fx -ddddd mir $mobj > /zfs2fx/zdb_mir.txt 2>&1 || true
truncate -s 64M rz1_0.img rz1_1.img rz1_2.img
mkpool rz1 -o ashift=9 -O compression=off rz1 raidz1 /zfs2fx/rz1_0.img /zfs2fx/rz1_1.img /zfs2fx/rz1_2.img; pop /mnt/rz1 rz1; done_pool rz1; python3 /clean.py rz1 raidz:9 /zfs2fx/rz1_?.img
truncate -s 64M rz2_0.img rz2_1.img rz2_2.img rz2_3.img
mkpool rz2 -o ashift=12 -O compression=off rz2 raidz2 /zfs2fx/rz2_0.img /zfs2fx/rz2_1.img /zfs2fx/rz2_2.img /zfs2fx/rz2_3.img; pop /mnt/rz2 rz2; done_pool rz2; python3 /clean.py rz2 raidz:12 /zfs2fx/rz2_?.img
truncate -s 64M rz3_0.img rz3_1.img rz3_2.img rz3_3.img rz3_4.img
mkpool rz3 -o ashift=9 rz3 raidz3 /zfs2fx/rz3_0.img /zfs2fx/rz3_1.img /zfs2fx/rz3_2.img /zfs2fx/rz3_3.img /zfs2fx/rz3_4.img; pop /mnt/rz3 rz3; done_pool rz3; python3 /clean.py rz3 raidz:9 /zfs2fx/rz3_?.img
truncate -s 64M multi0.img multi1.img multi_log.img
mkpool multi -o ashift=9 -O compression=off multi /zfs2fx/multi0.img /zfs2fx/multi1.img log /zfs2fx/multi_log.img
pop /mnt/multi multi; for i in 1 2 3 4 5 6; do text m$i 800 > /mnt/multi/m$i.txt; done; done_pool multi; python3 /clean.py multi stripe /zfs2fx/multi0.img /zfs2fx/multi1.img /zfs2fx/multi_log.img
truncate -s 128M draid0.img draid1.img draid2.img
zpool create -o cachefile=none -O mountpoint=/mnt/dr dr draid1:1d:3c:0s /zfs2fx/draid0.img /zfs2fx/draid1.img /zfs2fx/draid2.img && { printf 'x\n' > /mnt/dr/x; done_pool dr; }
truncate -s 64M cachep.img cached.img
zpool create -o cachefile=none -O mountpoint=/mnt/cp cp /zfs2fx/cachep.img cache /zfs2fx/cached.img && done_pool cp
zpool list || true
ls -la /zfs2fx

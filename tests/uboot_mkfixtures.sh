#!/bin/sh
# Regenerates tests/uboot_*: U-Boot legacy images and FIT images.
#
# Host tools only, all of which write ordinary files (nothing is mounted or
# attached): mkimage (U-Boot tools 2026.10), dtc 1.8.1, OpenSSL 3.x, gzip,
# bzip2, xz (for .lzma), lzop, lz4, zstd, python3.
#
# Usage: tests/uboot_mkfixtures.sh <scratch-dir>
# The signing keys are throw-away and regenerated on every run, so the signed
# fixtures and uboot_ctrl.dtb change together.
set -eu
T=$(cd "$(dirname "$0")" && pwd)
S=${1:?scratch directory}
mkdir -p "$S/keys"
cd "$S" || exit 1

# ---- inputs (committed, compared byte-for-byte by the tests) ----
python3 - <<'EOF'
import hashlib
words = b"boot kernel init console uart clock gpio mmc flash nand spi i2c irq".split()
out = bytearray()
i = 0
while len(out) < 6000:
    out += words[(i * 7 + i // 5) % len(words)] + b" %d\n" % (i * 2654435761 % 9973)
    i += 1
open("kernel.bin", "wb").write(bytes(out[:6000]))
rd = b"".join(hashlib.sha256(b"ramdisk%d" % n).digest() for n in range(47))
open("ramdisk.bin", "wb").write(rd[:1501])
open("script.txt", "wb").write(b"echo fstool fixture\nsetenv bootargs console=ttyS0,115200\nbootm ${loadaddr}\n")
EOF
cat > board.dts <<'EOF'
/dts-v1/;
/ {
	model = "fstool test board";
	compatible = "fstool,test";
	#address-cells = <1>;
	#size-cells = <1>;
	memory@0 { device_type = "memory"; reg = <0x0 0x4000000>; };
	chosen { bootargs = "console=ttyS0,115200"; };
};
EOF
dtc -q -I dts -O dtb -o board.dtb board.dts
cat > overlay.dts <<'EOF'
/dts-v1/;
/plugin/;
/ {
	fragment@0 {
		target-path = "/chosen";
		__overlay__ { fstool,overlay = <1>; };
	};
};
EOF
dtc -q -@ -I dts -O dtb -o overlay.dtbo overlay.dts
cp kernel.bin "$T/uboot_in_kernel.bin"
cp ramdisk.bin "$T/uboot_in_ramdisk.bin"
cp script.txt "$T/uboot_in_script.txt"
cp board.dtb "$T/uboot_in_board.dtb"
cp overlay.dtbo "$T/uboot_in_overlay.dtbo"

gzip -n -9 -c kernel.bin > kernel.gz
bzip2 -9 -c kernel.bin > kernel.bz2
xz --format=lzma -9 -c kernel.bin > kernel.lzma
lzop -9 -c kernel.bin > kernel.lzo
lz4 -9 -c kernel.bin > kernel.lz4
lz4 -l -c kernel.bin > kernel.lz4l 2>/dev/null
zstd -q -19 -c kernel.bin > kernel.zst

# ---- legacy images ----
export SOURCE_DATE_EPOCH=1700000000
leg() { # out comp file type
	mkimage -A arm -O linux -T "$4" -C "$2" -a 0x80008000 -e 0x80008040 \
		-n "fstool $2" -d "$3" "$T/uboot_legacy_$1.img" >/dev/null
}
leg none none kernel.bin kernel
leg gzip gzip kernel.gz kernel
leg bzip2 bzip2 kernel.bz2 kernel
leg lzma lzma kernel.lzma kernel
leg lzo lzo kernel.lzo kernel
leg lz4 lz4 kernel.lz4 kernel
leg lz4legacy lz4 kernel.lz4l kernel
leg zstd zstd kernel.zst kernel
mkimage -A arm64 -O linux -T multi -C none -a 0 -e 0 -n "fstool multi" \
	-d kernel.bin:ramdisk.bin:board.dtb "$T/uboot_legacy_multi.img" >/dev/null
mkimage -A mips -O linux -T script -C none -a 0 -e 0 -n "fstool script" \
	-d script.txt "$T/uboot_legacy_script.img" >/dev/null
mkimage -A powerpc -O linux -T ramdisk -C none -a 0 -e 0 -n "fstool ramdisk" \
	-d ramdisk.bin ramdisk.img >/dev/null
# One tiny image per remaining type that mkimage writes with a legacy header.
: > "$T/uboot_legacy_types.img"
for t in standalone firmware filesystem fdt_legacy kernel_noload; do
	mkimage -A riscv -O u-boot -T $t -C none -a 0x1000 -e 0x1000 -n "fstool $t" \
		-d script.txt type.img >/dev/null
	cat type.img >> "$T/uboot_legacy_types.img"
done
# Two images back to back, 0xff padding between them and trailing bytes.
{
	cat "$T/uboot_legacy_gzip.img"
	printf '\377\377\377\377\377\377\377'
	cat ramdisk.img
	printf 'TRAILER'
} > "$T/uboot_legacy_concat.img"

# ---- FIT: every hash algorithm, configurations ----
cat > hashes.its <<'EOF'
/dts-v1/;
/ {
	description = "fstool hash fixture";
	#address-cells = <1>;
	images {
		kernel {
			description = "kernel";
			data = /incbin/("kernel.gz");
			type = "kernel";
			arch = "arm";
			os = "linux";
			compression = "gzip";
			load = <0x80008000>;
			entry = <0x80008040>;
			hash-1 { algo = "crc16-ccitt"; };
			hash-2 { algo = "crc32"; };
			hash-3 { algo = "md5"; };
			hash-4 { algo = "sha1"; };
			hash-5 { algo = "sha256"; };
			hash-6 { algo = "sha384"; };
			hash-7 { algo = "sha512"; };
		};
		fdt-1 {
			description = "board";
			data = /incbin/("board.dtb");
			type = "flat_dt";
			arch = "arm";
			compression = "none";
			load = <0x83000000>;
			hash-1 { algo = "sha256"; };
		};
		fdto-1 {
			data = /incbin/("overlay.dtbo");
			type = "flat_dt";
			arch = "arm";
			compression = "none";
			hash-1 { algo = "crc32"; };
		};
		ramdisk {
			data = /incbin/("ramdisk.bin");
			type = "ramdisk";
			arch = "arm";
			os = "linux";
			compression = "none";
			load = <0x84000000>;
			entry = <0x84000000>;
			hash-1 { algo = "sha1"; };
		};
		script {
			data = /incbin/("script.txt");
			type = "script";
			compression = "none";
		};
	};
	configurations {
		default = "conf-1";
		conf-1 {
			description = "plain";
			kernel = "kernel";
			fdt = "fdt-1";
			ramdisk = "ramdisk";
			loadables = "script";
			compatible = "fstool,test";
		};
		conf-2 {
			description = "overlay";
			kernel = "kernel";
			fdt = "fdt-1", "fdto-1";
			loadables = "script", "ramdisk";
		};
	};
};
EOF
mkimage -f hashes.its "$T/uboot_fit_hashes.itb" >/dev/null
mkimage -E -f hashes.its "$T/uboot_fit_external.itb" >/dev/null
mkimage -E -p 0x800 -f hashes.its "$T/uboot_fit_extpos.itb" >/dev/null
# The same FIT re-serialised in the older device tree layouts (versions 1-3
# store full node paths and align large properties to eight bytes).
for v in 1 2 3 16; do
	dtc -q -I dtb -O dtb -V $v -o "$T/uboot_fit_v$v.itb" "$T/uboot_fit_hashes.itb"
done

# ---- FIT: every compression ----
{
	printf '/dts-v1/;\n/ {\n\tdescription = "fstool compression fixture";\n\timages {\n'
	for c in gzip:gz bzip2:bz2 lzma:lzma lzo:lzo lz4:lz4 zstd:zst; do
		printf '\t\tkernel-%s {\n\t\t\tdata = /incbin/("kernel.%s");\n' "${c%%:*}" "${c##*:}"
		printf '\t\t\ttype = "kernel";\n\t\t\tarch = "arm64";\n\t\t\tos = "linux";\n'
		printf '\t\t\tcompression = "%s";\n\t\t\tload = <0x0 0x80000>;\n' "${c%%:*}"
		printf '\t\t\tentry = <0x0 0x80000>;\n\t\t\thash-1 { algo = "crc32"; };\n\t\t};\n'
	done
	printf '\t};\n\tconfigurations {\n\t\tdefault = "conf-gzip";\n'
	printf '\t\tconf-gzip { kernel = "kernel-gzip"; };\n\t};\n};\n'
} > comp.its
mkimage -f comp.its "$T/uboot_fit_comp.itb" >/dev/null

# ---- FIT: signatures ----
printf '/dts-v1/;\n/ { model = "fstool control"; };\n' > ctrl.dts
dtc -q -I dts -O dtb -o ctrl.dtb ctrl.dts
for bits in 2048 3072 4096; do
	openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:$bits \
		-out keys/rsa$bits.key
	openssl req -batch -new -x509 -key keys/rsa$bits.key -subj "/CN=rsa$bits" \
		-out keys/rsa$bits.crt
done
openssl ecparam -name prime256v1 -genkey -noout -out keys/ec256.pem
openssl ecparam -name secp384r1 -genkey -noout -out keys/ec384.pem
openssl ecparam -name secp521r1 -genkey -noout -out keys/ec521.pem
sig() { # name hash algo key padding [mkimage flags]
	n=$1 h=$2 a=$3 k=$4 p=$5
	shift 5
	cat > "sig_$n.its" <<EOF
/dts-v1/;
/ {
	description = "fstool signature fixture $n";
	#address-cells = <1>;
	images {
		kernel {
			data = /incbin/("kernel.gz");
			type = "kernel";
			arch = "arm";
			os = "linux";
			compression = "gzip";
			load = <0x80008000>;
			entry = <0x80008040>;
			hash-1 { algo = "$h"; };
			signature-1 {
				algo = "$h,$a";
				key-name-hint = "$k";
				padding = "$p";
			};
		};
		fdt-1 {
			data = /incbin/("board.dtb");
			type = "flat_dt";
			arch = "arm";
			compression = "none";
			hash-1 { algo = "$h"; };
		};
		ramdisk {
			data = /incbin/("ramdisk.bin");
			type = "ramdisk";
			arch = "arm";
			os = "linux";
			compression = "none";
			hash-1 { algo = "$h"; };
		};
	};
	configurations {
		default = "conf-1";
		conf-1 {
			kernel = "kernel";
			fdt = "fdt-1";
			ramdisk = "ramdisk";
			signature-1 {
				algo = "$h,$a";
				key-name-hint = "$k";
				padding = "$p";
				sign-images = "kernel", "fdt", "ramdisk";
			};
		};
	};
};
EOF
	mkimage "$@" -k keys -K ctrl.dtb -r -f "sig_$n.its" "$T/uboot_fit_sig_$n.itb" >/dev/null
}
sig rsa2048 sha256 rsa2048 rsa2048 pkcs-1.5
sig rsa3072 sha384 rsa3072 rsa3072 pss
sig rsa4096 sha512 rsa4096 rsa4096 pkcs-1.5
sig rsa2048pss sha1 rsa2048 rsa2048 pss -E
sig ecdsa256 sha256 ecdsa256 ec256 pkcs-1.5
sig ecdsa384 sha384 ecdsa384 ec384 pkcs-1.5 -E
# mkimage names the P-521 algorithm after the curve.
sig ecdsa521 sha512 secp521r1 ec521 pkcs-1.5
cp ctrl.dtb "$T/uboot_ctrl.dtb"
openssl pkey -in keys/rsa2048.key -pubout -out "$T/uboot_rsa2048_pub.pem"
# mkimage 2026.10 stores P-521 points in 64 bytes (521 bits rounded down to
# whole 32-bit cells), losing their top bits, so the control tree cannot
# verify ecdsa521. Keep the real point (x || y, 66 bytes each) alongside.
openssl ec -in keys/ec521.pem -pubout -outform DER 2>/dev/null | tail -c 132 \
	> "$T/uboot_ec521_pub.bin"

# ---- FIT: ciphered images ----
python3 - <<'EOF'
import hashlib
for name, n in (("k128", 16), ("k192", 24), ("k256", 32), ("iv", 16)):
    open("keys/%s.bin" % name, "wb").write(hashlib.sha512(name.encode()).digest()[:n])
EOF
cat > cipher.its <<'EOF'
/dts-v1/;
/ {
	description = "fstool cipher fixture";
	#address-cells = <1>;
	images {
		kernel-aes128 {
			data = /incbin/("kernel.gz");
			type = "kernel";
			arch = "arm";
			os = "linux";
			compression = "gzip";
			load = <0x80008000>;
			entry = <0x80008040>;
			hash-1 { algo = "sha256"; };
			cipher { algo = "aes128"; key-name-hint = "k128"; iv-name-hint = "iv"; };
		};
		ramdisk-aes192 {
			data = /incbin/("ramdisk.bin");
			type = "ramdisk";
			arch = "arm";
			os = "linux";
			compression = "none";
			hash-1 { algo = "crc32"; };
			cipher { algo = "aes192"; key-name-hint = "k192"; };
		};
		fdt-aes256 {
			data = /incbin/("board.dtb");
			type = "flat_dt";
			arch = "arm";
			compression = "none";
			hash-1 { algo = "sha1"; };
			cipher { algo = "aes256"; key-name-hint = "k256"; };
		};
	};
	configurations {
		default = "conf-1";
		conf-1 { kernel = "kernel-aes128"; fdt = "fdt-aes256"; ramdisk = "ramdisk-aes192"; };
	};
};
EOF
printf '/dts-v1/;\n/ { model = "fstool cipher control"; };\n' > cctrl.dts
dtc -q -I dts -O dtb -o cctrl.dtb cctrl.dts
mkimage -k keys -K cctrl.dtb -f cipher.its "$T/uboot_fit_cipher.itb" >/dev/null
mkimage -E -k keys -f cipher.its "$T/uboot_fit_cipher_ext.itb" >/dev/null
cp cctrl.dtb "$T/uboot_cipher_ctrl.dtb"
cp keys/k128.bin "$T/uboot_key_k128.bin"
cp keys/k192.bin "$T/uboot_key_k192.bin"
cp keys/k256.bin "$T/uboot_key_k256.bin"
cp keys/iv.bin "$T/uboot_key_iv.bin"
ls -l "$T"/uboot_*

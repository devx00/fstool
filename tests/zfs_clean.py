#!/usr/bin/env python3
# Zero every sector of an exported pool's file vdevs that no block pointer
# references (freed copy-on-write garbage), so the fixtures pack small.
# usage: clean.py <pool> <stripe|mirror|raidz:ASHIFT> <dev0> [dev1 ...]
#   stripe: one top-level vdev per device, in vdev-id order.
import re, struct, subprocess, sys, os
pool, layout, devs = sys.argv[1], sys.argv[2], sys.argv[3:]
d = os.path.dirname(devs[0])
out = subprocess.run(["zdb", "-e", "-p", d, "-bbbbb", pool], capture_output=True, text=True)
# zdb exits 2 when it finds allocated space no block pointer leads to (intent
# log blocks it could not claim, e.g. of an encrypted dataset); that space is
# kept as it is.
leaks = re.findall(r"leaked space: vdev (\d+), offset 0x([0-9a-f]+), size (\d+)", out.stdout)
assert out.returncode == 0 or leaks, out.stderr[-2000:]
LABEL_FRONT, LABEL_BACK = 4 << 20, 512 << 10
images = [bytearray(open(p, "rb").read()) for p in devs]
keep = [[] for _ in devs]            # per device: (start, end) byte ranges past the front labels
def add(vdev, off, asize):
    if layout == "stripe":
        keep[vdev].append((off, off + asize))
    elif layout == "mirror":
        assert vdev == 0
        for k in keep: k.append((off, off + asize))
    else:
        assert vdev == 0
        unit = 1 << int(layout.split(":")[1]); n = len(devs)
        for b in range(off // unit, (off + asize) // unit):
            keep[b % n].append((b // n * unit, b // n * unit + unit))
def gang(vdev, off):
    assert layout == "stripe"
    hdr = images[vdev][LABEL_FRONT + off: LABEL_FRONT + off + 512]
    # The header's trailer magic tells its byte order.
    e = "<" if struct.unpack_from("<Q", hdr, 472)[0] == 0x210da7ab10c7a11 else ">"
    for i in range(3):
        for j in range(3):
            w0, w1 = struct.unpack_from(e + "QQ", hdr, i * 128 + j * 16)
            if w0 == 0 and w1 == 0: continue
            v, a, o = w0 >> 32 & 0xffffff, (w0 & 0xffffff) << 9, (w1 & ~(1 << 63)) << 9
            add(v, o, a)
            if w1 >> 63: gang(v, o)
n = 0
for line in out.stdout.splitlines():
    if "DVA[" not in line: continue
    for v, o, a in re.findall(r"DVA\[\d\]=<(\d+):([0-9a-f]+):([0-9a-f]+)>", line):
        v, o, a = int(v), int(o, 16), int(a, 16)
        add(v, o, a); n += 1
        if " gang " in line: gang(v, o)
assert n > 20, "zdb printed no block pointers"
for v, o, a in leaks:
    add(int(v), int(o, 16), int(a))
for img, ranges, path in zip(images, keep, devs):
    size = len(img)
    mask = bytearray(size // 512)
    for a, b in ranges:
        for s in range((LABEL_FRONT + a) // 512, (LABEL_FRONT + b + 511) // 512): mask[s] = 1
    before = after = 0
    for s in range(LABEL_FRONT // 512, (size - LABEL_BACK) // 512):
        sec = img[s * 512:(s + 1) * 512]
        if sec.strip(b"\0"):
            before += 1
            if mask[s]: after += 1
            else: img[s * 512:(s + 1) * 512] = bytes(512)
    open(path, "wb").write(img)
    print(f"{os.path.basename(path)}: {before // 2} KiB non-zero -> {after // 2} KiB")
chk = subprocess.run(["zdb", "-e", "-p", d, "-bcc", pool], capture_output=True, text=True)
again = re.findall(r"leaked space: vdev (\d+), offset 0x([0-9a-f]+), size (\d+)", chk.stdout)
assert again == leaks and (leaks or "No leaks" in chk.stdout), (chk.stdout[-1500:], chk.stderr[-1500:])
# The only read errors tolerated are at level -1: the unwritten block that
# ends an intent-log chain.
errs = re.findall(r"Got error \d+ reading <[^>]*>", chk.stdout + chk.stderr)
assert all(re.search(r"<\d+, \d+, -1, \d+>", e) for e in errs), errs
print(pool, "verified: zdb -bcc,", f"{len(leaks)} unreferenced extents kept" if leaks else "no leaks")

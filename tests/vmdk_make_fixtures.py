#!/usr/bin/env python3
"""Source data and the hand-built fixtures of tests/vmdk.rs.

Run in an empty directory: writes src.raw and big.raw (the inputs of the
qemu-img / vmware-vdiskmanager commands listed in tests/vmdk.rs) and, once
v_t4.vmdk exists there, `hand` writes the vmfsSparse (COWD) and seSparse
redo logs. Usage: vmdk_make_fixtures.py src | hand
"""
import sys


# Guest byte o belongs to 16-byte cell o//16, which holds "%015x\n" % (o//16).
def pat(off, n):
    c0 = off // 16; c1 = (off + n + 15) // 16
    s = b"".join(b"%015x\n" % c for c in range(c0, c1))
    return s[off - c0*16: off - c0*16 + n]
def make(path, size, regions):
    with open(path, "wb") as f:
        f.truncate(size)
        for off, n in regions:
            f.seek(off); f.write(pat(off, n))
M = 1 << 20


def hand():
    import struct, re
    S = 512
    SECTORS = 81920
    base_cid = re.search(rb"\nCID=([0-9a-f]+)", open("v_t4.vmdk", "rb").read()).group(1).decode()

    def descriptor(create, line, cid):
        return ('# Disk DescriptorFile\nversion=1\nCID=%s\nparentCID=%s\ncreateType="%s"\n'
                'parentFileNameHint="v_t4.vmdk"\n# Extent description\n%s\n\n# The Disk Data Base\n#DDB\n\n'
                'ddb.adapterType = "lsilogic"\n' % (cid, base_cid, create, line)).encode()

    # ---- vmfsSparse (COWD): 1-sector grains, 4096-entry grain tables ----
    # sector -> 512 bytes written by the snapshot
    cowd = {s: bytes([0x55]) * S for s in (10, 11, 12)}
    cowd[4096 * 5 + 7] = bytes([0x66]) * S
    cowd[SECTORS - 1] = bytes([0x77]) * S
    gdes = -(-SECTORS // 4096)                       # 20
    gd_off = 4; gd_secs = -(-gdes * 4 // S)
    tables = sorted({s // 4096 for s in cowd})
    next_sec = gd_off + gd_secs
    gd = [0] * gdes; gts = {}
    for t in tables:
        gd[t] = next_sec; gts[t] = [0] * 4096; next_sec += 4096 * 4 // S
    body = {}
    for s in sorted(cowd):
        gts[s // 4096][s % 4096] = next_sec; body[next_sec] = cowd[s]; next_sec += 1
    hdr = struct.pack("<4sIIIIIII", b"COWD", 1, 3, SECTORS, 1, gd_off, gdes, next_sec)
    hdr += struct.pack("<III", 5, 16, 63).ljust(1028, b"\0")      # root geometry / parent union
    hdr += struct.pack("<I", 1)                                    # generation
    hdr += b"hand_cowd".ljust(60, b"\0") + b"".ljust(512, b"\0") + struct.pack("<I", 1)
    hdr = hdr.ljust(2048, b"\0")
    out = bytearray(next_sec * S); out[:2048] = hdr
    out[gd_off * S: gd_off * S + gdes * 4] = struct.pack("<%dI" % gdes, *gd)
    for t in tables:
        out[gd[t] * S: gd[t] * S + 16384] = struct.pack("<4096I", *gts[t])
    for sec, data in body.items():
        out[sec * S:(sec + 1) * S] = data
    open("hand_cowd-delta.vmdk", "wb").write(out)
    open("hand_cowd.vmdk", "wb").write(descriptor("vmfsSparse", 'RW %d VMFSSPARSE "hand_cowd-delta.vmdk"' % SECTORS, "0000c0d1"))

    # ---- seSparse: 4 KiB grains, 4096-entry (64-sector) grain tables ----
    GRAIN = 8; GT_SECS = 64; PER_GT = GT_SECS * S // 8
    grains = -(-SECTORS // GRAIN)                    # 10240
    gdes = -(-grains // PER_GT)                      # 3
    # grain index -> ("data", bytes) | "zero" | "unmap"
    se = {1: ("data", bytes([0x88]) * 4096), 2: "zero", 3: "unmap",
          4096 + 9: ("data", bytes([0x99]) * 4096), 4096 + 10: ("data", bytes([0xaa]) * 4096),
          255: "zero", 256: "unmap", grains - 1: ("data", bytes([0xbb]) * 4096)}
    vol_off, vol_sz = 1, 1
    jh_off, jh_sz = 2, 2
    j_off, j_sz = 2048, 2048
    gd_off, gd_sz = 4096, 2048
    gt_off, gt_sz = 6144, GT_SECS * gdes
    bm_off, bm_sz = gt_off + gt_sz, 8
    bk_off, bk_sz = bm_off + bm_sz, 8
    gr_off = (bk_off + bk_sz + 2047) // 2048 * 2048
    data = [v[1] for k, v in sorted(se.items()) if v not in ("zero", "unmap")]
    gr_sz = len(data) * GRAIN
    hdr = struct.pack("<26Q", 0xcafebabe, 0x0000000200000001, SECTORS, GRAIN, GT_SECS, 0, 0, 0, 0, 0,
                      vol_off, vol_sz, jh_off, jh_sz, j_off, j_sz, gd_off, gd_sz, gt_off, gt_sz,
                      bm_off, bm_sz, bk_off, bk_sz, gr_off, gr_sz).ljust(512, b"\0")
    vol = struct.pack("<4Q", 0xcafecafe, gdes, 1, 0).ljust(512, b"\0")
    out = bytearray((gr_off + gr_sz) * S); out[:512] = hdr; out[vol_off * S:vol_off * S + 512] = vol
    gd = [0] * (gd_sz * S // 8); tabs = {}
    for i, t in enumerate(sorted({g // PER_GT for g in se})):
        gd[t] = 0x1000000000000000 | i; tabs[t] = (i, [0] * PER_GT)
    n = 0
    for g, v in sorted(se.items()):
        if v == "zero": e = 0x2000000000000000
        elif v == "unmap": e = 0x1000000000000000
        else:
            e = 0x3000000000000000 | ((n & 0xfff) << 48) | (n >> 12)
            out[(gr_off + n * GRAIN) * S:(gr_off + (n + 1) * GRAIN) * S] = v[1]; n += 1
        tabs[g // PER_GT][1][g % PER_GT] = e
    out[gd_off * S: gd_off * S + len(gd) * 8] = struct.pack("<%dQ" % len(gd), *gd)
    for t, (i, tab) in tabs.items():
        o = (gt_off + i * GT_SECS) * S
        out[o:o + PER_GT * 8] = struct.pack("<%dQ" % PER_GT, *tab)
    open("hand_se-sesparse.vmdk", "wb").write(out)
    open("hand_se.vmdk", "wb").write(descriptor("seSparse", 'RW %d SESPARSE "hand_se-sesparse.vmdk"' % SECTORS, "0000c0d2"))


if __name__ == "__main__":
    if sys.argv[1:] == ["hand"]:
        hand()
    else:
        make("src.raw", 40*M, [(0, 70000), (M-3000, 6000), (32*M-8192, 16384), (40*M-5000, 5000)])
        make("big.raw", 2048*M + 8*M, [(0, 4096), (2048*M-70000, 140000), (2056*M-4096, 4096)])

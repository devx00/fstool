#!/usr/bin/env python3
# Drives a FreeBSD/powerpc64 (big-endian) live CD under qemu TCG over the serial console.
import subprocess, sys, os, time, re, select, fcntl
here = os.path.dirname(os.path.abspath(__file__))
# FreeBSD numbers the virtio disks in reverse: n0 becomes vtbd0 (bepool),
# n1..n3 become vtbd1..3 (berz0..2).
disks = ["n3.img", "n2.img", "n1.img", "n0.img"]
for d in disks:
    with open(os.path.join(here, d), "wb") as f: f.truncate(64 << 20)
cmd = ["/opt/homebrew/bin/qemu-system-ppc64", "-M", "pseries", "-cpu", "power9", "-m", "2048", "-nographic",
       "-cdrom", os.path.join(here, "FreeBSD-14.5-RELEASE-powerpc-powerpc64-bootonly.iso"), "-boot", "d", "-net", "none"]
for i, d in enumerate(disks):
    cmd += ["-drive", f"if=none,id=d{i},format=raw,file={os.path.join(here, d)}", "-device", f"virtio-blk-pci,drive=d{i}"]
p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
fl = fcntl.fcntl(p.stdout, fcntl.F_GETFL); fcntl.fcntl(p.stdout, fcntl.F_SETFL, fl | os.O_NONBLOCK)
log = open(os.path.join(here, "console.log"), "wb")
buf = b""
def expect(pat, timeout):
    global buf
    end = time.time() + timeout
    while time.time() < end:
        m = re.search(pat, buf)
        if m:
            buf = buf[m.end():]; return True
        r, _, _ = select.select([p.stdout], [], [], 1)
        if r:
            try: d = p.stdout.read()
            except BlockingIOError: d = None
            if d: buf += d; log.write(d); log.flush()
        if p.poll() is not None: break
    print("TIMEOUT waiting for", pat, "tail:", buf[-300:]); return False
def send(s):
    p.stdin.write(s.encode()); p.stdin.flush()
def sh(line, timeout=120):
    send(line + "; echo D''ONE $?\n")
    ok = expect(rb"DONE (\d+)", timeout)
    return ok
try:
    steps = open(os.path.join(here, sys.argv[1])).read().splitlines()
    assert expect(rb"Console type \[vt100\]:|Welcome to FreeBSD|Install.*Shell", 900)
    time.sleep(2); send("\n"); time.sleep(8)
    send("s"); time.sleep(3); send("\n")
    assert expect(rb"# ", 60)
    send("sh\n"); time.sleep(1); send("PS1='' ; stty -echo\n"); time.sleep(2)
    for line in steps:
        if not line.strip() or line.startswith("#"): continue
        if not sh(line, 600): break
    send("sync; sync\n"); time.sleep(3)
finally:
    time.sleep(2); p.kill(); log.close()

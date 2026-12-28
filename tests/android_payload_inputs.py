# Deterministic inputs for the payload fixtures.
import gzip, io, os, random, sys, zipfile, zlib
w = sys.argv[1]
def gen(seed, n):
    x, out = seed, bytearray()
    for _ in range(n):
        x = (x * 1103515245 + 12345) & 0xffffffff
        out.append((x >> 16) & 0xff)
    return bytes(out)
def text(seed, n):
    rnd = random.Random(seed)
    words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel",
             "india", "juliet", "kilo", "lima", "mike", "november", "oscar", "papa"]
    out = []
    size = 0
    while size < n:
        line = " ".join(rnd.choice(words) for _ in range(rnd.randint(3, 12))) + "\n"
        out.append(line); size += len(line)
    return "".join(out).encode()[:n]
def lines(prefix, seed, n):
    x, out = seed, bytearray()
    i = 0
    while len(out) < n:
        x = (x * 1103515245 + 12345) & 0xffffffff
        out += b"%s %05d %08x\n" % (prefix, i, x)
        i += 1
    return bytes(out[:n])
def mutate(data, seed, edits):
    rnd = random.Random(seed)
    b = bytearray(data)
    for _ in range(edits):
        i = rnd.randrange(len(b) - 8)
        b[i:i + 4] = b"EDIT"
    return bytes(b)
def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb").write(data)
def zipped(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members:
            info = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buf.getvalue()
def gz(data):
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as g:
        g.write(data)
    return buf.getvalue()

# Full payload: raw partitions built from regenerable patterns.
#   boot:   incompressible, then zeroes, then text lines
#   vendor: two kinds of text lines
write(f"{w}/full/boot.img", gen(21, 20480) + bytes(16384) + lines(b"boot", 22, 28672))
write(f"{w}/full/vendor.img", lines(b"vendor", 23, 40960) + b"".join(b"vendor line %05d\n" % i for i in range(2000))[:24576])

# Delta payload: file trees for two ext4 images.
t1, t2 = text(31, 60000), None
t2 = mutate(t1, 32, 12)
z_a, z_b = text(33, 40000), text(34, 30000)
for side, (txt, za, zb, gzd) in {"old": (t1, z_a, z_b, text(35, 50000)),
                                 "new": (t2, mutate(z_a, 36, 6), z_b + text(37, 3000), mutate(text(35, 50000), 38, 5))}.items():
    d = f"{w}/{side}_tree"
    write(f"{d}/same.bin", gen(41, 40000))
    write(f"{d}/text.txt", txt)
    write(f"{d}/archive.zip", zipped([("a.txt", za), ("b.txt", zb), ("stored.bin", gen(42, 2000))]))
    write(f"{d}/blob.gz", gz(gzd))
write(f"{w}/new_tree/added_random.bin", gen(43, 12000))
write(f"{w}/new_tree/added_text.txt", text(44, 30000))

# Verity partition: 300 data blocks of low-entropy text, so the hash tree has
# two levels and the FEC data two rounds. avbtool appends tree, FEC and footer.
v_old = b"".join(b"verity line %06d\n" % i for i in range(80000))[:300 * 4096]
v_new = bytearray(v_old)
for pos in (5, 70000, 500000, 1200000):
    v_new[pos:pos + 6] = b"CHANGE"
write(f"{w}/verity_old.img", v_old)
write(f"{w}/verity_new.img", bytes(v_new))

# Inputs for a raw zucchini patch; the test regenerates both sides.
z_old = lines(b"zucc", 61, 20000)
z_new = bytearray(z_old)
x = 62
for _ in range(10):
    x = (x * 1103515245 + 12345) & 0xffffffff
    pos = (x >> 8) % (len(z_new) - 8)
    z_new[pos:pos + 4] = b"EDIT"
write(f"{w}/zucc_old.bin", z_old)
write(f"{w}/zucc_new.bin", bytes(z_new) + lines(b"tail", 63, 500))

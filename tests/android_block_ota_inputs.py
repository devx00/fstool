# Deterministic file trees for the block-based OTA fixtures.
import io, os, random, sys, zipfile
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
    out, size = [], 0
    while size < n:
        line = " ".join(rnd.choice(words) for _ in range(rnd.randint(3, 12))) + "\n"
        out.append(line); size += len(line)
    return "".join(out).encode()[:n]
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
def zipped(members, level):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=level) as z:
        for name, data in members:
            info = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data, compresslevel=level)
    return buf.getvalue()

t1 = text(31, 30000)
za, zb = text(33, 24000), text(34, 16000)
p, q = gen(45, 4096), gen(46, 4096)
old, new = f"{w}/old_tree", f"{w}/new_tree"
# Unchanged, but relocated by the files added before it: move.
write(f"{old}/same.bin", gen(41, 6000)); write(f"{new}/same.bin", gen(41, 6000))
# Edited text: bsdiff.
write(f"{old}/text.txt", t1); write(f"{new}/text.txt", mutate(t1, 32, 8))
# Zip archives with edited members: imgdiff (deflate levels 6 and 9).
write(f"{old}/app.apk", zipped([("a.txt", za), ("b.txt", zb), ("raw.bin", gen(42, 1500))], 6))
write(f"{new}/app.apk", zipped([("a.txt", mutate(za, 36, 5)), ("b.txt", zb + text(37, 2000)),
                               ("raw.bin", gen(42, 1500))], 6))
write(f"{old}/lib.jar", zipped([("c.txt", text(38, 20000))], 9))
write(f"{new}/lib.jar", zipped([("c.txt", mutate(text(38, 20000), 39, 4))], 9))
# Two files that trade places (the directories sort, and are allocated,
# first): a dependency cycle, broken with a stash.
write(f"{old}/0a/x.bin", p); write(f"{old}/0b/y.bin", q)
write(f"{new}/0a/y.bin", q); write(f"{new}/0b/x.bin", p)
# Only in one image.
write(f"{old}/removed.bin", gen(47, 5000))
write(f"{new}/added_random.bin", gen(43, 3000))
write(f"{new}/added_text.txt", text(44, 14000))

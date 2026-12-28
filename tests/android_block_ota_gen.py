# Runs a blockimgdiff.py (the directory holding it is argv[1]) on two Android
# sparse images with block maps: argv[2] version, argv[3] output prefix,
# argv[4] "inc" (old -> new) or "full" (new only).
import sys
sys.path.insert(0, sys.argv[1])
import common, blockimgdiff, sparse_img  # this order: the old common.py imports blockimgdiff back
import rangelib
if not hasattr(rangelib.RangeSet, "__bool__"):
    # The Android 7-era copy is Python 2 code: give RangeSet its truth value
    # back under Python 3, or empty transfers are written out.
    rangelib.RangeSet.__bool__ = rangelib.RangeSet.__nonzero__
    # Likewise HeapItem: Python 2 ignored its (inverted) __bool__.
    blockimgdiff.HeapItem.__bool__ = lambda self: True
# The size of /cache bounds the stash; current blockimgdiff insists on one.
common.OPTIONS.cache_size = 1 << 20
version, prefix, mode = int(sys.argv[2]), sys.argv[3], sys.argv[4]
tgt = sparse_img.SparseImage("new.simg", "new.map")
src = sparse_img.SparseImage("old.simg", "old.map") if mode == "inc" else None
blockimgdiff.BlockImageDiff(tgt, src, version=version, threads=1).Compute(prefix)

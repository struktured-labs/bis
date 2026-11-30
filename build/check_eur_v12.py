#!/usr/bin/env python3
"""Check that the v1.2.4 game-1.2 patch applies to the EUR 1.2 code.bin.

Rebuilds the patch from the generators against the EUR code.bin (every
signature/vtable assert in gen_60fps_ff.py / gen_60fps_skip.py runs against
EUR bytes), then checks that every byte the IPS overwrites (and 64 bytes of
context around it) is identical in USA and EUR 1.2, and that no word the
patch writes points into .rodata (the only segment whose layout differs).

  BIS_V12_CODE_BIN_USA=... BIS_V12_CODE_BIN_EUR=... python3 build/check_eur_v12.py
"""
import hashlib, os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
usa = os.environ["BIS_V12_CODE_BIN_USA"]
eur = os.environ["BIS_V12_CODE_BIN_EUR"]
os.environ["BIS_V12_CODE_BIN"] = eur
sys.path.insert(0, HERE)
import gen_60fps_ff as ff        # noqa: E402
import gen_60fps_skip as sk      # noqa: E402

RO = (0x38A000, 0x3F0000)        # .rodata (EUR is 0x28 bytes longer: 0x65EA0 vs 0x65E78)
a, b = open(usa, "rb").read(), open(eur, "rb").read()
assert len(a) == len(b)
ok = True
for suf, on in (("skip", False), ("skip_fpson", True)):
    data, *_ = sk.build("v12", on)
    shipped = open(os.path.join(ff.ROOT, "patches", "skip", f"60fps_v12_{suf}.ips"), "rb").read()
    same = data == shipped
    ok &= same
    print(f"60fps_v12_{suf}.ips built from EUR: sha256 {hashlib.sha256(data).hexdigest()} "
          f"{'== shipped USA file' if same else '!= shipped USA file'}")
    for off, rec in ff.parse_ips(data):
        lo, hi = max(0, off - 64), off + len(rec) + 64
        if a[lo:hi] != b[lo:hi]:
            ok = False
            print(f"  DIFF around 0x{off + ff.BASE:X}")
        for k in range(0, len(rec) - 3, 4):
            w = struct.unpack_from("<I", rec, k)[0]
            if RO[0] <= w < RO[1]:
                ok = False
                print(f"  .rodata pointer 0x{w:X} written at 0x{off + ff.BASE + k:X}")
print("EUR 1.2: OK, use the game-1.2 files unchanged" if ok else "EUR 1.2: MISMATCH")
sys.exit(0 if ok else 1)

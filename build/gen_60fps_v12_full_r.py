#!/usr/bin/env python3
"""Generate 60fps R-toggle IPS patch for BIS v1.2.

STANDALONE patch - works on real 3DS hardware, no emulator mods needed.
Hold R button = 30fps (for stability in battles/transitions)
Release R = 60fps

Code cave: zero padding at the end of the last .text page (vaddr 0x389F00).
The exheader text segment ends at 0x389218 but is mapped as 650 whole RX
pages (to 0x38A000); the tail is zero-filled and unreferenced.

Button state is read from the game's HID object at 0x42A6C0+4 (the shared
memory base chosen by the kernel). Do not hardcode 0x1000201C: that
address is Azahar/Citra-only and data-aborts on real hardware.

Only the two genuine TaskBase frame-rate readers are patched (located by
unique instruction signature):
  - Main frame loop reader (v1.2: 0x13E8E8) -> BL toggle_cave
  - Init-time reader       (v1.2: 0x280A5C) -> MOV R0, #0

Earlier builds (v1.2-full-r through v1.2.4) also patched several unrelated
+0x3D accesses from a blind offset scan:
  - 0x363250: Character::getRank() (BL 0x27C124; LDRB R0, [R4, #0x3D]) ->
    forcing MOV R0, #0 reset every character's rank to 0 (Mushroom / Bronze
    Boss Rank) while levels remained intact (GameBanana #14245766).
  - 0x27C224/0x27C238/0x27C24C: rank computation inside 0x27C124 (Ranks 3,
    2, 1 forced to 0).
  - 0x112B54/0x112CB0/0x36C114 (nngx command list flags) and 0x1828D8
    (unrelated battle/object struct copy).
None of those are part of the frame-rate object; all are left untouched.
"""

import hashlib
import os
import struct

CODE_BIN = os.environ.get(
    "BIS_V12_CODE_BIN",
    os.path.expanduser("~/projects/bis/tmp/update_v12/exefs_dir/code.bin"),
)
OUTPUT = os.path.join(os.path.dirname(__file__), "..", "patches", "60fps_v12_full_r.ips")

BASE = 0x100000
HID_OBJECT = 0x0042A6C0
TEXT_END_FOFF = 0x289218       # exheader .text size (v1.2)
TEXT_PAGE_END_FOFF = 0x28A000  # 650 pages; .rodata starts at vaddr 0x38A000
CAVE_FOFF = 0x289F00
CAVE_VADDR = BASE + CAVE_FOFF

# Unique 6-instruction signatures for the two genuine TaskBase +0x3D readers
# (target LDRB is at +4 bytes from the start of each signature).
MAIN_READER_SIG = struct.pack(
    "<6I",
    0xE5D4203C,  # LDRB R2, [R4, #0x3C]
    0xE5D4103D,  # LDRB R1, [R4, #0x3D]  <-- patch target (+4)
    0xE5C40047,  # STRB R0, [R4, #0x47]
    0xE5C42044,  # STRB R2, [R4, #0x44]
    0xE3510002,  # CMP  R1, #2
    0xE5C41045,  # STRB R1, [R4, #0x45]
)
INIT_READER_SIG = struct.pack(
    "<6I",
    0xE5D4103C,  # LDRB R1, [R4, #0x3C]
    0xE5D4003D,  # LDRB R0, [R4, #0x3D]  <-- patch target (+4)
    0xE5C47046,  # STRB R7, [R4, #0x46]
    0xE5C41044,  # STRB R1, [R4, #0x44]
    0xE5C46378,  # STRB R6, [R4, #0x378]
    0xE5C40045,  # STRB R0, [R4, #0x45]
)


def find_unique(code, sig, name):
    hits = []
    pos = code.find(sig)
    while pos != -1:
        hits.append(pos)
        pos = code.find(sig, pos + 1)
    assert len(hits) == 1, f"Expected unique match for {name}, found {len(hits)}: {[hex(h + BASE) for h in hits]}"
    return hits[0]


def bl(src_vaddr, dst_vaddr):
    off = (dst_vaddr - (src_vaddr + 8)) // 4
    assert -(1 << 23) <= off < (1 << 23)
    return 0xEB000000 | (off & 0x00FFFFFF)


def make_ips(records):
    """Build IPS file from list of (offset, data) tuples."""
    buf = b"PATCH"
    for offset, data in sorted(records):
        assert 0 <= offset <= 0xFFFFFF, f"Offset {offset:#x} out of range"
        assert len(data) <= 0xFFFF, f"Data too large: {len(data)}"
        buf += struct.pack(">I", offset)[1:]  # 3-byte BE offset
        buf += struct.pack(">H", len(data))  # 2-byte BE size
        buf += data
    buf += b"EOF"
    return buf


def main():
    with open(CODE_BIN, "rb") as f:
        code = f.read()

    records = []

    # 1. CODE CAVE at file offset 0x289F00 (vaddr 0x389F00) - 44 bytes
    cave = struct.pack(
        "<11I",
        0xE92D4004,  # PUSH {R2,LR}
        0xE59F201C,  # LDR  R2,[PC,#0x1C]   ; =HID_OBJECT
        0xE5922004,  # LDR  R2,[R2,#4]      ; shm base
        0xE3520000,  # CMP  R2,#0
        0x0A000002,  # BEQ  default_60
        0xE592201C,  # LDR  R2,[R2,#0x1C]   ; current pad
        0xE3120C01,  # TST  R2,#0x100       ; R button (bit 8)
        0x13A01001,  # MOVNE R1,#1          ; R held -> 30fps
        0x03A01000,  # MOVEQ R1,#0          ; default_60 / R released -> 60fps
        0xE8BD8004,  # POP  {R2,PC}
        HID_OBJECT,
    )
    assert len(cave) == 44
    assert code[TEXT_END_FOFF:TEXT_PAGE_END_FOFF] == bytes(TEXT_PAGE_END_FOFF - TEXT_END_FOFF), (
        "end-of-text padding is not all zero"
    )
    assert TEXT_END_FOFF <= CAVE_FOFF and CAVE_FOFF + len(cave) <= TEXT_PAGE_END_FOFF
    records.append((CAVE_FOFF, cave))

    # 2. MAIN FRAME LOOP READER (signature-located; v1.2: vaddr 0x13E8E8)
    main_foff = find_unique(code, MAIN_READER_SIG, "main TaskBase +0x3D reader") + 4
    main_vaddr = BASE + main_foff
    records.append((main_foff, struct.pack("<I", bl(main_vaddr, CAVE_VADDR))))
    print(f"  Main reader: vaddr 0x{main_vaddr:06X} (file 0x{main_foff:06X}) -> BL 0x{CAVE_VADDR:06X}")

    # 3. INIT-TIME READER (signature-located; v1.2: vaddr 0x280A5C)
    init_foff = find_unique(code, INIT_READER_SIG, "init TaskBase +0x3D reader") + 4
    init_vaddr = BASE + init_foff
    records.append((init_foff, struct.pack("<I", 0xE3A00000)))  # MOV R0, #0
    print(f"  Init reader: vaddr 0x{init_vaddr:06X} (file 0x{init_foff:06X}) -> MOV R0, #0")

    ips_data = make_ips(records)
    os.makedirs(os.path.dirname(OUTPUT), exist_ok=True)
    with open(OUTPUT, "wb") as f:
        f.write(ips_data)

    print(f"\nGenerated {OUTPUT}")
    print(f"  Size: {len(ips_data)} bytes, {len(records)} records")
    print(f"  sha256: {hashlib.sha256(ips_data).hexdigest()}")


if __name__ == "__main__":
    main()

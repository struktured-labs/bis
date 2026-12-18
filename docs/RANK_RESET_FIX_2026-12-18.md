# Character Rank Reset Fix (GameBanana #14245766)

Date: 2026-12-18

## Summary

User **MarioFan10** reported on GameBanana (mod 653851, post 14245766) that
applying the v1.2 60fps patch on 3DS reset character ranks while keeping levels
intact, and removing the patch restored ranks to normal.

## Root Cause

Earlier generator scripts (`build/gen_60fps_v12_full_r.py` and
`build/gen_60fps_v10_full_r.py`, inherited by v1.2.1–v1.2.4) included several
false-positive `+0x3D` instruction patches from a blind offset scan. Those
instructions belong to **unrelated structs** whose fields happen to sit at
offset `+0x3D`, not to the `TaskBase` frame-rate object:

### Game 1.2 (USA & EUR)
- **`0x363250`** inside `0x363244` (`PUSH {R4,LR}; MOV R4,R0; BL 0x27C124; LDRB R0,[R4,#0x3D]; POP {R4,PC}`):
  This is **`Character::getRank()`**, not a frame-rate getter. Replacing
  `LDRB R0,[R4,#0x3D]` with `MOV R0,#0` forced `getRank()` to return `0`
  (Mushroom Rank for Mario & Luigi, Bronze Boss Rank for Bowser) for every
  character on file select and status screens, without touching save data.
  Isolation testing confirmed patching `0x363250` alone reproduces the full
  rank reset.
- **`0x27C224` / `0x27C238` / `0x27C24C`** inside `0x27C124`:
  `0x27C124` is the **character stat & rank computation function**, not an
  FPS setter. It compares character level against rank-threshold tables and
  writes the resulting rank (0–5) via `STRB R0,[R4,#0x3D]` at `0x27C260`.
  Replacing `MOV R0,#3`, `MOV R0,#2`, and `MOV R0,#1` with `MOV R0,#0`
  corrupted Ranks 1–3.
- **`0x112B54` / `0x112CB0` / `0x36C114`** (nngx command-list `+0x3D` flags)
  and **`0x1828D8`** (unrelated battle/object `+0x3D` copy).

### Game 1.0 (USA)
- Game 1.0 did **not** patch `0x36311C` (the v1.0 `getRank()` getter), so
  existing Rank 5 saves still displayed Rainbow / Final Boss Rank.
- However, Game 1.0 **did** patch **`0x27C24C` / `0x27C260` / `0x27C274`**
  (Ranks 3, 2, 1 forced to 0) and NOPed **`0x27C288`** (`STRB R0,[R4,#0x3D]`),
  which prevented rank-ups on level-up from writing to memory, plus unrelated
  `+0x3D` sites `0x182900` and `0x24B474`.

## Fix

Both `build/gen_60fps_v12_full_r.py` and `build/gen_60fps_v10_full_r.py` now
patch **only** the two genuine `TaskBase` frame-rate readers (located via
unique 6-instruction signatures, matching `docs/REAL_HARDWARE_RULES.md`) plus
the 44-byte HID toggle cave at `0x389F00`:

- **Main frame loop reader** (`v1.2: 0x13E8E8`, `v1.0: 0x13E918`) -> `BL 0x389F00`
- **Init-time reader** (`v1.2: 0x280A5C`, `v1.0: 0x280A84`) -> `MOV R0,#0`

All downstream patches (`patches/ff/*` and `patches/skip/*`) were regenerated
from the updated base patches. Static compatibility check against EUR 1.2
(`check_eur_v12.py`) confirms `60fps_v12_skip.ips` and
`60fps_v12_skip_fpson.ips` remain **100% byte-for-byte identical** on EUR 1.2.

## Headless Stock Azahar Verification (2026-12-18)

Tested on stock Azahar (private Xvfb, `WAYLAND_DISPLAY` unset) with late-game
save (Mario LV 50, Luigi LV 50, Bowser LV 32):

| Check | USA 1.2 (`60fps_v12_skip.ips`) | USA 1.0 (`60fps_v10_skip.ips`) |
|-------|----------------------------------|----------------------------------|
| File Select Ranks | Mario/Luigi Rainbow, Bowser Final Boss | Mario/Luigi Rainbow, Bowser Final Boss |
| Status Screen Ranks | Mario/Luigi Rainbow (LV 50), Bowser Final Boss (LV 32) | Mario/Luigi Rainbow (LV 50), Bowser Final Boss (LV 32) |
| Field FPS | 60 FPS (60, 60, 60, 59, 60) | 60 FPS (60, 60, 60, 60, 60) |
| Hold L (field) | 30 FPS (30, 30, 30, 30, 30) | 30 FPS (30, 30, 30, 29, 30) |
| Release L (field) | 60 FPS (60, 60, 60, 60, 60) | 60 FPS (60, 60, 60, 60, 60) |
| Counter at boot | OFF | OFF |
| L+SELECT toggle | OFF -> ON (60) -> OFF -> ON (60) -> OFF | OFF -> ON (60) -> OFF -> ON (60) -> OFF |
| Battle FPS (Dark Bowser) | 60 FPS (60, 58, 60, 60, 60) | — |
| Hold / Release L (battle) | 30 FPS -> 60 FPS | — |
| Battle L+SELECT toggle | OFF -> ON (60) -> OFF | — |
| Cutscene skip (tap/hold START vs hold R) | Tap & Hold START reach battle in <19s; Hold R still mid-dialogue | — |

Evidence screenshots:
- `docs/img/v12_fixed_ranks.png`
- `docs/img/v10_fixed_ranks.png`

Note: Verified in headless stock Azahar; not yet tested on real 3DS hardware.

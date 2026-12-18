---
type: challenge
platform: Hack The Box
category: "gamepwn"
difficulty: "easy"
status: Documents
date_started: 2026-03-17
date_completed: 2026-03-17
tags:
  - htb
  - challenge
---

# InfiniteDoge

## Overview

**Category:** gamepwn
**Difficulty:** easy
**Platform:** Hack The Box
**Date:** 2026-03-17

> [!note] Challenge Scenario
>
> > A game development startup has created 'InfiniteDoge', but it appears to be broken. If you manage to fix it, let us know if you enjoyed this promising game.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### Technology Stack

- **Unity game with Mono runtime** — presence of `Assembly-CSharp.dll` in `Managed/` folder (NOT IL2CPP)
- **OPS Obfuscator** — string encryption with XOR algorithm: `decrypted[i] = encrypted[i] ^ i ^ 0xAA`
- **CodeStage Anti-Cheat Toolkit (ACTk)** — ObscuredInt for score, ObscuredString, ObscuredCheatingDetector, SpeedHackDetector

### Key Classes (obfuscated names)

| Class                            | Purpose                                                                                          |
| -------------------------------- | ------------------------------------------------------------------------------------------------ |
| `a`                              | Camera controller — `dw(int,int,int)` moves camera to position                                   |
| `b`                              | Destroyer — destroys game objects after delay                                                    |
| `c`                              | Holds `ObscuredString brc` field — **DECOY flag** `HTB{S0m3th1ng_h3r3_h4ck!}` (never displayed!) |
| `e`                              | Doge/coin controller — score increment, win condition check                                      |
| `o`                              | **TilemapRenderer controller** — hides/shows tilemap with the REAL flag                          |
| `Player`                         | Player movement, lives, score (ObscuredInt)                                                      |
| `<PrivateImplementationDetails>` | OPS string decryption                                                                            |

### OPS String Encryption

The static constructor (`.cctor`) of `<PrivateImplementationDetails>` class:

1. Loads 8929 encrypted bytes from FieldRVA `D_00017318`
2. Decrypts in-place: `a__[i] = (a__[i] ^ i ^ 0xAA) & 0xFF`
3. Individual methods (`a()`, `b()`, etc.) extract substrings by offset+length

### Win Condition Analysis

Class `e` (doge controller) `Update()` method checks if score >= 1,000,000:

```
IL_00ed: ldc.i4 1000000
IL_00f2: blt.s IL_0108
IL_00f4: ldarg.0
IL_00f5: ldfld class a e::brf
IL_00fa: ldc.i4 -387
IL_00ff: ldc.i4.s -11
IL_0101: ldc.i4.s -10
IL_0103: callvirt instance void class a::dw(int32, int32, int32)
```

When score >= 1M: camera moves to position (-387, -11, -10).

Class `o` (TilemapRenderer controller):

- `Start()`: Gets TilemapRenderer component and **disables it** (`set_enabled(false)`)
- `Update()`: When score >= 1,000,000, **enables** the TilemapRenderer (`set_enabled(true)`)

This means the flag is **drawn as tiles in a Tilemap** that becomes visible only when you "win".

## Exploitation

### Step 1: Decompile with monodis

```bash
monodis Assembly-CSharp.dll > assembly.il
# Output: 44,252 lines of IL disassembly
```

### Step 2: Decrypt OPS Obfuscator strings (decoy analysis)

```python
# Decrypt the first string (method a() → offset=0, length=25)
raw = bytes.fromhex('e2ffead2fd9fc19ed6cb91cfc1f8cc96c888e7d18adcd79ccf')
flag_decoy = bytes((raw[i] ^ i ^ 0xAA) & 0xFF for i in range(25))
# Result: HTB{S0m3th1ng_h3r3_h4ck!}
```

This is stored in class `c` field `brc` as ObscuredString but **never read or displayed anywhere** — a deliberate decoy/red herring.

### Step 3: Extract Flag from Tilemap using UnityPy

```python
#!/usr/bin/env python3
import UnityPy
from PIL import Image, ImageDraw

env = UnityPy.load("InfiniteDoge_Data")

for obj in env.objects:
    if obj.type.name == "Tilemap":
        data = obj.read()
        # 282 tiles, X range: -398 to -303, Y range: -22 to -4
        # 3 different sprite indices (0=green, 1=red, 2=blue)

        positions = []
        min_x, max_x = float('inf'), float('-inf')
        min_y, max_y = float('inf'), float('-inf')

        for pos_data, tile_data in data.m_Tiles:
            x, y = pos_data.x, pos_data.y
            positions.append((x, y, tile_data.m_TileSpriteIndex))
            min_x, max_x = min(min_x, x), max(max_x, x)
            min_y, max_y = min(min_y, y), max(max_y, y)

        scale = 10
        width = (max_x - min_x + 1) * scale
        height = (max_y - min_y + 1) * scale
        img = Image.new('RGB', (width, height), 'black')
        draw = ImageDraw.Draw(img)

        colors = {0: '#00FF00', 1: '#FF0000', 2: '#0000FF'}
        for x, y, sprite_idx in positions:
            px = (x - min_x) * scale
            py = (max_y - y) * scale  # Flip Y axis
            draw.rectangle([px, py, px+scale-1, py+scale-1],
                          fill=colors.get(sprite_idx, 'white'))

        img.save('tilemap_flag.png')
        print(f"Saved tilemap: {len(positions)} tiles")
```

The rendered tilemap image clearly shows pixel-art text:

```
    FLAG
     IS
HTB{REDACTED}
```

### Failed/Misleading Approaches

1. **Decoy flag in code**: `HTB{S0m3th1ng_h3r3_h4ck!}` stored in class `c` ObscuredString field `brc` — set in constructor but NEVER read or displayed anywhere. Pure red herring.
2. **Texture extraction**: Extracted all Texture2D assets (logo.png, doge.png, OverWorld_Sprite.png, cursor.png) — no flag in any texture.
3. **Base64 strings**: Many Base64-encoded strings in the decrypted string table turned out to be ACTk ObscuredString encrypted values for normal game strings, not flags.
4. **Multiple obfuscated methods**: Class `e` had multiple methods (`gwj`, `Update`, `mxe`) with different score thresholds and camera positions — only `Update()` is the real one called by Unity.

> [!info] Tools Used
>
> - `python3`
> - `pillow`
> - `monodis`
> - `unitypy`

## Flag

`HTB{...}`

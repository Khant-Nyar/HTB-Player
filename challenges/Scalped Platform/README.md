---
type: challenge
platform: Hack The Box
category: "hardware"
difficulty: "easy"
status: Documents
date_started: 2026-08-07
date_completed: 2026-08-07
tags:
  - htb
  - challenge
---

# Scalped Platform

## Overview

> [!note] Challenge Scenario
>
> > A satellite On-Board Computer (OBC) was recovered from a damaged flatsat, but critical components are missing and the system can no longer complete its boot sequence. While the hardware appears unusable, traces of its previous configuration may still remain. Investigate the abandoned onboard computer and recover what was left behind.
>
> A raw TCP service (`154.57.164.82:32559`) exposes a U-Boot serial console (a QEMU-based Zynq-7010 CubeSat OBC emulation). All bootable storage is unavailable, but the I2C EEPROMs still hold recoverable configuration. The goal is to reconstruct the secret material left behind in the EEPROMs and decrypt the flag.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in the available material.

## Vulnerability

Connecting with `nc 154.57.164.82 32559` prints a U-Boot boot log and drops to a `=>` prompt.

Key boot output that maps directly to the scenario:

- `Bloblist not found` / `alloc space exhausted`
- `U-Boot 2026.04-rc5-00011-gc24a72c35abe (Mar 30 2026)`, DRAM 512 MiB, Flash 64 MiB
- `Loading Environment from EEPROM...  *** Warning - EEPROM erased, fallback to other I2C bus`
- `Loading Environment from EEPROM...  *** Warning - bad CRC, using default environment`
- Every boot device fails: `mmc0`/`mmc1` "no card present", `sf0` "SPI bus probe failed", `usb0` "(not available)" → `No bootflows found`.

So the "missing critical components" are the MMC / SPI-flash / USB devices, and the "traces of previous configuration" are the I2C EEPROMs whose stored environment failed to load.

`printenv` reveals the board identity and — crucially — where the environment lives:

- `board=flat-cubesat-obc1`
- `cpu=XC7Z010` (Xilinx Zynq-7010)
- `vendor=SpaceAgency`
- `env_offset=0x800` ← location of the redundant/secondary environment copy

`help` shows a limited command set: `env`, `printenv`, `setenv`, `run`, `i2c`, `md`, `mw`. There is **no `sf` command** (SPI flash inaccessible), so recovery must go through **I2C**.

## Exploitation

### 1. Enumerate the I2C buses

```
=> i2c bus
Bus 0: ...
Bus 1: ...

=> i2c dev 0 ; i2c probe
Valid chip addresses: 18 50

=> i2c dev 1 ; i2c probe
Valid chip addresses: 18 50 68
```

Chip roles:

- `0x50` — AT24-style EEPROM (environment storage) — **the target**.
- `0x18` — small sensor with config registers, no useful data.
- `0x68` — RTC (bus 1 only), BCD time/date registers + empty NVRAM — dead end.

### 2. Dump the EEPROMs with `i2c md`

Syntax: `i2c md <chip> <offset>.<offset_len_bytes> <count>`. The `0x50` EEPROMs use a **2-byte internal address**, so the `.2` suffix is required.

**Bus 0 EEPROM (0x50):** first `0x100` bytes are `0xFF` ("erased"), but at offset `0x100` there is plaintext key material:

```
=> i2c dev 0
=> i2c md 50 100.2 60
AES_KEY=0ae10173c98c6e870acb6b7730aafc80a013ed97c4c2784d6a70fa8342fb6157
IV=d2c0b796c0851a25d5082f9a521872a2
AES_MODE=CBC
```

32-byte key ⇒ AES-256, 16-byte IV, CBC mode.

**Bus 1 EEPROM (0x50):** offset `0x000` holds a saved U-Boot environment (leading 4-byte CRC `68 01 b4 6c` then qemu-arm default vars) — this is the env with the "bad CRC" that U-Boot rejected; nothing sensitive here.

Because `env_offset=0x800`, a **second (redundant) environment copy** lives at offset `0x800`. Dumping it reveals a custom variable among slightly corrupted board vars:

```
=> i2c dev 1
=> i2c md 50 800.2 100
...
encrypted_flag=bcd055a6c65bee0dbb4c210cd837ac8920424ef5b8efbe7a8a8b2b18c024d6e4
...
```

64 hex chars = 32 bytes = exactly two AES blocks.

### 3. Decrypt (combine artifacts across buses)

The key/IV/mode came from **bus 0 @ 0x100**; the ciphertext came from **bus 1 @ 0x800**. AES-256-CBC decrypt:

```python
#!/usr/bin/env python3
from Crypto.Cipher import AES

key = bytes.fromhex("0ae10173c98c6e870acb6b7730aafc80a013ed97c4c2784d6a70fa8342fb6157")
iv  = bytes.fromhex("d2c0b796c0851a25d5082f9a521872a2")
ct  = bytes.fromhex("bcd055a6c65bee0dbb4c210cd837ac8920424ef5b8efbe7a8a8b2b18c024d6e4")

pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
# strip PKCS#7 padding
pt = pt[:-pt[-1]]
print(pt.decode())
```

The plaintext has valid PKCS#7 padding (`\x06` × 6) and yields the flag.

### Semantic note / lesson

The flag itself explains the theme: **"eeprom doesn't forget"** (`33pr0m_d035n7_f0rg37`). Even though the OBC could not boot and its environment was flagged as erased / bad-CRC, the EEPROM contents persisted (AES key on bus 0, encrypted flag in the redundant env copy at `env_offset=0x800` on bus 1) and were recoverable straight from the U-Boot console via `i2c`.

## Flag

`HTB{...}`

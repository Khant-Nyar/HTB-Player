---
type: challenge
platform: Hack The Box
category: "reverse"
difficulty: "medium"
status: Documents
date_started: 2026-07-16
date_completed: 2026-07-16
tags:
  - htb
  - challenge
---

# HILLarious

## Overview

**Category:** reverse
**Difficulty:** medium
**Platform:** Hack The Box
**Date:** 2026-07-16

> [!note] Challenge Scenario
>
> > During a typical workday, one of Blackink-corp's servers was attacked by an executable that encrypted all files of a secret project. The security team recovered the ransomware and encrypted files; recover the project data.
>
> The challenge supplied a ransomware executable and three encrypted files. The goal was to reverse the encryption format and recover the secret project data. No flag format was stated explicitly, but the recovered secret uses the `HTB{...}` format.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### Binary reconnaissance

The initial checks identify a stripped, position-independent x86-64 ELF packed with UPX 5.20:

```bash
file ransom
upx -t ransom
upx -d ransom -o ransom.unpacked
file ransom.unpacked
strings -a ransom.unpacked
objdump -d ransom.unpacked > ransom.asm
```

Unpacking removes the compression layer and makes the encryption routines directly available for static analysis. The challenge title, **HILLarious**, is the main semantic clue: the ransomware uses a Hill-style matrix cipher.

### Encrypted file format

Every encrypted file begins with this 20-byte little-endian structure:

```c
struct snar_header {
    char     magic[4];       // "SNAR"
    uint64_t timestamp;
    uint32_t plaintext_len;
    uint32_t version;        // 1
};
```

Equivalently, Python can parse it with `struct.unpack("<4sQII", blob[:20])`. The ciphertext length is the original length rounded up to an even number because the Hill transform processes two-byte vectors.

### Timestamp-derived key material

The timestamp is not merely metadata. Its eight little-endian bytes are hashed using 64-bit FNV-1a:

```text
offset basis = 0xCBF29CE484222325
prime        = 0x00000100000001B3
seed         = FNV1a64(pack("<Q", timestamp)) XOR 0xDEADBEEFCAFEBABE
```

The little-endian representation of `seed` is the repeating eight-byte XOR key. The same seed initializes an LCG-like sequence:

```text
s1 = seed * 0x5851F42D4C957F2D + 0x6C576FAC43FD007C  (mod 2^64)
s2 = s1   * 0x5851F42D4C957F2D + 0x14057B7EF767814F  (mod 2^64)
s3 = s2   * 0x5851F42D4C957F2D + 0x14057B7EF767814F  (mod 2^64)
s4 = s3   * 0x5851F42D4C957F2D + 0x14057B7EF767814F  (mod 2^64)
```

The low bytes form the row-major matrix

```text
M = [[(s1 & 0xff) | 1,  s2 & 0xff],
     [ s3 & 0xff,       (s4 & 0xff) | 1]]
```

The diagonal entries are forced odd. The binary also checks that the determinant is invertible modulo 256.

### Encryption and inversion

For an odd-length plaintext, encryption appends `0x01`. Each pair `(x0, x1)` is transformed modulo 256:

```text
y0 = a*x0 + b*x1 (mod 256)
y1 = c*x0 + d*x1 (mod 256)
```

The resulting bytes are then XORed with the repeating seed bytes. Therefore decryption proceeds in reverse order:

1. XOR the ciphertext with the eight-byte key.
2. Compute `det = a*d - b*c (mod 256)` and `det^-1 (mod 256)`.
3. Construct the inverse matrix:

   ```text
   M^-1 = det^-1 * [[d, -b], [-c, a]] (mod 256)
   ```

4. Apply the inverse matrix to each byte pair.
5. Truncate to the original length recorded in the header, removing any padding without guessing.

No known-plaintext recovery or embedded per-file static key is required: all key material is deterministically regenerated from the header timestamp and constants in the binary.

## Exploitation

The following solver implements the complete recovery process:

```python
#!/usr/bin/env python3
"""Decrypt HILLarious ransomware SNAR files."""

from __future__ import annotations

import argparse
import struct
from pathlib import Path

MASK64 = (1 << 64) - 1
FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
SEED_MASK = 0xDEADBEEFCAFEBABE
LCG_MULT = 0x5851F42D4C957F2D
LCG_INC_FIRST = 0x6C576FAC43FD007C
LCG_INC_NEXT = 0x14057B7EF767814F

def derive(timestamp: int) -> tuple[bytes, tuple[int, int, int, int]]:
    """Return the repeating XOR key and row-major 2x2 Hill matrix."""
    seed = FNV_OFFSET
    for byte in struct.pack("<Q", timestamp):
        seed = ((seed ^ byte) * FNV_PRIME) & MASK64
    seed ^= SEED_MASK


    xor_key = struct.pack("<Q", seed)
    state1 = (seed * LCG_MULT + LCG_INC_FIRST) & MASK64
    state2 = (state1 * LCG_MULT + LCG_INC_NEXT) & MASK64
    state3 = (state2 * LCG_MULT + LCG_INC_NEXT) & MASK64
    state4 = (state3 * LCG_MULT + LCG_INC_NEXT) & MASK64
    matrix = (
        (state1 & 0xFF) | 1,
        state2 & 0xFF,
        state3 & 0xFF,
        (state4 & 0xFF) | 1,
    )
    return xor_key, matrix

def decrypt_blob(blob: bytes) -> tuple[bytes, dict[str, object]]:
    if len(blob) < 20:
        raise ValueError("file is shorter than the SNAR header")


    magic, timestamp, plain_len, version = struct.unpack("<4sQII", blob[:20])
    if magic != b"SNAR":
        raise ValueError(f"bad magic: {magic!r}")
    if version != 1:
        raise ValueError(f"unsupported version: {version}")

    ciphertext = blob[20:]
    expected = (plain_len + 1) & ~1
    if len(ciphertext) != expected:
        raise ValueError(
            f"ciphertext size {len(ciphertext)} != expected padded size {expected}"
        )

    xor_key, (a, b, c, d) = derive(timestamp)
    hill = bytes(value ^ xor_key[i & 7] for i, value in enumerate(ciphertext))


    determinant = (a * d - b * c) & 0xFF
    determinant_inv = pow(determinant, -1, 256)
    ia = d * determinant_inv & 0xFF
    ib = -b * determinant_inv & 0xFF
    ic = -c * determinant_inv & 0xFF
    id_ = a * determinant_inv & 0xFF

    plaintext = bytearray()
    for i in range(0, len(hill), 2):
        y0, y1 = hill[i:i + 2]
        plaintext.append((ia * y0 + ib * y1) & 0xFF)
        plaintext.append((ic * y0 + id_ * y1) & 0xFF)

    metadata: dict[str, object] = {
        "timestamp": timestamp,
        "plain_len": plain_len,
        "version": version,
        "derived_seed": int.from_bytes(xor_key, "little"),
        "xor_key": xor_key.hex(),
        "matrix": (a, b, c, d),
        "determinant_mod_256": determinant,
    }
    return bytes(plaintext[:plain_len]), metadata


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="print plaintext instead of writing .dec files",
    )
    args = parser.parse_args()

    for source in args.files:
        plaintext, metadata = decrypt_blob(source.read_bytes())
        print(f"{source}: {metadata}")
        if args.stdout:
            print(plaintext.decode("utf-8", errors="replace"), end="")
            if not plaintext.endswith(b"\n"):
                print()
        else:
            destination = source.with_suffix(source.suffix + ".dec")
            destination.write_bytes(plaintext)
            print(f"wrote {destination}")


if __name__ == "__main__":
    main()
```

Run it against all three encrypted files:

```bash
python3 decrypt.py notes.txt.enc document.txt.enc secret.txt.enc
```

The recovered files contain:

- `notes.txt.enc.dec`: `This is a simple note`
- `document.txt.enc.dec`: Blackink-corp meeting notes dated `2026-04-01`, including authentication, audit, and datacenter migration items
- `secret.txt.enc.dec`: the flag

As a correctness check, each recovered plaintext was passed through a reimplementation of the encryption routine. All three regenerated files matched their original ciphertexts byte-for-byte, validating the header parser, key derivation, matrix orientation, padding, and XOR order.

> [!info] Tools Used
>
> - `python3`
> - `objdump`
> - `file`
> - `strings`
> - `upx`

## Flag

`HTB{...}`

---
type: challenge
platform: Hack The Box
category: "crypto"
difficulty: "medium"
status: Documents
date_started: 2026-08-23
date_completed: 2026-08-23
tags:
  - htb
  - challenge
---

# Noise Codex

## Overview

**Category:** crypto
**Difficulty:** medium
**Platform:** Hack The Box
**Date:** 2026-08-23

> [!note] Challenge Scenario
>
> > Don't trust it. Don't worship it. Just run it.
>
> The archive contains `source.py` and `output.txt`. The script turns the flag into bits, encrypts each bit with a custom noisy arithmetic construction, and stores a list of large integers in `output.txt`.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

The core operation in `source.py` is:

```python
c = anchor * distortion + 2 * entropy + b
```

where:

- `anchor` is a hidden 1024-bit prime,
- `distortion` is random in `[anchor, anchor**2]`,
- `entropy` is random in `[2**256, 2**512]`,
- `b` is one plaintext bit.

So every ciphertext can be rewritten as:

```text
c = anchor * q + r
r = 2 * entropy + b
```

and the important bound is:

```text
r < 2^513
```

That is exactly an approximate common divisor setup: many values share the same hidden divisor `anchor`, and each one is perturbed only by a comparatively small additive error. This is also why the task is **not** brute force and **not** generic encoding or steganography. The intended weakness is lattice recovery of the hidden common divisor.

The same pattern appears in DGHV-style toy constructions: if the noise is small enough compared to the hidden modulus and we have several samples, LLL can recover the missing structure.

## Exploitation

Take the first 8 ciphertext samples `x0, x1, ..., x7` and build the standard ACD lattice with scaling factor `2^513`:

- first row: `[2^513, x1, x2, ..., x7]`
- diagonal rows: `-x0` on the diagonal

In code this is:

```python
M[0, 0] = 2^513
M[0, j] = xj
M[j, j] = -x0
```

After LLL reduction, a short vector reveals a multiple of the unknown quotient from `x0 = anchor * a0 + r0`. Dividing `x0` by that recovered quotient gives the exact hidden `anchor`.

Once `anchor` is known, decryption becomes trivial. Because each remainder is `r = 2 * entropy + b`, the remainder modulo `anchor` keeps its parity, so:

```python
bit = (c % anchor) % 2
```

Applying this to all 328 ciphertexts yields 328 bits, which decode cleanly into 41 ASCII bytes and produce the flag.

Full solver:

```python
#!/usr/bin/env python3
import ast
from fpylll import IntegerMatrix, LLL

NOISE_BITS = 512
MULT = 1 << (NOISE_BITS + 1)

def recover_anchor(samples):
    t = len(samples)
    x0 = samples[0]
    M = IntegerMatrix(t, t)
    M[0, 0] = MULT
    for j in range(1, t):
        M[0, j] = samples[j]
        M[j, j] = -x0
    LLL.reduction(M)
    v0 = int(M[0, 0])
    if v0 % MULT != 0:
        raise ValueError("failed to recover anchor")
    a0 = abs(v0 // MULT)
    return x0 // a0


def bits_to_text(bits):
    return "".join(chr(int(bits[i:i + 8], 2)) for i in range(0, len(bits), 8))

def main():
    with open("output.txt", "r") as f:
        ciphertext = ast.literal_eval(f.read())

    anchor = recover_anchor(ciphertext[:8])
    bits = "".join(str((c % anchor) % 2) for c in ciphertext)
    flag = bits_to_text(bits)

    print(f"anchor_bits={anchor.bit_length()}")
    print(flag)

if __name__ == "__main__":
    main()
```

> [!info] Tools Used
>
> - `python3`
> - `fpylll`

## Flag

`HTB{...}`

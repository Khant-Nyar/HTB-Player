---
type: challenge
platform: Hack The Box
category: "crypto"
difficulty: "hard"
status: Documents
date_started: 2026-06-17
date_completed: 2026-06-17
tags:
  - htb
  - challenge
---

# Raining Primes

## Overview

> [!note] Challenge Scenario
>
> > Acid rain, blood rain, heavy rain... There are many types of rain. I have just come up with another one: the primes rain. Take a large umbrella or go phantom!
>
> A downloadable `server.py` plus a remote netcat-style instance exposes a menu:
>
> 1. Generate prime
> 2. Update key
> 3. Encrypt flag
> 4. Exit
>
> The goal is to recover the AES-encrypted flag returned (indirectly) by option 3.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in the available material.

## Vulnerability

Parameters: `A,B,P,R = 384,256,1024,640`, with helpers `a() = randbits(384)`, `b() = randbits(256)`, and a single **secret prime** `r = getPrime(640)` generated once.

**RSA primes share a hidden modulus.** Each RSA prime is built as `p = a()*r + b()` constrained to `bit_length == 1024` and prime. So:

- `p ≡ bp (mod r)`, `q ≡ bq (mod r)` with `bp, bq ~256-bit` (strictly `< r`)
- `ap, aq ~384-bit`
- `n = p*q`, `e = 65537`

**Menu option 1 leaks fresh primes.** Each call returns a new `xⱼ = aⱼ·r + bⱼ` — many integers that all share the same hidden divisor `r` with small remainders. This is the textbook **Approximate Common Divisor (ACD)** setting.

**The key-derivation oracle (option 2) is attacker-controlled.** The AES-256 key starts as a hidden random value `n2b(b())` (32 null-padded bytes). `update_key(k1)` recomputes each key bit:

```
k0_i = a()*r + m_i        # m_i = 2*b() + current_key_bit_i
k_i  = k0_i * k1_i        # attacker fully controls the list k1
new_key_bit_i = (k_i mod r) mod 2
```

with the assertion constraint `r < k1_i <= 2**384 * r`.

**Flag encryption (option 3).** `enc_flag = AES-ECB(flag, key)` with PKCS7 pad; then `m = int(enc_flag)` and the server returns `(n, e, c=pow(m,e,n))`. `enc_flag` is ~48 bytes so `m` (~384 bits) is far smaller than `n` (~2048 bits), but `m^65537` still wraps mod `n`, so there is **no low-exponent shortcut** — we genuinely must factor `n`.

Three sub-problems: (1) recover `r`, (2) make the AES key known, (3) factor `n`.

## Exploitation

### Phase 1 — Recover the secret `r` via ACD + LLL

Collect 20 leaked primes `x0..x19 = aⱼ·r + bⱼ`. Build the classic ACD multiplier lattice with scaling `Mult = 2^(B+1) = 2^257`:

- row 0 = `[Mult, x1, x2, ..., x19]`
- row i (i ≥ 1) = `[0, ..., -x0, ..., 0]` (with `-x0` on the diagonal at column i)

After LLL, the first reduced row's leading entry is `a0 * Mult`, so `a0 = M[0,0] // Mult` and `r = x0 // a0` — recovered **exactly**. No SageMath needed; `fpylll` suffices.

```python
from fpylll import IntegerMatrix, LLL
B = 256

def recover_r(samples):
    t = len(samples); Mult = 1 << (B + 1); x0 = samples[0]
    M = IntegerMatrix(t, t); M[0, 0] = Mult
    for j in range(1, t):
        M[0, j] = samples[j]; M[j, j] = -x0
    LLL.reduction(M)
    v0 = M[0, 0]
    if v0 % Mult != 0:
        return None
    a0 = abs(v0 // Mult)
    return x0 // a0 if a0 else None
```

### Phase 2 — Force the AES key to all zeros (the crux)

Each new key bit is `(m_i · k1_i mod r) mod 2`, and we control `k1_i`. Choose `k1_i = 2*r` for every position:

- The constraint `r < 2r <= 2^384·r` holds.
- `k_i = k0_i · 2r ⇒ k_i ≡ 0 (mod r) ⇒ new bit = 0` for all 256 positions.

Multiplying by a multiple of the secret modulus kills the residue. The AES key becomes **32 null bytes** — a fully known AES-256 key. (This step needs `r` from Phase 1 to satisfy/abuse the constraint.)

```python
k1 = [2 * r] * 256   # send via menu option 2
```

### Phase 3 — Factor `n` with a quadratic identity, then decrypt

With `r` known, use the algebraic identity:

```
(ap·X + bp)(aq·X + bq) = (ap·aq)·X² + (ap·bq + aq·bp)·X + (bp·bq)
```

at `X = r`. All three coefficients are recoverable from `n` and `r`:

- `c0 = bp·bq = n mod r` (exact, since `bp·bq < r`)
- Let `T = (n - c0) // r = ap·aq·r + (ap·bq + aq·bp)`.
- `c2 = ap·aq = T//r - k` and `c1 = ap·bq + aq·bp = (T mod r) + k·r` for a small correction `k ∈ {0,1,2,3}` (the middle term occasionally exceeds `r`, producing a tiny carry).

For each `k`, test the discriminant `disc = c1² - 4·c2·c0`. When it is a perfect square, the rational roots of the quadratic give `bp/ap` and `bq/aq`, yielding `p = ap·r + bp`; verify `p | n`. **Deterministic** — no ECM and no factoring of the 512-bit product `bp·bq` (a fragile dead-end that was deliberately avoided).

```python
from math import isqrt, gcd

def isqrt_exact(x):
    if x < 0: return None
    s = isqrt(x)
    return s if s*s == x else None

def factor_with_r(n, r):
    s = n % r                 # = bp*bq exactly
    T = (n - s) // r          # = ap*aq*r + (ap*bq+aq*bp)
    base_c2 = T // r; base_c1 = T % r
    for k in range(0, 4):
        c2 = base_c2 - k; c1 = base_c1 + k * r; c0 = s
        disc = c1*c1 - 4*c2*c0
        sq = isqrt_exact(disc)
        if sq is None:
            continue
        for sgn in (sq, -sq):
            num = -c1 + sgn; den = 2 * c2
            g = gcd(num, den)
            if g == 0: continue
            ap = den // g; bp = -num // g
            if ap == 0: continue
            if ap < 0: ap, bp = -ap, -bp
            p = ap * r + bp
            if p > 1 and n % p == 0 and 1 < p < n:
                return p, n // p
    return None
```

Then standard RSA: `d = inverse(e, (p-1)(q-1))`; `m = pow(c,d,n)`; convert `m` to bytes (left-pad to a multiple of 16); AES-ECB decrypt with the 32-byte zero key; PKCS7 unpad → flag.

### Full remote solver

```python
#!/usr/bin/env python3
"""Raining Primes - remote solver. Usage: python3 solve.py HOST PORT"""
import sys, ast
from pwn import remote, context
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from fpylll import IntegerMatrix, LLL
from factor_quad import factor_with_r


context.log_level = 'info'
B = 256

def recover_r(samples):
    t = len(samples); Mult = 1 << (B + 1); x0 = samples[0]
    M = IntegerMatrix(t, t); M[0, 0] = Mult
    for j in range(1, t):
        M[0, j] = samples[j]; M[j, j] = -x0
    LLL.reduction(M)
    v0 = M[0, 0]
    if v0 % Mult != 0: return None
    a0 = abs(v0 // Mult)
    return x0 // a0 if a0 else None

def main():
    host, port = sys.argv[1], int(sys.argv[2])
    io = remote(host, port)
    def menu(opt):
        io.recvuntil(b'> '); io.sendline(str(opt).encode())


    samples = []
    for _ in range(20):
        menu(1)
        io.recvuntil(b"It's raining primes!\n")
        samples.append(int(io.recvline().strip()))
    r = recover_r(samples)
    print('[+] recovered r (bits):', r.bit_length())

    k1 = [2 * r] * B
    menu(2)
    io.recvuntil(b'Encrypted key:\n'); io.sendline(repr(k1).encode())

    menu(3)
    io.recvuntil(b'Encrypted flag:\n')
    n, e, c = ast.literal_eval(io.recvline().strip().decode())

    p, q = factor_with_r(n, r)
    assert p * q == n, 'factoring failed'
    d = pow(e, -1, (p - 1) * (q - 1))
    m = pow(c, d, n)
    ef = m.to_bytes((m.bit_length() + 7) // 8, 'big')
    if len(ef) % 16:
        ef = b'\x00' * (16 - len(ef) % 16) + ef
    pt = AES.new(bytes(32), AES.MODE_ECB).decrypt(ef)
    try:
        flag = unpad(pt, 16)
    except ValueError:
        flag = pt
    print('[+] FLAG:', flag.decode(errors='replace'))
    io.close()


if __name__ == '__main__':
    main()
```

Verified locally 5/5 end-to-end and 20/20 on the factoring routine, then first-shot on the live instance.

## Flag

`HTB{...}`

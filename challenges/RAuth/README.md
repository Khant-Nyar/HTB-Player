---
type: challenge
platform: Hack The Box
category: "reverse"
difficulty: "easy"
status: Documents
date_started: 2026-02-09
date_completed: 2026-02-09
tags:
  - htb
  - challenge
---

# RAuth

## Overview

**Category:** reverse
**Difficulty:** easy
**Platform:** Hack The Box
**Date:** 2026-02-09

> [!note] Challenge Scenario
>
> > My implementation of authentication mechanisms in C turned out to be failures. But my implementation in Rust is unbreakable. Can you retrieve my password?
>
> ELF 64-bit LSB PIE executable, x86-64, dynamically linked, with debug_info, not stripped. Rust binary `rauth`, compiled with Rust 1.47.0, implements authentication by encrypting the password with Salsa20 algorithm and comparing it to a reference ciphertext. A remote service is also provided at `154.57.164.83:30723`.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### Initial Reconnaissance

```bash
$ file rauth
ELF 64-bit LSB PIE executable, x86-64, dynamically linked, with debug_info, not stripped

$ strings rauth | grep -i salsa
salsa20-0.8.0
cipher-0.3.0

$ strings rauth | grep -E "password|auth|flag"
Welcome to secure login portal!
Enter the password to access the system:
Successfully Authenticated
You entered a wrong password!
Flag:
```

The binary is **not stripped** and contains debug_info — this significantly simplifies analysis. The strings show references to `salsa20-0.8.0` and `cipher-0.3.0` crates, which immediately points to the encryption algorithm.

Suspicious hex string in `.rodata`: `ef39f4f20e76e33bd25f4db338e81b10`

### Symbols (nm)

```bash
$ nm rauth | grep -E "salsa|rauth"
0000000000006460 T _ZN5rauth4main17h7d7aed61ae7734f4E
                   _ZN7salsa204core13Core$LT$R$GT$3new17h06163fbcdf79ba51E
                   _ZN79_$LT$salsa20..salsa..Salsa$LT$R$GT$..cipher..stream..StreamCipher$GT$19try_apply_keystream17hdbdc0561b68e3b6aE
```

Key functions:

- `rauth::main` @ 0x6460 — main logic
- `Salsa20::Core::new(key, nonce)` — cipher initialization
- `StreamCipher::try_apply_keystream` — applying keystream (encryption/decryption)

### Disassembling main (0x6460 — 0x6bd0)

Execution flow of main:

1. **Print greeting** — prints "Welcome to secure login portal!" and "Enter the password to access the system:"
2. **Read input** — reads password from stdin, trims trailing newline
3. **Load Salsa20 key** — 32 bytes from `.rodata` at address 0x39ca0: ASCII string `ef39f4f20e76e33bd25f4db338e81b10` (used as raw key bytes, not as hex)
4. **Load nonce** — 8 bytes from immediate value in instruction `movabsq $0x3361303732633464` @ 0x65e3 → little-endian ASCII `d4c270a3`
5. **Initialize cipher** — call `Salsa20::Core::new(key, nonce)` @ 0x6652
6. **Encrypt input** — copy input to new buffer, call `try_apply_keystream` @ 0x6759
7. **Check length** — compare encrypted input length with 0x20 (32 bytes) @ 0x67e0
8. **Compare with reference** — 32-byte reference ciphertext from `.rodata` @ 0x39cc0, comparison via SSE instructions `pcmpeqb` + `pmovmskb` (byte-wise SIMD comparison)
9. **Result** — on match: "Successfully Authenticated" + decrypt and print flag; otherwise: "You entered a wrong password!"

### Extracting Crypto Parameters

```
Key   (32 bytes @ 0x39ca0): b'ef39f4f20e76e33bd25f4db338e81b10'  (ASCII hex string as raw bytes)
Nonce  (8 bytes, immediate): b'd4c270a3'                          (ASCII string as raw bytes)
Ciphertext (32 bytes @ 0x39cc0): 05055fb1a329a8d558d9f556a6cb31f324432a31c99dec72e33eb66f62ad1bf9
```

**Important observation:** the key is an ASCII string of hex characters (32 characters = 32 bytes), not decoded 16 bytes. The Rust salsa20 crate accepts `&[u8; 32]`, and the program passes the string as-is.

## Exploitation

### Key Insight: Stream Cipher Symmetry

Salsa20 is a stream cipher. Encryption and decryption are the same operation: XOR with keystream. If `encrypt(plaintext) = ciphertext`, then `encrypt(ciphertext) = plaintext`. Therefore, to recover the password, we just need to "encrypt" the reference ciphertext with the same key and nonce.

### Decryption Script

```python
#!/usr/bin/env python3
"""
RAuth — Salsa20 password recovery
Decrypt the expected ciphertext to recover the password.
"""
from Crypto.Cipher import Salsa20

# Extracted from binary .rodata and immediates
key   = b'ef39f4f20e76e33bd25f4db338e81b10'   # 32 bytes ASCII (raw key)
nonce = b'd4c270a3'                             # 8 bytes ASCII (raw nonce)
ct    = bytes.fromhex('05055fb1a329a8d558d9f556a6cb31f324432a31c99dec72e33eb66f62ad1bf9')

cipher = Salsa20.new(key=key, nonce=nonce)
password = cipher.decrypt(ct)
print(f"Password: {password.decode()}")
# Output: TheCrucialRustEngineering@2021;)
```

### Getting the Flag

```bash
$ echo 'TheCrucialRustEngineering@2021;)' | nc 154.57.164.83 30723
Welcome to secure login portal!
Enter the password to access the system:
Successfully Authenticated
Flag: "HTB{REDACTED}"
```

> [!info] Tools Used
>
> - `python3`
> - `objdump`
> - `file`
> - `netcat`
> - `strings`
> - `pycryptodome`
> - `nm`

## Flag

`HTB{...}`

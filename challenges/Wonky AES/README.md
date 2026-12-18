---
type: challenge
platform: Hack The Box
category: "crypto"
difficulty: "hard"
status: Documents
date_started: 2026-06-19
date_completed: 2026-06-19
tags:
  - htb
  - challenge
---

# Wonky AES

## Overview

> [!note] Challenge Scenario
>
> > A network service implements AES-128 ECB using the tiny-AES-c library.
> > It repeatedly asks "Encrypt once? (y/n)". On 'y' it encrypts a random 16-byte
> > plaintext and prints BOTH the correct ciphertext and a faulty ciphertext.
> > On 'n' it encrypts the 32-byte flag (2 ECB blocks) under the same key and prints it.
>
> English summary: An AES-128-ECB oracle deliberately corrupts one byte of the
> internal state during encryption and hands you both the correct and the faulty
> ciphertext for the same plaintext. Each connection uses a fresh random key, so the
> key must be recovered live, within a single session, from the leaked fault pairs.
> Once the key is known, decrypt the flag ciphertext.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in the available material.

## Vulnerability

The challenge ships the tiny-AES-c source. The fault is injected in
`CipherFault()` (`aes.c`):

```c
for (round = 1; ; ++round)
{
    SubBytes(state);
    ShiftRows(state);
    if (round == Nr) break;
    if (is_fault && round == Nr - 1) {        // Nr = 10, so round == 9
        (*state)[pos % 4][pos / 4] ^= fault;  // single random-byte XOR fault
    }
    MixColumns(state);
    AddRoundKey(round, state, RoundKey);
}
AddRoundKey(Nr, state, RoundKey);
```

The driver (`enc_fault.c`) picks `fault` and `fault_pos` from `/dev/urandom` per
encryption, encrypts a random plaintext twice (clean + faulty), prints both, and
finally encrypts the 32-byte flag in two ECB blocks under the same per-connection
key.

Key observation: the fault is a single-byte XOR into the state at **round 9
(`Nr-1`)**, **after SubBytes+ShiftRows but before the final MixColumns**. This is
exactly the fault model of the **Piret-Quisquater Differential Fault Analysis**
(DFA) attack on AES — a single fault injected before the last MixColumns.

Because the key is regenerated every connection, all fault pairs and the flag
ciphertext must be gathered in **one** TCP session, and the key cracked before the
session closes.

### tiny-AES state convention (critical)

tiny-AES indexes the state as `state[i][j] = buf[i*4+j]`, and MixColumns mixes
`state[i][0..3]` for a fixed `i`. SubBytes/ShiftRows treat the _second_ index as
the AES "row". This differs from the textbook column-major layout, so the exact C
operations were ported to Python (`aes_dfa.py`) and verified against the NIST test
vector (key `2b7e1516...`, pt `6bc1bee2...`, ct `3ad77bb4...`) plus a key-schedule
inversion round-trip before running the attack.

## Exploitation

### 1. Fault propagation

A one-byte fault `e` injected at input position `p` of a MixColumns group (the
4 bytes `g*4..g*4+3`) produces, after MixColumns, an output difference equal to
column `p` of the MixColumns matrix scaled by `e`:

```
p=0: (2,1,1,3)*e
p=1: (3,2,1,1)*e
p=2: (1,3,2,1)*e
p=3: (1,1,3,2)*e
```

After round 9's AddRoundKey and round 10 (SubBytes + ShiftRows + AddRoundKey K10),
that 4-byte difference lands on exactly **4 ciphertext bytes**. Inverting the final
ShiftRows, the four affected ciphertext indices form one of four diagnostic groups:

```
[0,13,10,7]  [4,1,14,11]  [8,5,2,15]  [12,9,6,3]
```

### 2. Recover the round-10 key K10

For each `(C, C*)` pair, XOR `C ^ C*` to find which diagnostic group was hit. For
every candidate fault value `f` in `1..255` and every MixColumns rotation pattern
`[2f, f, f, 3f]` (and its rotations), solve for the K10 bytes `k` that satisfy:

```
InvSBox(C[idx] ^ k) ^ InvSBox(C*[idx] ^ k) == pattern[i]
```

Take the union of valid key bytes over all `(f, pattern)` for each trace, then
**intersect** these candidate sets across traces until all 16 K10 bytes are unique.
About 596 valid pairs out of ~600 collected sufficed to pin down K10 completely.

### 3. Invert the key schedule and decrypt

The AES key schedule is fully reversible: given K10 (bytes 160..175 of the 176-byte
expanded schedule), walk the schedule backwards to recover the master key K0. Then
AES-128-ECB-decrypt the two flag blocks with K0.

### Final live exploit (`exploit.py`)

```python
#!/usr/bin/env python3
"""Live DFA exploit for Wonky AES (Piret-Quisquater)."""
import sys
from pwn import remote, context
from aes_dfa import rsbox, gmul, inv_key_expansion, key_expansion, decrypt

context.log_level = 'info'

GROUPS = [[0,13,10,7],[4,1,14,11],[8,5,2,15],[12,9,6,3]]

def gmul2(x): return gmul(x, 2)
def gmul3(x): return gmul(x, 3)

def recover_round10_key(traces):
    key_cands = [set(range(256)) for _ in range(16)]
    for C, D in traces:
        diff = [c ^ d for c, d in zip(C, D)]
        active = [i for i, x in enumerate(diff) if x != 0]
        if not active:
            continue
        tgt = None
        for g in GROUPS:
            if all(i in g for i in active):
                tgt = g; break
        if tgt is None:
            continue
        # union of valid key bytes over all (f, pattern) for this trace
        per_pos = [set() for _ in range(4)]
        for f in range(1, 256):
            patterns = [
                [gmul2(f), f, f, gmul3(f)],
                [gmul3(f), gmul2(f), f, f],
                [f, gmul3(f), gmul2(f), f],
                [f, f, gmul3(f), gmul2(f)],
            ]
            for pat in patterns:
                ok = [set() for _ in range(4)]
                good = True
                for i in range(4):
                    idx = tgt[i]
                    s = set()
                    for k in range(256):
                        if (rsbox[C[idx] ^ k] ^ rsbox[D[idx] ^ k]) == pat[i]:
                            s.add(k)
                    if not s:
                        good = False; break
                    ok[i] = s
                if good:
                    for i in range(4):
                        per_pos[i] |= ok[i]
        for i in range(4):
            if per_pos[i]:
                key_cands[tgt[i]] &= per_pos[i]
        if all(len(key_cands[i]) == 1 for i in range(16)):
            break
    if any(len(key_cands[i]) != 1 for i in range(16)):
        print("[-] not unique yet:", [len(s) for s in key_cands])
        return None
    return bytes(next(iter(key_cands[i])) for i in range(16))


def main():
    HOST = sys.argv[1]; PORT = int(sys.argv[2])
    NTRACES = int(sys.argv[3]) if len(sys.argv) > 3 else 600
    io = remote(HOST, PORT)
    traces = []
    for n in range(NTRACES):
        io.recvuntil(b'(y/n): '); io.sendline(b'y')
        io.recvuntil(b'Correct encryption: ')
        c = bytes.fromhex(io.recvline().strip().decode())
        io.recvuntil(b'Faulty encryption:  ')
        d = bytes.fromhex(io.recvline().strip().decode())
        if c != d:
            traces.append((c, d))
        if (n + 1) % 50 == 0:
            print(f"[*] {n+1}/{NTRACES} traces")


    io.recvuntil(b'(y/n): '); io.sendline(b'n')
    io.recvuntil(b'Flag encrypted: ')
    flag_ct = bytes.fromhex(io.recvline().strip().decode())
    print("[+] flag ct:", flag_ct.hex())

    print(f"[*] cracking with {len(traces)} traces...")
    k10 = recover_round10_key(traces)
    if k10 is None:
        print("[-] need more traces; rerun with higher NTRACES")
        io.close(); return
    print("[+] K10:", k10.hex())
    key = inv_key_expansion(k10)
    print("[+] master key:", key.hex())
    rk = key_expansion(key)
    flag = b''
    for i in range(0, len(flag_ct), 16):
        flag += decrypt(flag_ct[i:i+16], rk)
    print("[+] FLAG:", flag.decode('latin-1'))
    io.close()


if __name__ == "__main__":
    main()
```

The supporting `aes_dfa.py` ports the exact tiny-AES operations
(`state[i][j] = buf[i*4+j]`, row-as-second-index ShiftRows/SubBytes, the C-style
MixColumns) and implements `inv_key_expansion()` which walks the 176-byte expanded
schedule backwards (`words[i-4] = words[i] ^ tempa(words[i-1])`) to recover the
master key from K10.

> [!info] Additional Notes
>
> ### Result
>
> - Flag ciphertext: `a0bca1e6de3f6c9c3ded42fb090a19569184bd93f54ead0f6bc0238af10cdd38495f95e00d61460050010247f57c6672`
> - Recovered K10: `f7bd50a81a3afc1b296405edc2319b3f`
> - Recovered master key: `3145f5e45463948677cd35c4f43459ff`

## Flag

`HTB{...}`

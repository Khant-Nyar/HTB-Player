---
type: challenge
platform: Hack The Box
category: "forensics"
difficulty: "hard"
status: Documents
date_started: 2026-06-09
date_completed: 2026-06-09
tags:
  - htb
  - challenge
---

# Follow The Money

## Overview

**Category:** forensics
**Difficulty:** hard
**Platform:** Hack The Box
**Date:** 2026-06-09

> [!note] Challenge Scenario
>
> > I had a dream that my PC was captured by evil daemons. The next day, strange things started happening to it. There are two parts of the flag in this challenge.
>
> A password-protected ZIP (password: `hackthebox`) contains a PCAP of custom C2 traffic and a Windows minidump of the C2 implant process. The goal is to reverse the implant's crypto, decrypt the C2 traffic, and recover a flag split across two artifacts (an exfiltrated screenshot and an uploaded payload).

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### Artifacts

ZIP extraction (password `hackthebox`) yields two files:

- `capture.pcapng` — 506 packets, custom HTTP C2 over **TCP/4444** between attacker `10.0.2.2` and victim `10.0.2.15`.
- `DbgInfo.DMP` — 179 MB Windows minidump (`Mini DuMP crash report`) of the C2 implant process `C:\temp\DbgInfo.exe`.

### C2 protocol (tshark recon)

The implant speaks a small JSON-over-HTTP protocol:

| Endpoint                 | Direction        | Body                                                                                  |
| ------------------------ | ---------------- | ------------------------------------------------------------------------------------- |
| `GET /api/v2/login`      | server → implant | `{"id":"gxksd3v7","k":"opO2j7SMi7iSsoqVh5uZpA=="}` (`k` = 16-byte base64 session key) |
| `POST /api/v2/login`     | implant → server | `{"data":"<b64>"}` registration                                                       |
| `GET /api/v2/ping`       | server → implant | `{"t":"<b64>"}` task                                                                  |
| `POST /api/v2/query`     | implant → server | `{"data":"<b64>"}` result                                                             |
| `GET /api/v2/ping/<md5>` | server → implant | `application/x-gzip` encrypted uploaded payload                                       |

Decrypting any blob revealed two structural facts:

- The **first 16 bytes of every decrypted blob were printable ASCII** → these are a per-message IV (random over a printable charset), and the rest is ciphertext.
- Ciphertext **lengths were not 16-byte aligned** → a stream/counter mode (CTR), not CBC/ECB.

### Reversing the implant (minidump)

Carving PEs out of `DbgInfo.DMP` produced 44 PEs; the implant is a **Nim** binary (strings reference `nimcrypto` modules: `bcmode.nim`, `random.nim`, `clr.nim`, `parsetoml.nim`). The cipher is **AES-128-CTR** (nimcrypto `bcmode` CTR; standard AES confirmed against a NIST test vector).

**The crux — key derivation.** The `GET /login` handler base64-decodes `k`, then calls a transform `func 0x7ff62fc13460(rcx=key, edx=0x3386dd90)`. For each group of 4 key bytes it XORs them with the **little-endian bytes of a 32-bit counter** that starts at `0x3386dd90` and is incremented by 1 every 4 bytes:

```
group 0 (bytes 0..3)   XOR LE(0x3386dd90)
group 1 (bytes 4..7)   XOR LE(0x3386dd91)
group 2 (bytes 8..11)  XOR LE(0x3386dd92)
group 3 (bytes 12..15) XOR LE(0x3386dd93)
```

A naive Python reimplementation initially failed (byte-order / increment confusion), so the derivation function was **emulated with Unicorn** to get the exact bytes. Result:

```
derived_key = 5a6a4c744871754762437866736e6f53  =  "ZjLtHquGbCxfsnoS"
```

Decryption is then: `AES-128-CTR(key=derived_key, counter = IV (ciphertext[:16]) as a 128-bit big-endian counter)` over `ciphertext[16:]`.

## Exploitation

### 1. Decrypt all C2 traffic

Export the HTTP objects (`File → Export Objects → HTTP` in Wireshark, or `tshark --export-objects http,extract`), then decrypt every `data`/`t` field.

```python
#!/usr/bin/env python3
# decrypt_all.py — decrypt the Nim AES-128-CTR C2 traffic
import base64, json, os
from Crypto.Cipher import AES


# Derived session key = base64decode(k) XOR rolling 32-bit LE counter from 0x3386dd90.
# Recovered via Unicorn emulation of the implant's derivation function.
KEY = bytes.fromhex("5a6a4c744871754762437866736e6f53")  # "ZjLtHquGbCxfsnoS"

def derive_key(k_b64: str) -> bytes:
    """Reference reimplementation of the implant's key derivation."""
    key = bytearray(base64.b64decode(k_b64))   # 16 bytes
    ctr = 0x3386dd90
    for i in range(0, len(key), 4):
        mask = ctr.to_bytes(4, "little")        # little-endian counter bytes
        for j in range(4):
            key[i + j] ^= mask[j]
        ctr += 1
    return bytes(key)


def decrypt(blob: bytes, key: bytes = KEY) -> bytes:
    iv, ct = blob[:16], blob[16:]               # per-message IV is the first 16 bytes
    counter = int.from_bytes(iv, "big")
    ks = bytearray()
    while len(ks) < len(ct):                     # AES-CTR keystream (BE counter)
        ks += AES.new(key, AES.MODE_ECB).encrypt((counter % (1 << 128)).to_bytes(16, "big"))
        counter += 1
    return bytes(a ^ b for a, b in zip(ct, ks))

def field(path: str):
    j = json.load(open(path))
    for kk in ("data", "t"):
        if kk in j:
            return base64.b64decode(j[kk])
    return None


if __name__ == "__main__":
    # sanity: derive_key on the captured k must equal the emulated KEY
    assert derive_key("opO2j7SMi7iSsoqVh5uZpA==") == KEY

    for f in sorted(os.listdir("extract")):
        p = os.path.join("extract", f)
        try:
            blob = field(p)
        except Exception:
            blob = None
        if blob is None:
            continue
        pt = decrypt(blob)
        printable = all(32 <= c < 127 or c in (9, 10, 13) for c in pt[:120])
        tag = "TXT" if printable else "BIN"
        print(f"[{tag}] {f:12} len={len(pt):7} :: {pt[:70]!r}")
```

Tasks observed after decryption: `whoami`, `pwd`, `ps`, `ipconfig`, `env`, `getAv`, `screenshot`, `upload 37fd… rev.exe`, and `shell` commands (`ping`, `whoami /all`). Victim: user `LittleTommy` on `WINDEV2407EVAL`. Result payloads are base64-encoded inside the decrypted JSON.

### 2. Flag part 1 — exfiltrated screenshot

The `screenshot` result (the large ~180 KB `query(8)` body) is **double-base64 + gzip**:

- decrypt → JSON → `result` field is base64
- decode → a `H4sI…` string, which is itself base64 of a gzip stream
- gunzip → **PNG 1920×1200** of Notepad displaying a figlet "Big Money" **ASCII-art banner**.

```python
import base64, gzip, json
pt = decrypt(field("extract/<screenshot_obj>"))      # JSON
result_b64 = json.loads(pt)["result"]                # base64 layer 1
inner = base64.b64decode(result_b64)                 # -> "H4sI..." (base64 of gzip)
png = gzip.decompress(base64.b64decode(inner))       # PNG bytes
open("screenshot.png", "wb").write(png)
```

Reading the ASCII art (theme **"Big Brother Is Watching"**) gives the first half — **no closing brace**, signalling a second part:

```
HTB{REDACTED
```

### 3. Flag part 2 — uploaded `rev.exe` (RC4 self-decrypting loader)

The `GET /api/v2/ping/<md5>` object is the file the attacker uploaded to `C:\Users\LittleTommy\Documents\rev.exe`. It is AES-CTR-decrypted (same routine), then **ZLIB-inflated** (header `78 9c`) to a **PE32+ x64 MSVC C++** executable.

```python
import zlib
blob = field("extract/<ping_md5_obj>")
pe = zlib.decompress(decrypt(blob))                  # 0x78 0x9c zlib stream -> PE32+
open("rev.exe", "wb").write(pe)
```

`rev.exe` `main` (`0x140001090`) is a runtime self-decryptor: it `VirtualProtect`s an encrypted **687-byte (`0x2af`)** block at VA `0x1400014b0` / file offset `0x8b0`, decrypts it, then calls it. The cipher is **RC4 with key `"xobvrE_x11mb"`** (12 bytes). The `.rdata` ROT/case-fold alphabet tables are **decoys** (CRT locale tables), not the real key.

```python
#!/usr/bin/env python3
# rc4_revexe.py — decrypt the self-decrypting code block in rev.exe
def rc4(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    for i in range(256):                              # KSA
        j = (j + S[i] + key[i % len(key)]) & 0xff
        S[i], S[j] = S[j], S[i]
    out = bytearray()
    i = j = 0
    for b in data:                                    # PRGA
        i = (i + 1) & 0xff
        j = (j + S[i]) & 0xff
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xff])
    return bytes(out)


pe = open("rev.exe", "rb").read()
enc = pe[0x8b0:0x8b0 + 0x2af]                          # block at file offset 0x8b0, len 0x2af
dec = rc4(b"xobvrE_x11mb", enc)
open("block.bin", "wb").write(dec)
# dec starts with fc 48 83 e4 f0 e8 ...  -> Metasploit x64 reverse_https stager
print(dec[-40:])                                      # trailing flag string
```

The decrypted block is a **Metasploit x64 `reverse_https` stager** (`fc 48 83 e4 f0 e8 …`) followed by the trailing flag remainder (including the closing brace):

```
REDACTED}
```

### 4. Concatenate

```
HTB{REDACTED  +  REDACTED}
```

> [!info] Tools Used
>
> - `tshark`
> - `capinfos`
> - `strings`
> - `python3`
> - `pycryptodome`
> - `zlib`
> - `gzip`
> - `pillow`
> - `unicorn`
> - `radare2`
> - `rabin2`
> - `ghidra`

## Flag

`HTB{...}`

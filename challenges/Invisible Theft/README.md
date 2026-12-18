---
type: challenge
platform: Hack The Box
category: "forensics"
difficulty: "hard"
status: Documents
date_started: 2026-05-24
date_completed: 2026-05-24
tags:
  - htb
  - challenge
---

# Invisible Theft

## Overview

**Category:** forensics
**Difficulty:** hard
**Platform:** Hack The Box
**Date:** 2026-05-24

> [!note] Challenge Scenario
> During a routine weekend shift, our SOC triggered a high-severity alert: a senior backend developer's session on our Internal Admin Portal was hijacked. The developer reported a sudden, forced logout while actively working, and shortly after, unauthorized access was detected using their exact session token from an external IP. Initial triage on the developer's workstation found no typical malware or suspicious persistence. However, session theft was confirmed. We pulled the developer's user profile artifacts and relevant registry hives immediately after the incident.
>
> English summary: Given an AD1 (AccessData Logical Image) forensic image (~418MB) of a Windows Server 2019 workstation and a running Flask web instance. The goal is to recover stolen session cookies from a malicious Chrome extension's encrypted data and use them to access a protected `/vault` page.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### AD1 Image Extraction

The challenge provides `invisible-theft.ad1` — an AccessData Logical Image format file. Since no standard AD1 tools were available on macOS, a custom Python parser was written. The AD1 format uses:

- `ADSEGMENTEDFILE` + `ADLOGICALIMAGE` headers
- Version 4 with zlib-compressed data chunks (64KB each)
- Tree structure with file entries containing next/child/meta offsets

Extraction yielded **6,739 files** from a Windows Server 2019 machine (user: `SERV`), including Chrome browser data, registry hives, and system files.

### Browser Artifact Analysis

Key findings from the extracted Chrome profile:

1. **hosts file**: `172.20.176.1 → internal.admin-portal.htb`
2. **Browser history**: User visited `http://internal.admin-portal.htb/` (Corporate Dashboard) 6 times, and searched "why am i suddenly being logged out of my accounts?"
3. **Chrome extensions**: LastPass, MetaMask, and a **suspicious deleted extension** with ID `gaeipnnnjbnbdoldlebkpgngmkaddhod`
4. **Chrome Cookies file was missing** from the Network directory — confirming cookie theft

### Malicious Extension Analysis

The suspicious extension had:

- **No manifest** in the Extensions folder (deleted after attack)
- **Local Extension Settings** LevelDB data remained (~1.2MB across 3 `.ldb` files)
- **Managed Extension Settings** containing a GUID: `{A7B2-3224-1943-9C0F}`

### Cached Admin Portal

Chrome cache contained the cached HTML of the Corporate Dashboard showing:

- User: admin, Terminal Node-04, IP: 10.0.5.12
- Security logs: "Unauthorized LevelDB access detected at endpoint WKSTN-DEV-01" and "Suspicious Wasm execution in Chrome Extension context"
- A `/vault` page with "branch recovery keys" requiring "valid internal staff token"

## Exploitation

### Step 1: Parse Extension LevelDB Data

The extension's Local Extension Settings contained LevelDB SSTable files (`.ldb`) with Snappy compression. Custom SSTable parsing revealed a single key `diagnostics_v2_cache` with JSON value containing:

- `checksum_payload`: array of byte values (encrypted stolen data)
- `engine_baselines`: exactly **31337** identical entries (leet speak marker!) with fields like `component: "v8_cache_optimizer"`, `allocation_trc: "0x00000000"`, `heap_limit: 2147483648.0`, `thread_id: 1024`

Five encrypted payloads were found across the 3 LDB files with sizes: 413, 1145, 1145, 4443, 85138 bytes. All shared the same 12-byte prefix `a67b807859863f1e66991091`.

### Step 2: Reverse Engineer WebAssembly Key Derivation

The extension's JavaScript code was found in Chrome's **Service Worker ScriptCache** (`090de670b42d82e1_1`), containing references to `checksum`, `subtle`, `AES-GCM`, `encrypt`, `password`, `importKey`, `deriveKey`. Another file (`7b4fd8111178d5b1_1`) contained `checksum_payload` references.

The embedded **WebAssembly module** was extracted and disassembled with `wasm2wat`. Analysis revealed:

1. **Seed extraction** from the GUID `{A7B2-3224-1943-9C0F}`:

   ```
   substring(6,10) + substring(11,15) + substring(16,17)
   = "3224" + "1943" + "9" = "322419439"
   ```

   Note: `322419439` = `0x1337BAEF` in hex (leet + beef!)

2. **Key derivation** using LCG-like formulas with 32 hardcoded multiplier/addend pairs:

   ```
   key[i] = ((seed * multiplier[i]) + addend[i]) & 0xFF
   ```

3. **Derived 32-byte key**: `82f90493d63d78776ac12c9b3e8520ff528954a3a6cdc8873a517cab0e15700f`

4. The actual encryption was **RC4** (not AES-GCM as the Web Crypto API references in the JS code suggested — a deliberate misdirection).

### Step 3: Decrypt Stolen Cookies

```python
#!/usr/bin/env python3
"""
Full solve: derive RC4 key from WASM LCG parameters, decrypt stolen cookies,
extract session token for internal.admin-portal.htb.
"""
import json
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

def derive_rc4_key(seed):
    """Derive 32-byte RC4 key from seed using LCG-like formulas from WASM."""
    params = [
        (31, 666245249, 95141024),
        (30, -1771228347, 1473591045),
        (29, -1643631591, 573775550),
        (28, -816675011, 1946028059),
        (27, -1000404495, -1665428308),
        (26, -1720877451, -70608831),
        (25, 1897564169, 1140036074),
        (24, 504219373, 53332215),
        (23, 307989601, 1061592568),
        (22, -1416339803, 1719328701),
        (21, -1877635847, -1968360362),
        (20, -1326771299, -2040732141),
        (19, -486273071, -1526094716),
        (18, 1282409429, 1649346937),
        (17, 65284841, 1338634754),
        (16, 657792333, -1255277713),
        (15, 2001863745, -2084129712),
        (14, 980655621, 28987765),
        (13, -206941735, -493422866),
        (12, -99380227, -1658591989),
        (11, -1353721423, -1127147172),
        (10, 1948736821, -873057359),
        (9, 246739401, -1796165862),
        (8, -2110052435, -2114076953),
        (7, -360120287, -1546035288),
        (6, 1851289957, 1476291629),
        (5, -1083573575, -1624324474),
        (4, -1432516515, 1649599747),
        (3, 158984081, -1426500812),
        (2, -1354167659, -775096599),
        (1, 389569705, 1196435762),
        (0, 1664525, 1013904223),
    ]
    key = bytearray(32)
    for offset, mult, add in params:
        result = ((seed * mult) + add) & 0xFFFFFFFF
        key[offset] = result & 0xFF
    return bytes(key)


# GUID from Managed Extension Settings
guid = "{A7B2-3224-1943-9C0F}"
seed_str = guid[6:10] + guid[11:15] + guid[16:17]  # "322419439"
seed = int(seed_str)  # 322419439 = 0x1337BAEF

# Derive key
rc4_key = derive_rc4_key(seed)
print(f"RC4 key: {rc4_key.hex()}")
# 82f90493d63d78776ac12c9b3e8520ff528954a3a6cdc8873a517cab0e15700f

# Decrypt the largest payload (85138 bytes) containing all stolen cookies
# payload_bytes loaded from LevelDB checksum_payload array
with open("payload_85138.bin", "rb") as f:
    payload = f.read()


cipher = Cipher(algorithms.ARC4(rc4_key), mode=None)
dec = cipher.decryptor()
plaintext = dec.update(payload) + dec.finalize()

# Parse the decrypted JSON cookie array
cookies = json.loads(plaintext)
print(f"Decrypted {len(cookies)} cookies")

# Find the session cookie for internal.admin-portal.htb
for cookie in cookies:
    if cookie.get("domain") == "internal.admin-portal.htb" and cookie.get("name") == "session":
        print(f"Session cookie: {cookie['value']}")
        break
```

The largest payload (85138 bytes) decrypted to a JSON array of all stolen browser cookies. The session cookie for `internal.admin-portal.htb`:

```json
{
  "domain": "internal.admin-portal.htb",
  "name": "session",
  "path": "/",
  "value": "eyJ1c2VyIjogImFkbWluIiwgImlhdCI6IDE3NzczODY4MTQsICJyb2xlIjogImludGVybmFsX3N0YWZmIiwgImlzcyI6ICJjb3JwLW9wcy1pbnRlcm5hbCIsICJjaGVja3N1bSI6ICI0Mjg0ZTQ3MGM5MWVmMjc5NTlhZTk2ZGZiYjY1ZTVjMGM0MDMwNjJiZjZhODVlMDJlMDRkODljMTQ1ODM4MGUyIn0="
}
```

The session value base64-decodes to:

```json
{
  "user": "admin",
  "iat": 1777386814,
  "role": "internal_staff",
  "iss": "corp-ops-internal",
  "checksum": "4284e470c91ef27959ae96dfbb65e5c0c403062bf6a85e02e04d89c1458380e2"
}
```

### Step 4: Access the Vault

Using the stolen session cookie against the running Flask instance:

```bash
curl -b "session=eyJ1c2VyIjogImFkbWluIiwgImlhdCI6IDE3NzczODY4MTQsICJyb2xlIjogImludGVybmFsX3N0YWZmIiwgImlzcyI6ICJjb3JwLW9wcy1pbnRlcm5hbCIsICJjaGVja3N1bSI6ICI0Mjg0ZTQ3MGM5MWVmMjc5NTlhZTk2ZGZiYjY1ZTVjMGM0MDMwNjJiZjZhODVlMDJlMDRkODljMTQ1ODM4MGUyIn0=" http://INSTANCE_IP:PORT/vault
```

The `/vault` page returned the flag.

### Failed Approaches

- **AES-GCM decryption**: Tried 100+ key derivations assuming AES-GCM (the JS code referenced Web Crypto API's AES-GCM, but the actual encryption was RC4)
- **Flask session forgery**: Tried 400+ secret/data combinations to forge a valid Flask session
- **Nonce reuse / many-time pad**: Attempted crib dragging on the smaller payloads (they were too similar — only 6 bytes differed)
- **Login brute-force**: Default credentials, SQL injection, SSTI on the login form — all failed
- **Password brute-force**: Tried common-10k.txt wordlist against the login

> [!info] Tools Used
>
> - `python3`
> - `curl`
> - `cryptography`
> - `wasm2wat`
> - `ripgrep`
> - `regipy`
> - `python_snappy`

## Flag

`HTB{...}`

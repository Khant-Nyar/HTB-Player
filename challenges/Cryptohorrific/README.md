---
type: challenge
platform: Hack The Box
category: "crypto"
difficulty: "easy"
status: Documents
date_started: 2026-02-20
date_completed: 2026-02-20
tags:
  - htb
  - challenge
---

# Cryptohorrific

## Overview

**Category:** crypto
**Difficulty:** easy
**Platform:** Hack The Box
**Date:** 2026-02-20

> [!note] Challenge Scenario
> "Secure coding is the keystone of the application security!"
>
> The challenge provides a zip file (password: `hackthebox`) containing an iOS `.app` bundle. The goal is to reverse-engineer the app to find and decrypt a hidden flag.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in this writeup.

## Vulnerability

### Reconnaissance

After unzipping the archive, we find an iOS app bundle `hackthebox.app/` with key files:

| File              | Description                                              |
| ----------------- | -------------------------------------------------------- |
| `hackthebox`      | Mach-O 64-bit executable x86_64 (iPhone Simulator build) |
| `challenge.plist` | Binary plist containing encrypted data                   |
| `Info.plist`      | App metadata (bundle ID: `ben.hackthebox`)               |
| `htb-company.png` | Company logo image                                       |

### Encrypted Data in challenge.plist

Parsing the binary plist reveals:

```json
{
  "flag": "Tq+CWzQS0wYzs2rJ+GNrPLP6qekDbwze6fIeRRwBK2WXHOhba7WR2OGNUFKoAvyW7njTCMlQzlwIRdJvaP2iYQ==",
  "id": "123",
  "title": "HackTheBoxIsCool"
}
```

The `flag` field is a base64-encoded AES ciphertext.

### String Analysis of the Binary

Running `strings` on the Mach-O binary reveals critical information:

- **Method signature:** `SecretManager:key:iv:data:` -- indicates AES encryption with key and IV
- **Two hardcoded 16-byte strings:**
  - `!A%D*G-KaPdSgVkY` (the AES key)
  - `QfTjWnZq4t7w!z%C` (the IV -- but ultimately ignored)
- References to `initWithBase64EncodedString:options:` confirming base64 decoding of the flag
- References to `pathForResource:ofType:` with strings `challenge` and `plist` confirming it reads challenge.plist

### Disassembly: CCCrypt Parameters

Disassembling the `SecretManager` method and `viewDidLoad` reveals the CCCrypt call:

```
CCCrypt(
    op       = 1,    // kCCDecrypt
    alg      = 0,    // kCCAlgorithmAES128
    options  = 3,    // kCCOptionPKCS7Padding (1) | kCCOptionECBMode (2)
    key      = "!A%D*G-KaPdSgVkY",
    keyLen   = 16,   // AES-128
    iv       = "QfTjWnZq4t7w!z%C",  // IGNORED in ECB mode
    ...
)
```

**Critical insight:** The `options` field is `0x3 = kCCOptionPKCS7Padding | kCCOptionECBMode`. Despite the method accepting an IV parameter, **ECB mode does not use an IV** -- it is completely ignored. This is one of the "horrific" crypto practices the challenge highlights.

## Exploitation

### Key Vulnerabilities -- "Horrific" Crypto Practices

The challenge name "Cryptohorrific" and description "Secure coding is the keystone" highlight multiple terrible security practices:

1. **Hardcoded encryption key** -- embedded directly in the binary, trivially extractable via `strings`
2. **AES-ECB mode** -- the weakest AES mode with no diffusion; identical plaintext blocks produce identical ciphertext blocks
3. **Misleading IV parameter** -- the code accepts an IV but uses ECB mode which ignores it, giving a false sense of security
4. **Client-side secret storage** -- encrypted secrets stored in a plist with the decryption key in the same app bundle
5. **No obfuscation** -- key material visible as plain strings in the binary

```python
#!/usr/bin/env python3
"""
HackTheBox CTF - Cryptohorrific
AES-128-ECB decryption with hardcoded key extracted from Mach-O binary
"""
from Crypto.Cipher import AES
import base64

# Base64 ciphertext from challenge.plist
ciphertext_b64 = "Tq+CWzQS0wYzs2rJ+GNrPLP6qekDbwze6fIeRRwBK2WXHOhba7WR2OGNUFKoAvyW7njTCMlQzlwIRdJvaP2iYQ=="
ciphertext = base64.b64decode(ciphertext_b64)

# Hardcoded AES-128 key from binary strings
key = b"!A%D*G-KaPdSgVkY"

# ECB mode -- no IV needed (options = 3 includes kCCOptionECBMode)
cipher = AES.new(key, AES.MODE_ECB)
plaintext = cipher.decrypt(ciphertext)

# Remove PKCS7 padding
pad_len = plaintext[-1]
flag = plaintext[:-pad_len].decode("utf-8")
print(flag)
# HTB{REDACTED}
```

> [!info] Tools Used
>
> - `python3`
> - `strings`
> - `plutil`
> - `pycryptodome`
> - `disassembler`

## Flag

`HTB{...}`

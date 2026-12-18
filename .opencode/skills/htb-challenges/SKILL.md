---
name: HTB Challenges
description: Triage and solve HTB challenges (web, crypto, pwn, rev, forensics, OSINT, misc) with evidence-first workflows.
metadata:
  category: htb
  triggers: challenge, ctf, web challenge, crypto, pwn, reversing, forensics, osint, misc
---

# HTB Challenges

## When to use
Use for any HTB challenge task: identifying category, planning, solving, or documenting.

## Quick triage
1. Confirm scope (HTB challenge) and goal (flag/answer/writeup).
2. Inventory artifacts:
   ```bash
   ls -la
   file *
   sha256sum * 2>/dev/null
   strings -n 6 <binary_or_blob> | head
   ```
3. Preserve originals; work on copies in `analysis/`.
4. Classify by evidence:
   - URL/HTML/JS/PHP/source app -> **Web** (`web-enum`)
   - `.pcap/.pcapng`, memory, disk, image, logs -> **Forensics** (`forensics` workflow)
   - ELF/EXE, service port, libc/Dockerfile -> **Pwn/Rev** (check interactivity)
   - Python/sage/ciphertext/params -> **Crypto**
   - Prompt asks for public intel -> **OSINT**
   - Otherwise -> **Misc** (encoding, scripting, esoteric)

## Decision tree
- **Has remote service?**
  - yes + web -> Web workflow.
  - yes + binary/protocol -> Pwn workflow.
- **Has source code?** read it before dynamic testing.
- **Has binary only?** run `file/checksec/strings/ltrace/strace`; decide rev vs pwn by challenge context.
- **Has encoded/blob data?** identify layers (base64/hex/gzip/zlib/xor) before brute force.

## Category workflows
### Web
- Load `htb-web-challenges` for challenge-specific web patterns (source-first review, SSTI, upload traversal/import, param-type bypass, bot/XSS chains).
- Map endpoints/params/auth. Review source for sinks (SQLi/SSTI/SSRF/command injection/deser/upload).
- Test hypotheses with minimal payloads; capture request/response evidence.
- See `web-enum`, `burp-suite`, `ffuf`.

### Crypto
- Load `htb-crypto-challenges` for the attack matrix (RSA, AES modes, XOR/stream, DH, lattice, hash, secret sharing).
- Load `htb-quantum-challenges` when Qiskit/qubit/BB84/teleportation appears.
- Identify primitive and attacker model. Check common misuse (nonce/key reuse, ECB, bad RNG, RSA parameter flaws).
- Reproduce with script; verify plaintext/flag. See `crypto-specialist` agent patterns.

### Pwn
- Load `htb-pwn-challenges` for ret2libc/ROP, format string, shellcode filters, heap/tcache/FSOP.
- `checksec`; find primitive; leak; craft payload with pwntools. Test local then remote.

### Reversing
- Load `htb-reverse-challenges` for static-first decompilation, packing/obfuscation, VM bytecode, emulation.
- Static first (strings/decompile), then dynamic debug/trace. Reimplement validation.

### Forensics
- Load `htb-forensics-challenges` for PCAP/C2, memory/minidump, browser profiles, disk, stego, timelines.
- Identify artifact type; use matching parser; extract IOCs/hidden data; correlate timeline.

### Hardware
- Load `htb-hardware-challenges` for logic captures (I2C/SPI/UART), LCD/matrix, Gerber, AVR, U-Boot/EEPROM.

### Blockchain
- Load `htb-blockchain-challenges` for Solidity review, storage reads, tx.origin, reentrancy, Forge/cast workflow.

### GamePwn / Mobile / ML / OSINT / Misc-Coding
- `htb-gamepwn-challenges` — Unity/Godot assets, game state, live game protocols.
- `htb-mobile-challenges` — APK, jadx, Flutter, native layers.
- `htb-ml-challenges` — MDS/embeddings/Hopfield/data reconstruction.
- `htb-osint-challenges` — public-record/username/domain investigations.
- `htb-misc-challenges` — restricted shells, Python filter/oracle, custom interpreters, protocol framing, coding.

### Misc/OSINT
- Collect verifiable public evidence; automate parsing/decoding with scripts.

## Validation
- Reproduce solution. Confirm flag format (`HTB{...}`) or expected answer.
- Record exact command/script used.

## Deliverable
- Category, summary, steps, commands, PoC/script path, flag (if confirmed), lessons.

## References
- `references/workflows.md`
- `templates/challenge-writeup.md`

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
- Map endpoints/params/auth. Review source for sinks (SQLi/SSTI/SSRF/command injection/deser/upload).
- Test hypotheses with minimal payloads; capture request/response evidence.
- See `web-enum`, `burp-suite`, `ffuf`.

### Crypto
- Identify primitive and attacker model. Check common misuse (nonce/key reuse, ECB, bad RNG, RSA parameter flaws).
- Reproduce with script; verify plaintext/flag. See `crypto-specialist` agent patterns.

### Pwn
- `checksec`; find primitive; leak; craft payload with pwntools. Test local then remote.

### Reversing
- Static first (strings/decompile), then dynamic debug/trace. Reimplement validation.

### Forensics
- Identify artifact type; use matching parser; extract IOCs/hidden data; correlate timeline.

### OSINT/Misc
- Collect verifiable public evidence; automate parsing/decoding with scripts.

## Validation
- Reproduce solution. Confirm flag format (`HTB{...}`) or expected answer.
- Record exact command/script used.

## Deliverable
- Category, summary, steps, commands, PoC/script path, flag (if confirmed), lessons.

## References
- `references/workflows.md`
- `templates/challenge-writeup.md`

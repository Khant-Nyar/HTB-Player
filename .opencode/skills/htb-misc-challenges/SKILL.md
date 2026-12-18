---
name: HTB Misc Challenges
description: Solve HTB misc/coding challenges (restricted bash shells, Python filter/oracle puzzles, custom interpreters like Forth, CCSDS/protocol framing, encoding layers, algorithmic coding tasks, prompt/source quirks) with exact-constraint analysis.
metadata:
  category: htb
  triggers: misc challenge, coding challenge, restricted shell, bash regex bypass, esolang, forth, ccsds, encoding, weird, htb misc
---

# HTB Misc / Coding Challenges

## When to use
Use when a challenge is a coding/algorithmic task, a restricted shell/sandbox, a protocol framing puzzle, an esolang/custom interpreter, or an unclassified "weird" challenge.

## Triage
- Read the prompt literally; identify the exact allowed input/constraints.
- Inspect any source (server.py, shell wrapper, regex).
- Identify language/runtime quirks that can be turned into a bypass.

## Technique map

### Restricted bash shell (no letters / limited charset)
- Allowed regex blacklist/whitelist is the whole game. Reproduce it locally and test candidate commands.
- Generate digits without digits: `$(())` -> `0`, `$((! $(()) ))` -> `1`; concatenation in arithmetic context builds larger numbers.
- Reach `$0` without typing `0`: `__=$(())` then `${!__}` (indirect expansion) -> script path (`/home/.../broken_shell.sh`) which is a source of letters.
- Extract characters with `${var:offset:length}`; offsets can be built from the generated numbers.
- Avoid relying on `$_` (auto-reset after commands); use `__`.
- Combine extracted chars to build `ls`, `nl`, `cat`, `?` globs, redirections.
- Corpus: Broken Shell, Utterly Broken Shell.

### Python filter / oracle puzzles
- Read every condition carefully; look for language edge cases:
  - `all([])` is True (empty zip bypass) -> control list length.
  - Out-of-range indices silently skipped -> control constructed string length.
  - `randrange` stream reuse between code paths -> correlate outputs.
  - `isdigit()` accepts unicode digits / signs depending on call.
- Build a solver that enumerates/queries the oracle, not brute force blindly.
- Corpus: PyDome.

### Custom interpreter / protocol
- Forth-like VM: find builtin that runs shell (`system`), then supply command (`Forklifts R Us`).
- CCSDS/telemetry frames: build header (SCID/VCID/APID), CRC (CRC-16/CCITT-FALSE), payload opcodes; send via TCP (`Echoes in Orbit`, `No Errors`).
- Grid/puzzle games: implement deterministic solver; interact with service.

### Encoding / crypto-adjacent misc
- Layer peeling: identify base64/hex/zlib/gzip/xor/rot; verify each decode step (`PyDome`, `Lost in Hyperspace`, `Broken Shell`).
- Look for file-type magic/appendages; `binwalk`, `strings`.

### Coding challenges
- Understand I/O format; implement efficient algorithm; test edge cases.
- Corpus: Chaogen, Uplink.

## Workflow
1. Extract exact constraints/algorithm from source/prompt.
2. Reproduce locally with a minimal harness.
3. Build solution script; verify against sample/constraints.
4. Run against live service; capture output/flag.
5. Save solver under `exploit/`.

## Pitfalls
- Bash variable auto-reset (`$_`) breaks indirect expansion.
- Regex whitelist vs blacklist semantics; test the exact pattern.
- Answer format may require exact casing/length.
- Protocol endianness/CRC variant must be exact.
- Always confirm with live verification before recording a flag.

## Output
Constraint analysis, exploit path, solver path, live verification, flag, confidence.

## Cross-links
`htb-crypto-challenges`, `htb-web-challenges`, `htb-pwn-challenges`, `evidence-management`.

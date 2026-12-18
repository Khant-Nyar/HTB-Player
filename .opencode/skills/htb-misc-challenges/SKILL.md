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
- The allowed regex (blacklist/whitelist) is the whole game. Reproduce it locally and test candidate commands.
- Generate digits without digits: `$(())` -> `0`, `$((! $(()) ))` -> `1`; concatenation in arithmetic context builds larger numbers (`$(($(())...))`).
- Reach `$0` without typing `0`: `__=$(())` then `${!__}` (indirect expansion) -> script path, which is a source of letters.
- Extract characters with `${var:offset:length}`; offsets can be built from the generated numbers.
- Avoid relying on `$_` (auto-reset after commands); use `__`.
- Combine extracted chars to build `ls`, `nl`, `cat`, `?` globs, redirections (e.g. build `cat$IFS/flag*` char by char).
- To assemble a command string: use `${var}` concatenation and `eval`/`.` if permitted; pipe through `$0` or `sh` built from individual chars.
- Test in the same shell interpreter (`bash`) with the exact regex applied via `[[ $cmd =~ $re ]]`.

### Python filter / oracle puzzles
- Read every condition carefully; look for language edge cases:
  - `all([])` is True (empty zip bypass) -> control list length.
  - Out-of-range indices silently skipped -> control constructed string length.
  - `randrange` stream reuse between code paths -> correlate outputs.
  - `isdigit()` accepts unicode digits / signs depending on call.
  - `eval`/`exec` of restricted builtins; `().__class__.__base__.__subclasses__()` if available.
  - Type confusion (`True == 1`, `1 == 1.0`), duplicate dict keys, `zip` truncation.
- Build a solver that enumerates/queries the oracle, not brute force blindly.
- If an oracle leaks bit-by-bit (e.g. comparison/timing/error), script iterative recovery and verify each step.

### Custom interpreter / protocol
- Forth-like VM: find a builtin that runs shell commands (`system`), then supply the command string (often via `s" ..." system`); check the stack state before calling.
- CCSDS/telemetry frames: build header (SCID/VCID/APID + length), CRC (CRC-16/CCITT-FALSE — verify init/poly/reflect), payload opcodes; send via TCP.
- Grid/puzzle games: implement a deterministic solver; interact with the service step-by-step.
- Check endianness and padding of frame headers (CCSDS: 6-byte primary header, 16-bit big-endian fields).
- Protocol replay: capture a valid frame/response, mutate one field, resend; inspect error behaviour for oracles.

### Encoding / crypto-adjacent misc
- Layer peeling: identify base64/hex/zlib/gzip/xor/rot; verify each decode step prints expected magic bytes.
- Look for file-type magic/appendages; `binwalk`, `strings`, `xxd` the head/tail.
- Check for reversed strings, URL-encoding, HTML entities, and non-printable obfuscation.

### Coding challenges
- Understand I/O format; implement an efficient algorithm; test edge cases.
- Watch for huge input sizes -> use `sys.stdin.buffer.read()`, avoid `O(n^2)`.
- Validate output format exactly (casing, whitespace, trailing newline).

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
- Locale/encoding (Unicode) can silently change comparisons; normalize inputs.
- Always confirm with live verification before recording a flag.

## Output
Constraint analysis, exploit path, solver path, live verification, flag, confidence.

## Cross-links
`htb-crypto-challenges`, `htb-web-challenges`, `htb-pwn-challenges`, `evidence-management`.

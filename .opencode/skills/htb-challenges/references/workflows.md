# Challenge Workflows Reference

## Web challenge checklist
- [ ] Identify stack, auth, inputs, upload points, APIs.
- [ ] Read source/config if provided.
- [ ] Check common vulns: SQLi, SSTI, SSRF, LFI, upload, IDOR, XSS-to-impact, command injection, JWT/session flaws.
- [ ] Confirm with evidence (request/response, file read, callback, shell).

## Crypto checklist
- [ ] Identify algorithm/mode/params.
- [ ] Determine oracle/capability.
- [ ] Check weak params, reuse, padding/malleability, math shortcuts.
- [ ] Write solve script; verify on provided sample.

## Pwn checklist
- [ ] `file`, `checksec`, run binary.
- [ ] Locate vulnerable input path.
- [ ] Determine primitive and mitigation bypass.
- [ ] Build exploit.py (pwntools), local->remote.

## Reversing checklist
- [ ] Strings/imports/sections.
- [ ] Decompile main/validation.
- [ ] Identify transform and invert.
- [ ] Dynamic confirm.

## Forensics checklist
- [ ] Hash and preserve original.
- [ ] Identify type and tool.
- [ ] Extract artifacts/streams/objects.
- [ ] Answer question or recover flag with proof.

## Misc/OSINT checklist
- [ ] Understand prompt literally.
- [ ] Identify encoding/esolang/puzzle type.
- [ ] Automate transformation.
- [ ] Verify output.

## Hardware checklist
- [ ] Identify board/chip/protocol and capture format.
- [ ] Use matching decoder (Saleae 1.x `.logicdata` vs `.sal`).
- [ ] Parse framing/wiring; correlate with photo/firmware/schematic.
- [ ] Reconstruct secret/flag; verify format.

## Blockchain checklist
- [ ] Read `Setup.sol` + target; identify `isSolved()`.
- [ ] Inspect live storage (`cast storage`) — private is public.
- [ ] Identify bug (tx.origin, type cast, reentrancy, signature scheme).
- [ ] Exploit via forge/cast on fork then live; verify `isSolved`.

## GamePwn checklist
- [ ] Identify engine (Unity IL2CPP / Godot / custom).
- [ ] Parse game assets/save/network protocol.
- [ ] Understand win/state condition.
- [ ] Automate and validate on live service.

## Mobile checklist
- [ ] Unpack APK; identify dex/Flutter/native layers.
- [ ] Decompile with jadx; strings `kernel_blob.bin` for Flutter.
- [ ] Reassemble split keys/logic; decrypt.
- [ ] Verify flag from logic, never placeholder.

## ML checklist
- [ ] Load data; print shape/dtype/symmetry.
- [ ] Match algorithm (MDS, embeddings, dynamics).
- [ ] Visualize/extract discrete answer.
- [ ] Validate reconstruction against input.

## Category skill routing
- `htb-web-challenges`, `htb-crypto-challenges`, `htb-quantum-challenges`, `htb-pwn-challenges`, `htb-reverse-challenges`, `htb-forensics-challenges`, `htb-hardware-challenges`, `htb-blockchain-challenges`, `htb-gamepwn-challenges`, `htb-mobile-challenges`, `htb-ml-challenges`, `htb-osint-challenges`, `htb-misc-challenges`.

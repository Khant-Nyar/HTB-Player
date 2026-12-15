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

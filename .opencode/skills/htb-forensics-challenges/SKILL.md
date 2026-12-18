---
name: HTB Forensics Challenges
description: Solve HTB forensics challenges (PCAP/C2 decryption, memory/minidump, browser profiles, disk/mobile artifacts, logs, stego, exfil carving) with evidence-preserving extraction and timeline analysis.
metadata:
  category: htb
  triggers: forensics challenge, pcap, memory dump, minidump, volatility, registry, browser history, exfiltration, stego, disk image, htb forensics
---

# HTB Forensics Challenges

## When to use
Use when the artifact is a PCAP, memory dump, disk/image, browser profile, log bundle, mobile backup, stego file, or captured network traffic.

## Triage
```bash
sha256sum artifact > artifact.sha256
file artifact
capinfos capture.pcap 2>/dev/null
tshark -r capture.pcap -z io,phs -q 2>/dev/null
tshark -r capture.pcap -z conv,tcp -q 2>/dev/null
binwalk artifact 2>/dev/null | head
exiftool artifact 2>/dev/null
strings -n 8 artifact | head -40
```
Inspect container formats (zip/docx/pdf), passwords (challenge-provided or `hackthebox`), and nested archives.

## Technique map

| Artifact / evidence | Method |
|---|---|
| PCAP with HTTP file transfer | `tshark -r cap.pcap --export-objects http,out/`; carve multipart POST body from `PK\x03\x04` (`dd`/Python). |
| Custom encrypted C2 | Reverse implant binary; recover handshake, embedded secret, IV/AES/HMAC params; reassemble each direction's full stream; skip HMAC trailer at record boundaries; decrypt. |
| C2 reverse shell + exfil | Decrypt transcript -> recover archive password -> unzip exfil profile -> decrypt credentials. |
| Firefox saved logins | `firefox_decrypt.py` on profile dir (`key4.db`, `logins.json`, `cert9.db`). |
| Windows minidump | `volatility3` (`windows.pslist`, `windows.cmdline`, `windows.netscan`), strings, process memory extraction. |
| Memory dump | `volatility3`/strings; processes, cmdline, network, credential material. |
| Registry hive | `regripper`/`hivex` UserAssist, Run keys, TypedPaths, services. |
| USB/HID capture | Decode HID interface/report descriptors to keystrokes; correlate with timeline. |
| Disk image | `mmls`/`fls`/`icat` (sleuthkit), filesystem timeline, deleted files. |
| Log bundle | Build timeline, correlate auth/web/error events, extract IOCs. |
| Stego image/audio | LSB, `strings`, `binwalk -e`, exif; check appended archives/trailing data. |
| Compressed/nested payload | Iterative `file`, `binwalk -e`, base64/gzip decode chains. |
| Multi-part evidence | Correlate across files; do not answer from a single artifact. |

## Workflow
1. **Hash & preserve** originals; extract/copy to `analysis/`.
2. **Identify** each artifact (`file`, `capinfos`, `binwalk`, metadata).
3. **Extract** objects/streams/profiles; keep raw output.
4. **Correlate** across artifacts (C2 transcript -> password -> profile -> credential).
5. **Validate** answer/flag from observed extraction; never guess.
6. Document exact commands and artifact paths.

## Reference snippets
```bash
# list conversations and export HTTP objects
tshark -r capture.pcap -z conv,tcp -q
tshark -r capture.pcap --export-objects http,http_objects/
# carve zip from a multipart upload
python3 -c "d=open('body','rb').read(); i=d.find(b'PK\\x03\\x04'); open('loot.zip','wb').write(d[i:])"
# decrypt Firefox profile
python3 firefox_decrypt.py ./profile
```

## Pitfalls
- Password-protected archives: use the prompt/challenge password before assuming encryption.
- Custom implants are not public — reverse the binary directly.
- Partial constants/hex produce garbage keys; read full `.rodata`/memory strings and verify.
- CBC multi-record streams are continuous per direction — per-packet decryption misaligns.
- Timeline/timezone drift; record capture time and file mtimes.
- The flag is often NOT in plaintext traffic — follow the chain.

## Output
Artifact hashes, extraction commands, recovered credentials/steps (redact secrets if requested), verified flag, confidence.

## Cross-links
`evidence-management`, `htb-reverse-challenges` (implant reversing), `htb-misc-challenges`, `htb-hardware-challenges`.

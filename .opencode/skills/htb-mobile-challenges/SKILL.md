---
name: HTB Mobile Challenges
description: Solve HTB mobile/Android challenges (APK decompilation with jadx, Flutter kernel_blob Dart recovery, native .so layers, obfuscated key assembly, AES/ECB decryption, split-secret logic) with multi-layer static analysis.
metadata:
  category: htb
  triggers: mobile challenge, android, apk, apk challenge, jadx, flutter, dart, kernel_blob, native lib, htb mobile
---

# HTB Mobile Challenges

## When to use
Use when the challenge provides an APK, Android app bundle, or mobile-related target (Flutter, native libs, dex).

## Triage
```bash
unzip -l app.apk | head -40
unzip -q app.apk -d apk_out
file apk_out/lib/*/*.so
strings -n 6 apk_out/assets/flutter_assets/kernel_blob.bin 2>/dev/null | head
```
Identify: Java/Kotlin dex, Flutter/Dart, native `.so`, Capacitor/React Native, or split layers.

## Technique map

| Evidence | Method |
|---|---|
| Standard APK | `jadx -d out app.apk`; read `MainActivity`, helper/obfuscated classes |
| Obfuscated array-index helpers (`c.b.a.*`) | Rebuild strings from array index + concatenation; trace all helper calls |
| Flutter app | `strings` on `kernel_blob.bin` recovers Dart source (debug builds); read `_hardcodedKey`/services |
| Split secret across Dart/JVM/native | Assemble AES key/IV from each layer (`Jigsaw`) |
| AES-ECB fixed/derived key | Reconstruct key, decrypt ciphertext (`APKey`, `Protected`) |
| Hardcoded credentials / MD5 auth | Verify check, bypass or use credentials to reach decrypt function |
| Native `.so` logic | Ghidra/radare2 on exported functions (`Java_*`, custom symbols) |
| Committed/reference flags | Never trust placeholder; recover actual logic (`Infinity Bank`) |
| Cert pinning / runtime checks | Look for TrustManager/pinning; (if runtime testing needed, use Frida) |

## Workflow
1. **Unpack** and identify app type.
2. **Decompile** Java/Kotlin with `jadx`; grep for `AES`, `flag`, `decrypt`, `Base64`, strings.
3. **Read Flutter** source via `kernel_blob.bin` if present.
4. **Reverse native** `.so` when logic spills out of Dart/Java.
5. **Reassemble** secret parts; decrypt and verify flag format.
6. Save solver script under `exploit/`.

## Pitfalls
- Obfuscated code hides logic in helper classes; follow every call, don't stop at one.
- Sign-extension (`>>` in Java) vs unsigned shifts (native) differs (`Jigsaw`).
- Key/IV may be split across layers and concatenated in a specific order.
- APK archives may be password-protected (`hackthebox`).
- Flutter `kernel_blob.bin` only reveals source in debug builds.
- Strip/verify placeholders; only trust a flag recovered from logic.

## Output
App type, layers analyzed, recovered key/decryption path, solver path, observed flag, confidence.

## Cross-links
`htb-reverse-challenges`, `htb-pwn-challenges` (native), `htb-crypto-challenges`, `evidence-management`.

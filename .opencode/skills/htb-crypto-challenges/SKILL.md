---
name: HTB Crypto Challenges
description: Solve HTB crypto challenges by classifying the primitive (RSA, AES modes, XOR/stream, DH, PRNG, lattice/Coppersmith, hash, secret sharing, custom math) and applying the matching attack from the HTB challenge corpus.
metadata:
  category: htb
  triggers: crypto challenge, rsa, aes, xor, cipher, ciphertext, hash, lattice, coppersmith, dh, nonce, htb crypto
---

# HTB Crypto Challenges

## When to use
Use when a challenge ships ciphertext, an encryption script, parameters (n/e/c/p/q), an oracle, key material, or a custom scheme. If the artifact is a quantum circuit (Qiskit) use `htb-quantum-challenges`.

## Intake / triage
1. Confirm scope (HTB challenge) and goal (recover flag/plaintext/key).
2. Inventory artifacts on copies (`analysis/`):
   ```bash
   file *
   head -c 400 *.py *.txt *.json 2>/dev/null
   python3 -c "print(len(open('output.txt','rb').read()))"
   ```
3. Identify the primitive and the attacker model BEFORE writing code:
   - Asymmetric: RSA (`n,e,c`, shared factor, small `e`, small root, textbook homomorphism), DH (smooth p-1, DLP).
   - Symmetric: AES mode (ECB/CBC/CTR/GCM), IV/nonce reuse, padding oracle, XOR/stream keystream reuse, custom S-box.
   - Math/logic: GF(2) linear recurrence, affine map, CRT residues, secret sharing, PRNG.
4. Read bundled `*.py`/source verbatim. The weakness is usually in the implementation, not the primitive.

## Attack matrix (evidence -> attack)

| Evidence | Attack | Corpus anchor |
|---|---|---|
| Two moduli share a factor | `gcd(n1,n2)`; hidden modulus via `n2 = (n1*E+n2) % n1` then GCD | RSAisEasy |
| `ct = (a*pt+b) mod 256` | Affine cipher; modular inverse `pow(a,-1,256)` | BabyEncryption |
| Repeating XOR / known plaintext | Known-plaintext XOR recovery; keystream reuse | xorxorxor, The Last Dance, Noncesense Encryption |
| Small `e` + partial/related message | Coppersmith / small-root; encrypt-oracle binary search for modulus | YALM |
| Textbook RSA signing oracle | Multiplicative homomorphism; recover hidden modulus from GCDs, forge via `sign(a)*sign(b)` | mysterybox |
| Signed hash with raw prefix | Hash length extension (`sha512`), append `&isLoggedIn=True` | Protein Cookies |
| DH with smooth `p-1` | Factor `p-1`, Pohlig-Hellman + BSGS; derive shared key | Rhome |
| Nonce bias (HNP) | Lattice recovery of key from high-bit leaks | Lazarus - Rewind 1 |
| GF(2) recurrence `(kh,kl)->(kl,kh^kl)` | Matrix `M^3=I`, invert with `M^2` | Noncesense Encryption |
| Residues mod non-coprime moduli | Generalized CRT to rebuild integer/flag | Noncesense Encryption |
| Shamir shares | Lagrange interpolation over `GF(p)` | Shamir's Secret |
| AES-ECB with repeated blocks | Block replay/pattern analysis, key recovery from obfuscated builder | APKey (mobile) |
| AES-CBC with stored key/IV | Parse params, strip PKCS#7 | Scalped Platform (hardware) |
| AES-CTR reuse / biased OTP | Nonce reuse, missing-byte elimination | Broken Decryptor, The Art of Capture |
| Invalid-curve / fault oracle | Recover private scalar from off-curve point oracle | Twisted Entanglement |
| MT19937 seed/stream reuse | Recover seed or state from identical `randrange` stream | PyDome (misc) |
| Custom recurrence/obfuscated equation | Reproduce forward, invert with algebra/SMT | MadMath, infosekurus query, Shambles |

## Workflow
1. **Classify** the primitive and list unknowns/knowns.
2. **Reproduce** the encryption locally against a sample to confirm understanding.
3. **Test the hypothesis** with the minimal script; keep each step verifiable (assert equations).
4. **Solve** with Python (`pycryptodome`, `sympy`, `gmpy2`, `sage` when needed).
5. **Validate**: re-encrypt plaintext to equal ciphertext, or verify `pow(m,e,n)==c`.
6. Save working solver to the challenge's `exploit/solve.py`; do NOT store flags in repo skills.

## Common pitfalls
- Misreading hex/secret bytes produces silently wrong keys. Read the full constant (e.g. `.rodata` hex) and verify.
- `m` regex flags, `zip`/`all([])`-style language semantics matter in companion scripting challenges (see `htb-misc-challenges`).
- Always verify a "recovered modulus" by re-encrypting; a wrong factor can still produce plausible bytes.
- Check for encoding layers (base64/hex/zlib/RC4) before assuming the primitive is broken.
- Matrix/recurrence inverses: confirm `M^k == I` for the actual modulus.

## Output
Shared findings schema: primitive, weakness, solve script path, exact commands, verification output, confirmed flag (only if observed), confidence.

## Cross-links
`htb-quantum-challenges`, `htb-reverse-challenges` (hardcoded keys), `pycryptodome`/`sage` via shell, `evidence-management`.

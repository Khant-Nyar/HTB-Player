---
name: HTB Crypto Challenges
description: Solve HTB crypto challenges by classifying the primitive (RSA, AES modes, XOR/stream, DH, PRNG, lattice/Coppersmith, hash, secret sharing, custom math) and applying the matching attack with reproducible scripts.
metadata:
  category: htb
  triggers: crypto challenge, rsa, aes, xor, cipher, ciphertext, hash, lattice, coppersmith, dh, nonce, htb crypto
---

# HTB Crypto Challenges

## When to use
Use when a challenge ships ciphertext, an encryption script, parameters (`n/e/c/p/q`), an oracle, key material, or a custom scheme. If the artifact is a quantum circuit (Qiskit) use `htb-quantum-challenges`.

## Intake / triage
1. Confirm scope (HTB challenge) and goal (recover flag/plaintext/key).
2. Inventory artifacts on copies (`analysis/`):
   ```bash
   file *
   head -c 400 *.py *.txt *.json 2>/dev/null
   python3 -c "print(len(open('output.txt','rb').read()))"
   ```
3. Identify the primitive and the attacker model BEFORE writing code:
   - Asymmetric: RSA (`n,e,c`, shared factor, small `e`, small root, textbook homomorphism), DH (smooth `p-1`, DLP).
   - Symmetric: AES mode (ECB/CBC/CTR/GCM), IV/nonce reuse, padding oracle, XOR/stream keystream reuse, custom S-box.
   - Math/logic: GF(2) linear recurrence, affine map, CRT residues, secret sharing, PRNG.
4. Read bundled `*.py`/source verbatim. The weakness is usually in the implementation, not the primitive.

## Attack matrix (evidence -> method)

| Evidence | Attack and how to apply it |
|---|---|
| Two RSA moduli share a factor | `q = gcd(n1, n2)`; factor both; compute `d = pow(e,-1,(p-1)*(q-1))`. If `n2` is hidden in `X = n1*E + n2`, recover `n2 = X % n1` first. |
| `ct = (a*pt + b) mod 256` | Affine cipher: `inv = pow(a,-1,256)`; `pt = ((c - b) * inv) % 256`. Requires `gcd(a,m)=1`. |
| Repeating-key XOR / known plaintext | `key = c ^ p` on known prefix; reuse keystream across messages; recover full plaintext. |
| Small `e` + partial/related message | Coppersmith small-root (`sage`/custom lattice); if modulus unknown, use encrypt-oracle binary search over `2^k` boundaries to pin `N`. |
| Textbook RSA signing oracle | Multiplicative homomorphism: `sign(a)*sign(b) = sign(a*b)`; recover hidden modulus from `gcd(s1^e - m1, s2^e - m2)`; forge `sign(target)` from factors of target. |
| Hash length extension (`sha512(secret||msg)`) | Append `&admin=True` to msg, recompute state from `H(secret||msg)` using length-extension tool/implementation; pad length = `len(secret)+len(msg)`. |
| DH with smooth `p-1` | Factor `p-1` (e.g. `sympy.factorint`), Pohlig-Hellman + BSGS per prime power; derive shared secret `B^a mod p`; use as AES key. |
| Nonce bias (HNP) | Collect signatures with leaked high bits of nonce; build lattice (LLL) to recover private key. |
| GF(2) recurrence `(kh,kl)->(kl,kh^kl)` | This is matrix `M=[[0,1],[1,1]]` over GF(2) with `M^3=I`. Invert with `M^2`: `kh_orig = kh_after ^ kl_after; kl_orig = kh_after`. |
| Residues mod non-coprime moduli | Generalized CRT: combine `x ≡ r_i (mod m_i)` even when `gcd(m_i,m_j)>1`; LCM must exceed unknown. |
| Shamir shares `(x_i, y_i)` | Lagrange interpolation over `GF(p)`; evaluate at `x=0` to get secret. |
| AES-ECB with repeated blocks | Pattern/block replay analysis; extract hardcoded/derived key from code; decrypt directly. |
| AES-CBC with key/IV parameters | Parse key/IV/mode from config/firmware; decrypt, strip PKCS#7 (`pt[:-pt[-1]]`). |
| AES-CTR nonce reuse | Recover keystream `ks = ct ^ known_pt`; decrypt other messages using same nonce. |
| Biased OTP / missing bytes | Use overlaps/known plaintext; eliminate candidate bytes; solve remaining byte space. |
| Invalid-curve / fault oracle | Query points off the curve to recover private scalar via GCD of failure differences. |
| MT19937 seed/stream reuse | If two paths consume identical `randrange` stream, correlate outputs; recover state/seed or predict values. |
| Custom recurrence / obfuscated equation | Reproduce forward in Python; invert algebraically or with `z3`/SMT; verify round-trip. |

## Workflow
1. **Classify** the primitive and list knowns/unknowns.
2. **Reproduce** encryption locally against a sample to confirm understanding.
3. **Test the hypothesis** with the minimal script; assert every equation.
4. **Solve** with Python (`pycryptodome`, `sympy`, `gmpy2`, `sage` when needed).
5. **Validate**: re-encrypt plaintext to equal ciphertext, or verify `pow(m,e,n) == c`.
6. Save solver to the challenge `exploit/solve.py`; never commit flags into skills.

## Reference snippets
```python
from math import gcd
from Crypto.Util.number import long_to_bytes
# common-prime RSA
q = gcd(n1, n2); p = n1 // q; z = n2 // q
d1 = pow(e, -1, (p-1)*(q-1))
m = pow(c1, d1, n1)
```
```python
# affine byte cipher
inv = pow(a, -1, 256)
pt = bytes(((c - b) * inv) % 256 for c in ct)
```

## Pitfalls
- Misreading hex/secret bytes silently produces wrong keys. Read the full constant and verify.
- A wrong "recovered modulus" can still yield plausible bytes — always re-encrypt to check.
- Check for encoding layers (base64/hex/zlib/RC4) before assuming the primitive is broken.
- Matrix/recurrence inverses: confirm `M^k == I` for the actual modulus.
- Lattice/nonce attacks need exact operator ordering and parameter bounds; verify one recovered value first.

## Output
Shared findings schema: primitive, weakness, solve script path, exact commands, verification output, confirmed flag (only if observed), confidence.

## Cross-links
`htb-quantum-challenges`, `htb-reverse-challenges` (hardcoded keys), `pycryptodome`/`sage` via shell, `evidence-management`.

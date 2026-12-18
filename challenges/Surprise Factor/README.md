---
type: challenge
platform: Hack The Box
category: "crypto"
difficulty: "hard"
status: Documents
date_started: 2026-07-09
date_completed: 2026-07-09
tags:
  - htb
  - challenge
---

# Surprise Factor

## Overview

> [!note] Challenge Scenario
>
> > A remote ECDSA (secp256r1) signing oracle exposes a JSON API over
> > newline-delimited stdin:
> >
> > - `{"action":"sign","track":[func names]}` → returns `hash`, `r`, `s`, a
> >   per-operation `trace` (a list of single-character symbols for the requested
> >   traceable bignum/EC functions), and the `public_key`.
> > - `{"action":"submit","d":"0x..."}` → validates `d*G == PUBLIC_KEY` and returns
> >   the flag if correct.
>
> Goal: recover the ECDSA private key `d` from the side-channel trace and submit it.

## Enumeration

> [!warning] Not recorded
> No enumeration / reconnaissance steps were recorded in the available material.

## Vulnerability

### The signer and its two masks (`ecdsa.sign`)

The nonce is masked **twice**, plus point operations are randomized:

```python
current_nonce = add(current_nonce, mul(nonce_mask, N))   # additive mask: k + m*N
random_G   = randomize_coordinates(G)                    # projective randomization
point_r    = scalar_mul(current_nonce, random_G)         # (k+mN)G == kG  ->  r is real
point_r    = randomize_coordinates(point_r)
current_nonce = mod(current_nonce, N)                    # == k mod N


nonce_mask  = secrets.randbelow(N)                       # fresh multiplicative mask m2
denominator = mul(nonce_mask, current_nonce)             # b = m2 * (k mod N)   (~510 bits)
numerator   = add(hash_int, mul(r, privkey))             # h + r*d
numerator   = mul(nonce_mask, numerator)                 # m2 * (h + r*d)
s = div(numerator, denominator, N)                       # s = (h + r*d)/k mod N  (m2 cancels)
```

- **Additive mask** `k + m*N` blinds only the _bit-length_ of the scalar fed to
  `scalar_mul`; since `(k+mN)G == kG`, `r` still corresponds to the true nonce `k`.
- **Multiplicative mask** `m2` scales both numerator and denominator of the
  `s`-division so it cancels in `s`, but it inflates the _denominator_ `b = m2*k`
  to ~510 bits.
- **Projective randomization** (`randomize_coordinates`) blinds every point
  add/double, so the scalar-multiplication trace leaks essentially nothing.

### The traceable side channel (`bignum.py`, `trace.py`)

Selected functions are instrumented; each call appends one symbol to the trace.
The interesting target is `_binary_division_odd_modulus(a, b, modulus)`, a binary
extended-GCD modular divide (`s = div(numerator, denominator, N)`):

```python
u, v = b, modulus          # b = m2*(k mod N),  modulus = N
x1, x2 = a, 0              # a = numerator mod N  (mod reduction happens in div!)
while u != 1 and v != 1:
    while (u & 1) == 0:    # halve u; coefficient x1 update leaks parity
        u = half(u)
        x1 = half(x1) if (x1&1)==0 else half(add(x1, modulus))
    while (v & 1) == 0:    # halve v; coefficient x2 update leaks parity
        ...
    if u >= v: u = sub(u,v); x1 = sub(x1,x2)
    else:      v = sub(v,u); x2 = sub(x2,x1)
```

Traced with `{binary_division_odd_modulus(y), half(h), add(a), sub(s)}` the
division emits an `h`/`a`/`s` stream. Legend:

- `y` — the division call marker.
- each halving of `u` or of a coefficient emits `h`.
- odd-coefficient case does `x = (x+mod)/2`, so it emits an extra `a`
  → `hah` = coefficient **odd**, `hh` = coefficient **even**.
- each `sub` emits `s`.

Only two GCD/inverse blocks run per `sign()`:
`to_affine`'s `inv(z, P)` (z is random garbage — useless) and the
`s`-division `div(numerator, denominator, N)`. The division's denominator
`b = m2 * (k mod N)` is the recovery target.

## Exploitation

### Key insight — known `s` fixes the coefficient parities

The naïve approach (recover `b` from run-length counts `(runs, term)` after
discarding the `a` markers) is **non-unique** (genuine collisions) and **exponential**
(~2^128 for the 256-bit GCD phase). See "Failed approaches" below.

The breakthrough uses the **full parity-augmented trace**. Because `div` reduces
the numerator mod `N` first:

```
a = numerator mod N = s * b (mod N)        (s known from the response)
```

so throughout the extended GCD the coefficient invariants hold:

```
x1 ≡ s * u (mod N)      and      x2 ≡ s * v (mod N)
```

These modular constraints, plus the **exact** halving-reversal
`x_before = 2*x_after - parity*N` (parity read from `hh`/`hah`), make the reversal
of the entire GCD trajectory FAST and EXACT. The full parity-augmented trace is
injective (0 collisions in testing) and inverts in ~0.03 s. Implemented in
`full_trace_inverter.py`; validated 20/20 locally and 10/10 remotely.

### Step 1 — reverse the trace to the exact denominator `b`

Core of `full_trace_inverter.py`: parse the h/a/s suffix after the final `y` into
per-iteration parity groups, then reverse the four-state `(u, v, x1, x2)` trajectory.
Terminal state has the coefficient of `1` congruent to `s`; wrong branches make the
exact (non-modular) coefficients exceed a bound and are pruned; every answer is
verified by regenerating the full parity trace.

```python
def rec(i, u, v, x1, x2, direction):
    # undo iteration i's subtraction -> odd values after that iteration's halvings
    if direction == "u": U, V, X1, X2 = u+v, v, x1+x2, x2
    else:                U, V, X1, X2 = u, v+u, x1, x2+x1
    if not (U & 1 and V & 1) or V > N:      return          # parity/magnitude prune
    if max(abs(X1), abs(X2)) > coefficient_bound: return
    for prev_dir in (("u",) if i == 0 else ("u", "v")):
        uu, vv, xx1, xx2 = U, V, X1, X2
        parities = groups[i]
        if prev_dir == "u":
            uu <<= len(parities)
            for p in reversed(parities): xx1 = 2*xx1 - p*N   # exact halving inverse
        else:
            vv <<= len(parities)
            for p in reversed(parities): xx2 = 2*xx2 - p*N
        if vv > N or max(abs(xx1), abs(xx2)) > coefficient_bound: continue
        if i: rec(i-1, uu, vv, xx1, xx2, prev_dir)
        elif vv == N and xx2 == 0 and xx1 == (s*uu) % N:      # terminal: x2=0, x1≡s*u
            if generate_full(s, uu)[0] == groups: answers.append(uu)  # full verify
```

Run against collected remote samples (`collect_remote.py` → `remote_samples.jsonl`),
each with `track = ["binary_division_odd_modulus","half","add","sub"]`. This
recovers the exact `b = m2 * (k mod N)` (a ~500–510-bit product) for each signature.

### Step 2 — factor `b` and identify the true nonce `k`

`b = m2 * k` is a product of two ~256-bit unknowns. Some samples yield a `b` that
factors fully. GMP-ECM cracked a 500-bit sample (sample 3):

```bash
/opt/homebrew/Cellar/gmp-ecm/7.0.7/bin/ecm -c 20 10000   # 20 curves, B1=10000
```

Full prime multiset:

```
3^3 * 13 * 53 * 2473 * 35617 * 1186621 * 12941219 * 32718783571 *
71792557279 * 52695282682729 * 6550405012577 * 362297968955311 *
248550004238041672816201454601405013599918225624680508936677831
```

Enumerate subsets of these primes whose subset product **and** its complement are
both `< N`; the true nonce is the subset `k` for which `x(k*G) mod N == r`:

```python
from itertools import combinations
from ec import G, scalar_mul, to_affine, N

primes = [...]  # prime multiset from ECM (with multiplicity)
def subsets(ps):
    if not ps: yield 1; return
    head, *rest = ps
    for sub in subsets(rest):
        yield sub
        yield sub * head


for k in set(subsets(primes)):
    if k >= N or (b // k) >= N:            # both factor and cofactor below N
        continue
    Rx = to_affine(scalar_mul(k, G))[0] % N
    if Rx == r:                            # x(kG) == r  ->  real nonce
        nonce = k
        break
# k = 0x5492ebd4ab0f3fbcf357b213524ef51d3f1be26a8c6116b554f231cb1d8309
```

### Step 3 — recover the private key from the ECDSA relation

`s = (h + r*d) / k (mod N)` ⟹ `d = (s*k - h) * r^-1 (mod N)`:

```python
d = ((s * k - h) * pow(r, -1, N)) % N
assert to_affine(scalar_mul(d, G)) == PUBLIC_KEY
# d = 0xd3fb54a60ef1d2e2cc5e9faa79c4dd8f452216a44b5cdb905477216358eb6ff8
```

### Step 4 — submit

```python
import json, socket
req = json.dumps({"action": "submit", "d": hex(d)}) + "\n"
with socket.create_connection(("154.57.164.64", 31633)) as s:
    s.sendall(req.encode())
    print(s.recv(4096).decode())
# {"valid": true, "flag": "HTB{REDACTED}"}
```

> [!info] Additional Notes
>
> ### Failed approaches (do not repeat)
>
> - **Runs-only reversal `(runs, term)`** (discarding the `a` parity markers):
>   provably **non-unique** (genuine collisions, e.g. mod 65521 `x=27` and `x=18971`
>   give identical run counts) and **exponential** (~2^(bits/2), so ~2^128 for the
>   256-bit GCD phase — the GCD-phase length is set by `N`, so even a tiny `b` has
>   ~120 ambiguous iterations). All local disambiguation rules (lookahead, greedy,
>   best-first/beam, interval tightening, reduction-detect, BFS) stayed ~50–58%
>   ambiguous. See `count_preimages.py`, `scale_test.py`, `brecon.py`.
> - **Minerva / HNP from bit-length or half counts**: insufficient SNR. The
>   additive nonce mask blinds bit-length — `corr(bitlen(k), bitlen(k+qN)) ≈ 0`
>   (measured −0.003 over 50k samples), so the `point_double` count `D` leaks
>   `bitlen(K)`, not the nonce length. The multiplicatively masked half-count bias
>   is only `corr ≈ 0.17`, giving no reliable per-signature bound for a CVP/HNP
>   lattice.
> - **Per-block `p256_quasi_reduce` sign/recursion profiles**: leak ~0.03 bits per
>   scalar-bit and target the masked `K = k + qN`, not `k`. Adjacent-block
>   differential p-sign profile is genuinely branch-correlated (AUC ~0.61) but far
>   too weak to reconstruct exact `K`, and projective randomization makes marginal
>   per-loop profiles independent of the selected bit.
> - **Bounded local factoring** (`sympy.factorint(limit=1e5)`, trial/rho/p-1):
>   0/20 products fully split. Needed GMP-ECM to crack a favorable sample.

## Flag

`HTB{...}`

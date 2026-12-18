# Quorum — Shaastra CTF (Crypto)

**Category:** Cryptography  
**Points:** 216  
**Flag:** `Shaastra{never.zero.is.never.random.c58e}`

---

## Overview

> *"The prize vault key is split between five custodians. Any three of them can open the vault; two on their own should learn nothing. To be extra careful, the shares are dealt again every hour. Meera and Kabir kept every share they were ever given, and nobody else is willing to help. Open the vault anyway."*

The challenge archive (`c3_quorum.zip`) contains four files:

| File | Size | Purpose |
| --- | --- | --- |
| `quorum.py` | 2,767 B | 3-of-5 Shamir Secret Sharing implementation over $\text{GF}(2^8)$ + AES-GCM vault |
| `shares_meera.csv` | 76,666 B | 1,080 hourly shares belonging to Meera ($x = 2$) |
| `shares_kabir.csv` | 76,666 B | 1,080 hourly shares belonging to Kabir ($x = 5$) |
| `vault.enc` | 140 B | AES-256-GCM encrypted vault (`12 B nonce \|\| 16 B tag \|\| 112 B ciphertext`) |

---

## Reconnaissance & Source Analysis

Reading `quorum.py`, the scheme splits a static 32-byte AES-256 key byte-by-byte over $\text{GF}(2^8)$ (using the AES irreducible polynomial `0x11B`). Each hour, `deal()` constructs a fresh degree-2 polynomial for every key byte:

$$f(x) = a_0 \oplus a_1 x \oplus a_2 x^2 \pmod{x^8 + x^4 + x^3 + x + 1}$$

where $a_0$ is the secret key byte ($f(0) = a_0$).

In the file's changelog, one line immediately stands out:

```text
#   1.2  fix from the audit: some deals could be opened with fewer than three
#        shares. Every deal now really needs three.
```

And in `deal()` (line 57):

```python
coeffs = [byte] + [1 + secrets.randbelow(255) for _ in range(THRESHOLD - 1)]
```

### Why This "Fix" Breaks Information-Theoretic Security

To prevent $a_2 = 0$ (which would collapse the polynomial to degree 1 and allow 2 shares to recover $a_0$), the author restricted **both** random coefficients $a_1$ and $a_2$ to `[1, 255]`, excluding `0` entirely:

$$a_1 \in \text{GF}(2^8) \setminus \{0\}, \qquad a_2 \in \text{GF}(2^8) \setminus \{0\}$$

In true Shamir Secret Sharing, two shares $(x_1, y_1)$ and $(x_2, y_2)$ reveal **zero** information about $a_0$ because every candidate $a_0 \in \text{GF}(2^8)$ corresponds to a valid pair $(a_1, a_2) \in \text{GF}(2^8)^2$ with equal probability.

Here, however, `0` is **forbidden** for both $a_1$ and $a_2$ — and Meera and Kabir kept **1,080 hours** of re-dealt shares for the **same** vault key.

---

## Mathematical Attack

Fix a single key byte index $i \in \{0, \dots, 31\}$ and a single hour $h \in \{1, \dots, 1080\}$.  
We know two evaluations from Meera ($x_1 = 2$) and Kabir ($x_2 = 5$):

$$y_1 = a_0 \oplus x_1 a_1 \oplus x_1^2 a_2$$
$$y_2 = a_0 \oplus x_2 a_1 \oplus x_2^2 a_2$$

If we guess a candidate key byte $\hat{a}_0 \in \{0, \dots, 255\}$, we get a $2 \times 2$ linear system in $(\hat{a}_1, \hat{a}_2)$:

$$\begin{pmatrix} x_1 & x_1^2 \\ x_2 & x_2^2 \end{pmatrix} \begin{pmatrix} \hat{a}_1 \\ \hat{a}_2 \end{pmatrix} = \begin{pmatrix} y_1 \oplus \hat{a}_0 \\ y_2 \oplus \hat{a}_0 \end{pmatrix}$$

Since $x_1 = 2$ and $x_2 = 5$ are distinct and nonzero, the determinant $\Delta = x_1 x_2^2 \oplus x_2 x_1^2 = x_1 x_2 (x_1 \oplus x_2)$ is nonzero in $\text{GF}(2^8)$, so $(\hat{a}_1, \hat{a}_2)$ is **uniquely determined** for each guess $\hat{a}_0$:

$$\hat{a}_1 = \Delta^{-1} \big( (y_1 \oplus \hat{a}_0) x_2^2 \oplus (y_2 \oplus \hat{a}_0) x_1^2 \big)$$
$$\hat{a}_2 = \Delta^{-1} \big( x_1 (y_2 \oplus \hat{a}_0) \oplus x_2 (y_1 \oplus \hat{a}_0) \big)$$

### Eliminating Wrong Guesses

Let $d = \hat{a}_0 \oplus a_0$.
- **If $\hat{a}_0 = a_0$ (correct guess):** $(\hat{a}_1, \hat{a}_2) = (a_1, a_2)$, so $\hat{a}_1 \neq 0$ and $\hat{a}_2 \neq 0$ holds for **every single hour**.
- **If $\hat{a}_0 \neq a_0$ (wrong guess, $d \neq 0$):** $(\hat{a}_1, \hat{a}_2) = (a_1 \oplus \delta_1, a_2 \oplus \delta_2)$ where $\delta_1, \delta_2$ are both nonzero (if either were $0$, $x_1$ and $x_2$ would have to be equal). Whenever $a_1 = \delta_1$ or $a_2 = \delta_2$, the implied coefficient becomes `0`, immediately proving $\hat{a}_0$ is impossible!

Because $a_1$ and $a_2$ are sampled independently and uniformly from `1..255`:
- Probability a wrong $\hat{a}_0$ survives **1 hour**: $\left(\frac{254}{255}\right)^2$
- Probability a wrong $\hat{a}_0$ survives **1,080 hours**:

$$\left(\frac{254}{255}\right)^{2160} \approx 2.05 \times 10^{-4}$$

Across all $255$ wrong guesses per byte, the expected number of false positives is $255 \times 2.05 \times 10^{-4} \approx 0.052$ — meaning each key byte should narrow down to a **single unique value**.

---

## Exploit Script

```python
import csv
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r


def ginv(a):
    r = 1
    for _ in range(254):
        r = gmul(r, a)
    return r


def load_csv(path):
    with open(path) as f:
        return [
            (int(r["hour"]), int(r["x"]), bytes.fromhex(r["share"]))
            for r in csv.DictReader(f)
        ]


m_rows = load_csv("shares_meera.csv")
k_rows = load_csv("shares_kabir.csv")

x1, x2 = m_rows[0][1], k_rows[0][1]
x1_sq, x2_sq = gmul(x1, x1), gmul(x2, x2)
inv_det = ginv(gmul(x1, x2_sq) ^ gmul(x2, x1_sq))

key_candidates = []
for byte_idx in range(32):
    possible = []
    for a0 in range(256):
        ok = True
        for (_, _, m_sh), (_, _, k_sh) in zip(m_rows, k_rows):
            rhs1 = m_sh[byte_idx] ^ a0
            rhs2 = k_sh[byte_idx] ^ a0
            a1 = gmul(gmul(rhs1, x2_sq) ^ gmul(rhs2, x1_sq), inv_det)
            if a1 == 0:
                ok = False
                break
            a2 = gmul(gmul(x1, rhs2) ^ gmul(x2, rhs1), inv_det)
            if a2 == 0:
                ok = False
                break
        if ok:
            possible.append(a0)
    key_candidates.append(possible)

print("Survivors per byte:", [len(c) for c in key_candidates])
key = bytes(c[0] for c in key_candidates)

with open("vault.enc", "rb") as f:
    blob = f.read()

nonce, tag, ct = blob[:12], blob[12:28], blob[28:]
plaintext = AESGCM(key).decrypt(nonce, ct + tag, None)
print("Key:", key.hex())
print(plaintext.decode())
```

---

## Execution & Result

Every one of the 32 key bytes collapses to a single candidate, recovering the full AES-256 key and decrypting `vault.enc`:

```text
Survivors per byte: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
Key: 26974403911edd1dd5a2bbbe529716838a31412a8ecc058df622e15d4d327a23
PRIZE VAULT // release code
code: Shaastra{never.zero.is.never.random.c58e}
Change the code after the ceremony.
```

**Flag:** `Shaastra{never.zero.is.never.random.c58e}`

---

## Key Takeaway

Shamir Secret Sharing's $(t-1)$-privacy guarantee relies on coefficients being sampled **uniformly over the entire field** $\text{GF}(2^8)$ (including `0`). Removing `0` from the coefficient space introduces a tiny per-share bias ($\frac{1}{255}$ per coefficient) that leaks nothing in a single deal — but across repeated re-dealings of the same static secret, the impossible-zero constraint acts as a sieve that completely recovers the key with fewer than $t$ shares.

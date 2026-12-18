# Constant Time — Shaastra CTF (Crypto)

**Category:** Cryptography  
**Points:** 249  
**Flag:** `Shaastra{no.inverse.no.nonlinearity.no.secret.a6d3}`

---

## Overview

> *"After a cache-timing audit, an engineer rewrote AES so the S-box is computed with bit operations instead of a lookup table. They also removed 'the slow part'. The team encrypted a public memo and the prize-vault code with the new library and the same key. The key is gone, but the files are not."*

The challenge archive (`c2_constant_time.zip`) provides four files:

| File | Size | Purpose |
| --- | --- | --- |
| `ctaes.py` | 3,426 B | Custom "constant-time" AES-128-ECB implementation |
| `memo.txt` | 172 B | Public plaintext memo |
| `memo.txt.enc` | 176 B | `memo.txt` encrypted under the unknown key $K$ |
| `vault.txt.enc` | 112 B | Secret vault message encrypted under the **same** key $K$ |

---

## Reconnaissance & Source Analysis

The commit message at the top of `ctaes.py` tells us everything right away:

```text
#   The S-box lookup table leaked our key through cache timing in the last
#   audit. This version computes the S-box with pure bit operations instead
#   of a table, so it runs in constant time. I dropped the GF(2^8) inversion
#   step too - it was the slow part, and the affine transform alone already
#   scrambles the bits nicely. Everything else is textbook AES-128.
```

And the actual `sbox()` implementation (lines 20–22):

```python
def sbox(x):
    # AES affine transform: b ^ rotl(b,1) ^ rotl(b,2) ^ rotl(b,3) ^ rotl(b,4) ^ 0x63
    return x ^ rotl8(x, 1) ^ rotl8(x, 2) ^ rotl8(x, 3) ^ rotl8(x, 4) ^ 0x63
```

### Why Dropping the $\text{GF}(2^8)$ Inversion Destroys AES

In standard AES, **SubBytes** has two steps:
1. Multiplicative inversion in $\text{GF}(2^8)$ (with $0 \mapsto 0$) — **the only nonlinear operation in AES**.
2. An affine transformation over $\text{GF}(2)$.

Every other round operation in AES-128 is already $\text{GF}(2)$-linear or $\text{GF}(2)$-affine:
- **ShiftRows:** bit permutation (linear over $\text{GF}(2)$).
- **MixColumns:** multiplication by fixed constants in $\text{GF}(2^8)$ (linear over $\text{GF}(2)$).
- **AddRoundKey:** XOR with the round key (translation / affine over $\text{GF}(2)$).

By removing the $\text{GF}(2^8)$ inversion, **every single operation in all 10 rounds becomes affine over $\text{GF}(2)$**. A composition of affine maps is itself a single affine map!

---

## Mathematical Attack

For any fixed 128-bit key $K$, the entire 10-round `encrypt_block(P, K)` reduces to:

$$E_K(P) = M \cdot P \oplus C(K) \pmod{2}$$

where:
- $P \in \text{GF}(2)^{128}$ is a 16-byte plaintext block viewed as a 128-bit vector,
- $M \in \text{GF}(2)^{128 \times 128}$ is a **key-independent** binary matrix (since round keys only contribute XOR constants, they never affect the linear part $M$),
- $C(K) \in \text{GF}(2)^{128}$ is a fixed 128-bit offset depending only on $K$ (specifically, $C(K) = E_K(\mathbf{0})$).

### Step-by-Step Recovery (Without Even Needing $K$)

1. **Extract the linear matrix $M$:**  
   Run `ctaes.encrypt_block` with a dummy key (e.g. `0x00 * 16`). Let $c_0 = E_{\mathbf{0}}(\mathbf{0})$. For each basis vector $e_j$ ($j = 0, \dots, 127$, with a single bit set), the $j$-th column of $M$ is:
   $$M_{*, j} = E_{\mathbf{0}}(e_j) \oplus c_0$$
2. **Recover the key-dependent constant $C(K)$ from `memo.txt`:**  
   Using just the first 16-byte block $(P_0, C_0)$ from `memo.txt` and `memo.txt.enc`:
   $$C(K) = C_0 \oplus (M \cdot P_0)$$
3. **Invert $M$ over $\text{GF}(2)$ and decrypt `vault.txt.enc`:**  
   Compute $M^{-1}$ via Gauss-Jordan elimination over $\text{GF}(2)$. Then for every 16-byte ciphertext block $C_i$ of `vault.txt.enc`:
   $$P_i = M^{-1} \cdot \big(C_i \oplus C(K)\big)$$

---

## Exploit Script

```python
import ctaes


def bytes_to_bits(b: bytes) -> list[int]:
    return [(b[i // 8] >> (7 - (i % 8))) & 1 for i in range(128)]


def bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray(16)
    for i, bit in enumerate(bits):
        if bit:
            out[i // 8] |= 1 << (7 - (i % 8))
    return bytes(out)


def mat_vec(mat: list[list[int]], vec: list[int]) -> list[int]:
    return [sum(mat[i][j] & vec[j] for j in range(128)) & 1 for i in range(128)]


# 1. Build the key-independent 128x128 GF(2) matrix M using a zero key
rk0 = ctaes.expand_key(b"\x00" * 16)
c0 = bytes_to_bits(ctaes.encrypt_block(b"\x00" * 16, rk0))

cols = []
for j in range(128):
    e = [0] * 128
    e[j] = 1
    cj = bytes_to_bits(ctaes.encrypt_block(bits_to_bytes(e), rk0))
    cols.append([cj[i] ^ c0[i] for i in range(128)])

M = [[cols[j][i] for j in range(128)] for i in range(128)]

# 2. Invert M over GF(2) via Gauss-Jordan elimination
aug = [M[i][:] + [1 if i == j else 0 for j in range(128)] for i in range(128)]
for col in range(128):
    piv = next(r for r in range(col, 128) if aug[r][col])
    aug[col], aug[piv] = aug[piv], aug[col]
    for r in range(128):
        if r != col and aug[r][col]:
            for c in range(256):
                aug[r][c] ^= aug[col][c]

M_inv = [row[128:] for row in aug]

# 3. Recover C(K) from 1 known plaintext-ciphertext block (memo.txt / memo.txt.enc)
with open("memo.txt", "rb") as f:
    memo_p0 = f.read(16)
with open("memo.txt.enc", "rb") as f:
    memo_c0 = f.read(16)

mp0 = mat_vec(M, bytes_to_bits(memo_p0))
c_memo = bytes_to_bits(memo_c0)
CK = [c_memo[i] ^ mp0[i] for i in range(128)]

# 4. Decrypt vault.txt.enc and strip PKCS#7 padding
with open("vault.txt.enc", "rb") as f:
    vault_ct = f.read()

pt = bytearray()
for off in range(0, len(vault_ct), 16):
    cb = bytes_to_bits(vault_ct[off:off + 16])
    pb = mat_vec(M_inv, [cb[i] ^ CK[i] for i in range(128)])
    pt.extend(bits_to_bytes(pb))

pad_len = pt[-1]
print(bytes(pt[:-pad_len]).decode())
```

---

## Execution & Result

Running the script recovers the entire `vault.txt` plaintext in under a second without ever needing to recover the AES key:

```text
PRIVATE // prize vault release code
code: Shaastra{no.inverse.no.nonlinearity.no.secret.a6d3}
do not forward.
```

**Flag:** `Shaastra{no.inverse.no.nonlinearity.no.secret.a6d3}`

---

## Key Takeaway

Confusion in a block cipher requires **nonlinearity**. Without the $\text{GF}(2^8)$ multiplicative inverse in the S-box, all 10 rounds of AES collapse into a single invertible $128 \times 128$ affine transformation over $\text{GF}(2)$ — turning a 128-bit cipher into trivial linear algebra solvable from a single 16-byte known-plaintext block.

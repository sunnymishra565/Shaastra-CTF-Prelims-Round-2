# Time Capsule — Shaastra CTF (Crypto)

**Category:** Cryptography  
**Points:** 35  
**Flag:** `Shaastra{time.is.not.a.secret.key.2b9f}`

---

## Overview

> *"Arjun built a time-capsule app that needs no password: 'the key is the moment you seal it'. He sealed a message for his future self and left a note on his desk. Open it ten years early."*

The challenge archive (`c1_time_capsule.zip`) gives us three files:

| File | Size | Purpose |
| --- | --- | --- |
| `capsule.py` | 644 B | Encryption script used to seal the message |
| `note.txt` | 226 B | Handwritten context left behind by Arjun |
| `capsule.bin` | 160 B | Sealed binary payload (`IV \|\| ciphertext`) |

---

## Reconnaissance & Source Analysis

### 1. Reading `capsule.py`

```python
#!/usr/bin/env python3
# Time capsule sealer. No passwords to forget - the key is the moment you seal it!
import hashlib, os, time
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad


def seal(message: bytes, out: str = "capsule.bin") -> None:
    moment = time.time_ns() // 1_000_000          # the exact millisecond of sealing
    key = hashlib.sha256(str(moment).encode()).digest()[:16]
    iv = os.urandom(16)
    ct = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(message, 16))
    open(out, "wb").write(iv + ct)


if __name__ == "__main__":
    seal(open("message.txt", "rb").read())
    print("sealed. see you in 10 years.")
```

Breaking down the cryptographic pipeline:

1. **Timestamp Capture:** `moment` is the Unix epoch time in **milliseconds** (`time.time_ns() // 1_000_000`), which is always UTC-based regardless of local machine timezone.
2. **Key Derivation:** `key = SHA-256(str(moment))[:16]` — a 16-byte (128-bit) AES key derived directly from the decimal string representation of `moment`, with no salt and no secret.
3. **Encryption:** AES-128-CBC with a random 16-byte `iv` prepended to the PKCS#7-padded ciphertext.
4. **Payload Layout (`capsule.bin`):** Total size is `160` bytes:
   - Bytes `0..15` (`16` bytes): `IV`
   - Bytes `16..159` (`144` bytes): `9` AES blocks of ciphertext

### 2. Reading `note.txt`

```text
Sealed the capsule backstage right after the Shaastra closing ceremony -
28 Nov 2026, the clock on my phone said 11:47 PM. Not opening it till 2036!
                                                            - Arjun, Chennai
```

Every detail here matters:
- **Date & Local Time:** `28 Nov 2026, 11:47 PM` (`23:47:xx`).
- **Location:** `Chennai` $\rightarrow$ Indian Standard Time (**IST, UTC+5:30**).

---

## Vulnerability & Attack Strategy

AES-128-CBC with a random IV is solid on paper, **but the key space is completely collapsed by predictable entropy**.

Because the encryption key is deterministically derived from `moment` (a millisecond-precision Unix timestamp) and `note.txt` leaks both the exact minute (`23:47`) and the timezone (`IST`, `UTC+5:30`):

1. Convert the start of that minute to UTC:
   - `2026-11-28 23:47:00.000 IST` = `2026-11-28 18:17:00.000 UTC`
   - Epoch in milliseconds: `1795889820000`
2. The entire `11:47 PM` minute spans only **60 seconds = 60,000 milliseconds**:
   - Range: `[1795889820000, 1795889879999]`
3. `60,000` iterations of `SHA-256 + AES-128-CBC decrypt` takes roughly **under 1 second** in Python.

### Filtering Candidate Plaintexts

In AES-CBC, decrypting with a wrong key produces pseudorandom garbage. Checking for valid PKCS#7 padding eliminates ~255/256 false positives immediately, and checking for the known flag prefix `Shaastra{` gives an unambiguous hit.

---

## Exploit Script

```python
import datetime
import hashlib
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

with open("capsule.bin", "rb") as f:
    data = f.read()

iv, ct = data[:16], data[16:]

# Chennai -> IST (UTC+5:30)
ist = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
start_ms = int(
    datetime.datetime(2026, 11, 28, 23, 47, 0, tzinfo=ist).timestamp() * 1000
)

for moment in range(start_ms, start_ms + 60_000):
    key = hashlib.sha256(str(moment).encode()).digest()[:16]
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded_pt = decryptor.update(ct) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    try:
        pt = unpadder.update(padded_pt) + unpadder.finalize()
    except ValueError:
        continue

    if b"Shaastra{" in pt:
        print(f"[+] Matched moment: {moment}")
        print(pt.decode())
        break
```

---

## Execution & Result

Running the script hits on `moment = 1795889870721` (`50.721` seconds into the minute, i.e. `2026-11-28 23:47:50.721 IST`):

```text
[+] Matched moment: 1795889870721
Dear future me,
if you are reading this, the capsule worked. the code to claim the prize is
Shaastra{time.is.not.a.secret.key.2b9f}
- A
```

**Flag:** `Shaastra{time.is.not.a.secret.key.2b9f}`

---

## Key Takeaway

Timestamps are **public metadata**, never secret entropy. Even at millisecond resolution, narrowing a timestamp down to a single minute leaves only $60{,}000$ possibilities ($\approx 15.87$ bits of entropy), which is trivial to exhaust offline. Proper passwordless or time-locked encryption requires either a cryptographically random key, a high-entropy secret, or a genuine time-lock puzzle / verifiable delay mechanism rather than hashing `time.time_ns()`.

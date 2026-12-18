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

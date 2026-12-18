import hashlib
from datetime import datetime, timezone, timedelta
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

data = open("capsule.bin", "rb").read()
iv, ct = data[:16], data[16:]

IST = timezone(timedelta(hours=5, minutes=30))
base = datetime(2026, 11, 28, 23, 47, 0, tzinfo=IST)
base_ms = int(base.timestamp() * 1000)

def try_moment(moment):
    key = hashlib.sha256(str(moment).encode()).digest()[:16]
    try:
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        pt = dec.update(ct) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        pt = unpadder.update(pt) + unpadder.finalize()
        return pt
    except Exception:
        return None

found = None
for offset in range(0, 60000):
    moment = base_ms + offset
    pt = try_moment(moment)
    if pt is not None:
        found = (moment, pt)
        break

if found:
    moment, pt = found
    print("MOMENT:", moment)
    print("PLAINTEXT:", pt.decode(errors="replace"))
else:
    print("Not found in 23:47 minute; widening search...")
    for offset in range(-300000, 900000):
        moment = base_ms + offset
        pt = try_moment(moment)
        if pt is not None:
            print("MOMENT:", moment)
            print("PLAINTEXT:", pt.decode(errors="replace"))
            break
    else:
        print("Still not found.")

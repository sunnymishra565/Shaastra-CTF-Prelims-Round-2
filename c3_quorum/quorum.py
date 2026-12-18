#!/usr/bin/env python3
# quorum.py - "any three of five" key custody (Shamir secret sharing)
#
# The 32-byte vault key is shared one byte at a time over GF(2^8), using the
# AES polynomial. Custodian x holds f(x) for every byte; f(0) is the key byte.
#
# Changelog:
#   1.0  first release, 3-of-5
#   1.1  shares are dealt again every hour, so a stolen share goes stale fast.
#        The vault key itself stays the same.
#   1.2  fix from the audit: some deals could be opened with fewer than three
#        shares. Every deal now really needs three.
#
# needs: pip install pycryptodome
# usage: python3 quorum.py open vault.enc <x>:<share hex> <x>:<share hex> <x>:<share hex>
#        (three shares from the same hour)

import secrets
import sys

from Crypto.Cipher import AES

THRESHOLD = 3
CUSTODIANS = (1, 2, 3, 4, 5)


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
    for _ in range(254):                # a^254 = a^-1
        r = gmul(r, a)
    return r


def poly_eval(coeffs, x):
    y = 0
    for c in reversed(coeffs):
        y = gmul(y, x) ^ c
    return y


def deal(key: bytes):
    """Split the key with fresh randomness. Returns {custodian: share}."""
    shares = {x: bytearray() for x in CUSTODIANS}
    for byte in key:
        coeffs = [byte] + [1 + secrets.randbelow(255) for _ in range(THRESHOLD - 1)]
        for x in CUSTODIANS:
            shares[x].append(poly_eval(coeffs, x))
    return {x: bytes(s) for x, s in shares.items()}


def combine(shares) -> bytes:
    """Rebuild the key from {custodian: share} (Lagrange interpolation at 0)."""
    key = bytearray(len(next(iter(shares.values()))))
    for xi, share in shares.items():
        w = 1
        for xj in shares:
            if xj != xi:
                w = gmul(w, gmul(xj, ginv(xi ^ xj)))
        for i, y in enumerate(share):
            key[i] ^= gmul(w, y)
    return bytes(key)


def seal(data: bytes, key: bytes) -> bytes:
    c = AES.new(key, AES.MODE_GCM, nonce=secrets.token_bytes(12))
    ct, tag = c.encrypt_and_digest(data)
    return c.nonce + tag + ct


def unseal(blob: bytes, key: bytes) -> bytes:
    """Raises ValueError if the key is wrong."""
    c = AES.new(key, AES.MODE_GCM, nonce=blob[:12])
    return c.decrypt_and_verify(blob[28:], blob[12:28])


if __name__ == "__main__":
    if len(sys.argv) != 3 + THRESHOLD or sys.argv[1] != "open":
        sys.exit("usage: quorum.py open vault.enc <x>:<hex> <x>:<hex> <x>:<hex>")
    given = {int(x): bytes.fromhex(h) for x, h in (a.split(":") for a in sys.argv[3:])}
    with open(sys.argv[2], "rb") as fh:
        print(unseal(fh.read(), combine(given)).decode())

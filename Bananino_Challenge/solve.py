"""
Bananino (Shaastra) — solve script / keygen

The stripped license checker accepts a 12-character key over
[0-9A-Z] satisfying two conditions (reversed with objdump):

  1. Adjacent-pair recurrence (table1 at .rodata 0x2020):
         (key[i+1] + 3 * key[i]) % 256 == TABLE1[i]   for i = 0..10
  2. XOR of all 12 key bytes == 0x09

The recurrence forces every character after key[0], so trying the
36 possible values of key[0] is enough to find the unique key.

The flag is then manufactured by the program's reward loop:
    out[i] = (TABLE2[i] ^ key[i % 12]) ^ (7 * i)      for i = 0..31
with TABLE2 being the 32 bytes at .rodata 0x2040.

Run:
    python solve.py

On Linux the same key can be fed to the real binary:
    echo R3V3RS3M4NGO | ./bananino
"""

# table1: 11 bytes at .rodata 0x2020 (adjacent-pair targets)
TABLE1 = [
    0x29, 0xEF, 0x35, 0xEB, 0x49, 0x2C,
    0xE6, 0x1B, 0xEA, 0x31, 0x24,
]

# table2: 32 bytes at .rodata 0x2040 (reward/flag material)
TABLE2 = [
    0x01, 0x5C, 0x39, 0x47, 0x3D, 0x04, 0x6B, 0x1D,
    0x77, 0x1A, 0x32, 0x7B, 0x59, 0x0F, 0x07, 0x34,
    0x7D, 0x49, 0x79, 0xA3, 0x8B, 0xAE, 0x82, 0x83,
    0xC9, 0xC3, 0x84, 0xBF, 0xEC, 0xE2, 0x98, 0xE9,
]

CHARSET = list(range(0x30, 0x3A)) + list(range(0x41, 0x5B))  # 0-9, A-Z


def find_key() -> bytes:
    """Return the unique key satisfying charset + recurrence + XOR."""
    for k0 in CHARSET:
        key = [k0]
        for i in range(11):
            key.append((TABLE1[i] - 3 * key[i]) % 256)

        if not all(c in CHARSET for c in key):
            continue

        x = 0
        for c in key:
            x ^= c
        if x == 0x09:
            return bytes(key)

    raise ValueError("no valid key found")


def reward(key: bytes) -> bytes:
    """Replicate the program's reward loop (32 output bytes)."""
    return bytes(
        ((TABLE2[i] ^ key[i % 12]) ^ (7 * i)) & 0xFF
        for i in range(32)
    )


def main() -> None:
    key = find_key()
    print("Valid key:", key.decode())
    print("Flag:     ", reward(key).decode())


if __name__ == "__main__":
    main()

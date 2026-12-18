# Bananino — How I Built a Keygen Instead of Guessing a Key

**Challenge:** `misc/Bananino` (Shaastra)  
**Category:** Misc / Reverse engineering — license checker  
**Binary:** `bananino` (run on Linux/WSL: `chmod +x bananino && ./bananino`)

```text
Shaastra{k3y_g3n_m4k3s_m3_d1zzy}
```

**Valid key:** `R3V3RS3M4NGO`

In leet-speak that key reads **REVERSE MANGO**, which fits the fruity theme of the challenge name far better than a random string should. The flag, decoded, says *“keygen makes me dizzy”* — which is honestly how I felt reading the reward loop the first time.

---

## 1. What the challenge was actually asking

The description was short, and every line mattered:

> *“We found a license checker on a retired server. It refuses to say what a valid key looks like, but it clearly knows. Find a key it accepts and see what it hands out.”*

> *Rules: no network is needed; brute-forcing the entire key space blindly will not work — understand the program first; the flag is printed by the program itself once you give it the correct input.*

That second rule told me exactly how **not** to solve it. The key is 12 characters from a 36-symbol alphabet, which is roughly $36^{12}$ possibilities — blind brute force is a joke. But the rules also told me the intended path: the program *itself* contains the complete definition of a valid key. I did not need to attack anything. I needed to read the checker carefully enough that it would tell me the key.

One personal complication: this binary was meant to be run on Linux/WSL, and WSL was not installed on my machine when I solved this. So I could not just feed inputs to `./bananino` and watch it react. Instead, I reversed the logic with `objdump` and re-implemented the checker — and its reward printer — in Python. Rebuilding the program's logic myself turned out to be the cleanest possible verification: if my Python replica of every check accepts exactly one key, and its replica of the reward loop prints a perfectly formatted flag, then my reading of the assembly was right.

## 2. Recon: a stripped binary with almost no strings

`strings` on the binary gave me very little, which was itself a hint that this challenge is pure logic, not hidden text:

```text
Enter license key:
Invalid key.
License accepted. Your reward:
```

No flag string, no key string, no helpful messages. `nm` confirmed the binary is **stripped** — no symbols at all, so no `main`, no helper names. It was a 64-bit PIE ELF, and finding the main check routine meant following the string references: the `Enter license key:` string at `.rodata` `0x2060` is loaded by exactly one function, and that function's disassembly is the whole checker.

I will not pretend the disassembly was small. But it had a recognizable skeleton — input reading, a length check, three validation loops, and finally a printing loop — and that structure carried the entire solve.

## 3. Reading the input handling

The check routine (starting around `0x123c`) begins predictably:

```asm
printf("Enter license key: ")
fgets(buffer, 0x40, stdin)        ; buffer at rbp-0x50
buffer[strcspn(buffer, "\n")] = 0 ; strip the newline
if (strlen(buffer) != 12) reject;
```

So the key is **exactly 12 characters**. That single comparison (`cmp rax, 0xc`) pinned the format before anything else. Whatever else the checks do, they operate on a 12-byte key.

## 4. The character validator: only `0-9` and `A-Z`

The first loop calls a small helper function (at `0x1209`) on each of the 12 characters and rejects the key if it ever returns 0. Decoding that helper's unsigned comparisons took me a minute, because the branches jump around:

```asm
cmp  cl, 0x40        ; '@'
jbe  check_digits     ; if c <= '@', go check the digit range
cmp  cl, 0x5a        ; 'Z'
jbe  accept           ; 'A'..'Z' -> valid
check_digits:
cmp  cl, 0x2f        ; '/'
jbe  reject           ; below '0' -> invalid
cmp  cl, 0x39        ; '9'
ja   reject           ; above '9' -> invalid
accept:
return 1
```

Untangling the unsigned jumps (`jbe`/`ja` are unsigned-below/above, easy to misread as signed), the helper accepts exactly two ranges:

- `'A'`–`'Z'` (`0x41`–`0x5a`)
- `'0'`–`'9'` (`0x30`–`0x39`)

Lowercase letters, symbols, and everything else are rejected before any deeper check runs. So the key is 12 characters over a 36-symbol alphabet: digits and uppercase letters only.

## 5. The pair recurrence — the heart of the checker

The second loop is where the challenge gets interesting. For each `i` from `0` to `10`, it computes a value from two adjacent key characters and compares it against a byte in a table in `.rodata` at `0x2020`:

```asm
edx = key[i]
eax = edx + edx        ; 2 * key[i]
edx = edx + eax        ; 3 * key[i]
eax = key[i+1] + edx   ; key[i+1] + 3*key[i]
cmp  al, table1[i]     ; table1 = bytes at 0x2020
jne  reject
```

Notice the comparison is on `al` only — the low byte. So the real condition, per pair, is modular:

```text
(key[i+1] + 3 * key[i]) mod 256 == table1[i]     for i = 0..10
```

Dumping `.rodata` gave me the table:

```text
0x2020: 29 ef 35 eb 49 2c e6 1b ea 31 24
```

Eleven bytes, for eleven adjacent pairs in a 12-character key. This is the constraint that makes brute force unnecessary. Rearranged, it is a recurrence:

```text
key[i+1] = (table1[i] - 3 * key[i]) mod 256
```

Every character after the first is **forced** by the previous one. The entire key is determined by `key[0]` alone. Instead of searching $36^{12}$ keys, I only had to try the 36 possible values of the first character and let the recurrence build the rest.

## 6. The XOR checksum

There was one last gate after the eleven pair checks. A third loop XORs all 12 key bytes together:

```asm
acc = 0
for i in 0..11:
    acc ^= key[i]
if (acc != 0x09) reject;
```

So a valid key must additionally satisfy:

```text
key[0] ^ key[1] ^ ... ^ key[11] == 0x09
```

This checksum is what separates "a key that satisfies the recurrence and charset" from "the key". In my solver it acted as the final filter.

## 7. Solving for the key instead of guessing it

With the recurrence plus the XOR condition, the solve is a few lines of Python. I tried each of the 36 possible first characters, generated the forced sequence, and kept only sequences where **every** character landed in the allowed `0-9A-Z` set *and* the XOR came out to `0x09`:

```python
T1 = [0x29, 0xef, 0x35, 0xeb, 0x49, 0x2c, 0xe6, 0x1b, 0xea, 0x31, 0x24]

charset = list(range(0x30, 0x3a)) + list(range(0x41, 0x5b))  # 0-9, A-Z

solutions = []
for k0 in charset:
    key = [k0]
    for i in range(11):
        key.append((T1[i] - 3 * key[i]) % 256)

    if not all(c in charset for c in key):
        continue

    x = 0
    for c in key:
        x ^= c
    if x == 0x09:
        solutions.append(bytes(key))

print(solutions)
```

Output:

```text
[b'R3V3RS3M4NGO']
```

Exactly **one** survivor. `k0 = 'R'` forces the whole chain, every generated character happens to be a digit or uppercase letter, and the XOR lands on `0x09`. Reading it back in leet — **R3V3RS3 M4NGO = REVERSE MANGO** — confirmed it could not be a coincidence. Random chance does not produce a readable fruit-themed key.

## 8. Reversing the reward printer

Passing the checks does not print a stored flag string — there is none in the binary. Instead, the program *manufactures* the flag from my key. The final loop runs `i = 0..31` and prints 32 characters (`putchar` for each). Decoding the compiler's arithmetic there took the most patience:

```asm
esi = table2[i]                 ; table2 = 32 bytes at 0x2040
; ... division-by-12 magic (imul 0x2aaaaaab, shifts) -> edx = i % 12
esi ^= key[i % 12]
eax = i*8 - i                   ; 7*i
eax ^= esi
putchar(al)
```

That `imul` with `0x2aaaaaab` and the subsequent shifts is just GCC's optimized `i % 12` — no mystery once recognized. And `i*8 - i` is the compiler writing `7*i` in the most literal way possible. So each output byte is:

```text
out[i] = (table2[i] XOR key[i % 12]) XOR (7*i)     (low byte)
```

with

```text
0x2040: 01 5c 39 47 3d 04 6b 1d 77 1a 32 7b 59 0f 07 34
        7d 49 79 a3 8b ae 82 83 c9 c3 84 bf ec e2 98 e9
```

Feeding the solved key through this formula:

```python
T2 = [0x01,0x5c,0x39,0x47,0x3d,0x04,0x6b,0x1d,0x77,0x1a,0x32,0x7b,
      0x59,0x0f,0x07,0x34,0x7d,0x49,0x79,0xa3,0x8b,0xae,0x82,0x83,
      0xc9,0xc3,0x84,0xbf,0xec,0xe2,0x98,0xe9]

key = b"R3V3RS3M4NGO"
out = bytes((((T2[i] ^ key[i % 12]) ^ (7 * i)) & 0xff) for i in range(32))
print(out)
```

```text
b'Shaastra{k3y_g3n_m4k3s_m3_d1zzy}'
```

Thirty-two perfectly formed characters, opening with `Shaastra{` and closing with `}`. That cannot happen unless every byte of both tables, the recurrence, and the XOR condition were read correctly — a single wrong byte anywhere in the disassembly would have produced garbage.

## 9. How I verified without running the binary

Because WSL was not available on my machine, I never executed `./bananino` directly. My verification was structural instead, and I think it is actually stronger than a single lucky run:

1. The recurrence + charset + XOR constraints admit **exactly one** key out of all $36^{12}$ candidates — if I had misread a table byte, the survivor would almost certainly not exist at all.
2. That unique key spells a readable leet phrase, **REVERSE MANGO**, matching the challenge's fruity theme. Coincidence does not generate English.
3. Simulating the reward loop with that key produces a flawless `Shaastra{...}` flag of exactly the loop's 32 iterations.

On a Linux machine the same result is one command away:

```bash
chmod +x bananino
echo R3V3RS3M4NGO | ./bananino
# Enter license key: License accepted. Your reward: Shaastra{k3y_g3n_m4k3s_m3_d1zzy}
```

## 10. What this challenge taught me

1. **Understand first, brute force never.** The rules warned that blindly brute-forcing the key space would not work, and they were right — $36^{12}$ is not a search space, it is a punishment. But one page of assembly showed the key space was secretly one-dimensional: twelve characters chained together by a recurrence, all hanging off a single free character.
2. **Constraints are a keygen in disguise.** Any checker built from independent equations (adjacent-pair relations, a checksum) can be inverted into a generator. I did not find the key; the checker *generated* it for me once I asked the equations the right way.
3. **Compiler arithmetic has fingerprints.** The `imul 0x2aaaaaab` sequence looks like numerology until you recognize it as division by 12, and `i*8 - i` is just `7*i` wearing a disguise. Reading optimized code gets much faster once you recognize these patterns instead of simulating them instruction by instruction.
4. **A stripped binary is not a blank wall.** No symbols, almost no strings — and yet the program's structure (input → length → charset → recurrence → checksum → printer) was completely recoverable from one function. The logic *is* the documentation.

The cute part, for me, is that the author named the key **REVERSE MANGO** inside a challenge called **Bananino**. The license checker refused to say what a valid key looks like — so I read its rules, turned them around, and let it describe the key itself.

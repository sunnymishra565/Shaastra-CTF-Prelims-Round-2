# Maze_puzzle — Shaastra CTF (Misc)

**Category:** Miscellaneous  
**Points:** 64  
**Target:** `nc 34.100.195.217 5002`  
**Flag:** `Shaastra{y0u_3sc4p3d_th3_gl4d3_n0w_run_m4z3_runn3r}`

---

## Overview

> *"You wake up inside a dark labyrinth with no map and no binary—only a live terminal to the server. Navigate step by step using `w`, `s`, `a`, and `d`, and pay close attention to every response you get back. Some directions are blocked by walls, others let you move forward and backtrack, and certain wrong turns will end your run on the spot. Find a safe route to the exit to claim the flag."*

There are no downloadable files—the entire challenge is a blind interactive labyrinth over TCP.

---

## Reconnaissance

Connecting to `34.100.195.217:5002` gives the initial prompt:

```text
You wake up inside a dark labyrinth. Navigate using w/s/a/d.
Start. (exits: 1)
Move> 
```

Testing `w`, `s`, `a`, `d` from the start reveals four distinct server states:

| Server Response | Meaning | Connection State |
| --- | --- | --- |
| `Blocked by a wall.\nMove> ` | Wall in that direction; position unchanged | Alive |
| `Moved. (exits: N)\nMove> ` | Valid open cell; moved to new coordinate | Alive |
| `You're trapped!\n` | Deadly trap cell; run terminated | Closed by server |
| `Exit reached! Flag: ...` | Goal reached | Closed by server |

Key observations:
1. The labyrinth is **static** across connections (every new connection starts at the same `(0, 0)` cell with the same walls, traps, and exit).
2. `Moved.` allows backtracking in the opposite direction (`w <-> s`, `a <-> d`).
3. Waiting for socket timeouts is slow—reading until the `Move> ` prompt lets us pipeline moves at network RTT speed.

---

## Approach & Algorithm

We can map the blind labyrinth automatically by treating it as a 2D grid starting at `(0, 0)`:
- `w` $\rightarrow (0, -1)$, `s` $\rightarrow (0, +1)$, `a` $\rightarrow (-1, 0)$, `d` $\rightarrow (+1, 0)$

We maintain persistent state **across reconnects**:
- `safe`: set of confirmed safe coordinates (initially `{(0, 0)}`)
- `walls`: set of wall coordinates
- `traps`: set of deadly trap coordinates
- `adj`: adjacency map `{pos: {dir: next_pos}}` of safe bidirectional edges

### Exploration Loop (DFS + BFS Recovery)

1. Maintain a DFS stack of `(pos, dir_idx)` to systematically probe every unvisited neighbor of every reachable safe cell.
2. Before probing from `pos`, if our live connection's `cur` position differs from `pos`, run a **BFS** over `adj` to find the shortest safe path `cur -> pos` and replay it.
3. Probe an unvisited neighbor `npos`:
   - **`Blocked`**: record `npos` in `walls` (stay at `pos`).
   - **`Moved`**: add `npos` to `safe`, link `pos <-> npos` in `adj`, update `cur = npos`, and push `(npos, 0)` onto the DFS stack.
   - **`You're trapped!`** (connection closes): record `npos` in `traps`, open a fresh connection (`cur = (0, 0)`), and continue—the next iteration automatically replays the shortest safe path via BFS to the top of the DFS stack.
   - **`Shaastra{`**: print the flag and exit!

Because `walls`, `traps`, and `safe` persist across deaths, **we never step on the same trap twice** and **never re-probe a known wall**.

---

## Solver Script

```python
import socket
from collections import deque

HOST, PORT = "34.100.195.217", 5002
DIRS = [("w", 0, -1, "s"), ("s", 0, 1, "w"), ("a", -1, 0, "d"), ("d", 1, 0, "a")]

safe = {(0, 0)}
walls = set()
traps = set()
adj = {}


def connect():
    s = socket.create_connection((HOST, PORT), timeout=5)
    s.settimeout(3)
    buf = b""
    while b"Move> " not in buf:
        d = s.recv(4096)
        if not d:
            break
        buf += d
    return s


def send_move(s, ch):
    s.sendall((ch + "\n").encode())
    buf = b""
    while True:
        try:
            d = s.recv(4096)
            if not d:
                return buf.decode(errors="replace"), True
            buf += d
            if b"Move> " in buf or b"Shaastra{" in buf:
                return buf.decode(errors="replace"), False
        except socket.timeout:
            return buf.decode(errors="replace"), True


def shortest_path(src, dst):
    q = deque([(src, "")])
    seen = {src}
    while q:
        u, p = q.popleft()
        if u == dst:
            return p
        for ch, v in adj.get(u, {}).items():
            if v not in seen:
                seen.add(v)
                q.append((v, p + ch))
    return None


s = connect()
cur = (0, 0)
stack = [((0, 0), 0)]
probes = 0

while stack:
    pos, idx = stack[-1]
    if cur != pos:
        for ch in shortest_path(cur, pos):
            resp, closed = send_move(s, ch)
            if closed:
                s.close()
                raise RuntimeError("Unexpected close while backtracking: " + resp)
        cur = pos

    if idx >= 4:
        stack.pop()
        continue

    stack[-1] = (pos, idx + 1)
    ch, dx, dy, opp = DIRS[idx]
    npos = (pos[0] + dx, pos[1] + dy)

    if npos in walls or npos in traps or npos in safe:
        if npos in safe:
            adj.setdefault(pos, {})[ch] = npos
            adj.setdefault(npos, {})[opp] = pos
        continue

    resp, _ = send_move(s, ch)
    probes += 1

    if "Shaastra{" in resp:
        print(f"Exit at {npos} after {probes} probes:")
        print(resp)
        s.close()
        break
    elif "Blocked" in resp:
        walls.add(npos)
    elif "Moved" in resp:
        safe.add(npos)
        adj.setdefault(pos, {})[ch] = npos
        adj.setdefault(npos, {})[opp] = pos
        cur = npos
        stack.append((npos, 0))
    else:
        print(f"Trap at {npos}: {resp.strip()}")
        traps.add(npos)
        s.close()
        s = connect()
        cur = (0, 0)
```

---

## Execution & Result

The solver encountered 6 traps and reached the exit at `(12, 12)` in **198 probes**:

```text
Trap at (0, 2): You're trapped!
Trap at (4, 6): You're trapped!
Trap at (0, 12): You're trapped!
Trap at (10, 8): You're trapped!
Trap at (7, 0): You're trapped!
Trap at (12, 4): You're trapped!
Exit at (12, 12) after 198 probes:
Exit reached! Flag: Shaastra{y0u_3sc4p3d_th3_gl4d3_n0w_run_m4z3_runn3r}
```

**Flag:** `Shaastra{y0u_3sc4p3d_th3_gl4d3_n0w_run_m4z3_runn3r}`

---

## Key Takeaway

When a blind stateful service resets on failure without randomizing the underlying map, persisting discovered graph state (`safe`, `walls`, `traps`) across reconnects and combining **DFS exploration** with **BFS shortest-path recovery** turns a deadly labyrinth into a fast, deterministic graph traversal.

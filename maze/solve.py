#!/usr/bin/env python3
"""Solver for Shaastra CTF - misc/Maze_puzzle."""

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
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    return s


def send_move(s, ch):
    s.sendall((ch + "\n").encode())
    buf = b""
    while True:
        try:
            chunk = s.recv(4096)
            if not chunk:
                return buf.decode(errors="replace"), True
            buf += chunk
            if b"Move> " in buf or b"Shaastra{" in buf:
                return buf.decode(errors="replace"), False
        except socket.timeout:
            return buf.decode(errors="replace"), True


def shortest_path(src, dst):
    q = deque([(src, "")])
    seen = {src}
    while q:
        u, path = q.popleft()
        if u == dst:
            return path
        for ch, v in adj.get(u, {}).items():
            if v not in seen:
                seen.add(v)
                q.append((v, path + ch))
    return None


def main():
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
            print(resp.strip())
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


if __name__ == "__main__":
    main()

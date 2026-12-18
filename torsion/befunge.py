#!/usr/bin/env python3
# Reference Befunge-93 interpreter for this challenge.
# 80x25 torus, cells hold unbounded ints, ~ returns -1 on EOF,
# g/p out of bounds read 0 / are ignored, / and % truncate toward zero.
import sys, random
W, H = 80, 25
def load(src):
    g = [[32]*W for _ in range(H)]
    for y, line in enumerate(src.split('\n')[:H]):
        for x, c in enumerate(line[:W]): g[y][x] = ord(c)
    return g
def run(src, inp, maxsteps=10**8):
    g = load(src); st = []; x = y = 0; dx, dy = 1, 0; sm = False
    inp = list(inp.encode()); out = []
    pop = lambda: st.pop() if st else 0
    for _ in range(maxsteps):
        c = g[y][x]
        if sm:
            if c == 34: sm = False
            else: st.append(c)
        else:
            ch = chr(c) if 0 <= c < 0x110000 else ' '
            if ch.isdigit(): st.append(c-48)
            elif ch == '+': b,a=pop(),pop(); st.append(a+b)
            elif ch == '-': b,a=pop(),pop(); st.append(a-b)
            elif ch == '*': b,a=pop(),pop(); st.append(a*b)
            elif ch == '/': b,a=pop(),pop(); st.append(int(a/b) if b else 0)
            elif ch == '%': b,a=pop(),pop(); st.append(int(__import__('math').fmod(a,b)) if b else 0)
            elif ch == '!': st.append(int(pop()==0))
            elif ch == '`': b,a=pop(),pop(); st.append(int(a>b))
            elif ch in '><^v?':
                if ch == '?': ch = random.choice('><^v')
                dx,dy = {'>':(1,0),'<':(-1,0),'^':(0,-1),'v':(0,1)}[ch]
            elif ch == '_': dx,dy = ((1,0) if pop()==0 else (-1,0))
            elif ch == '|': dx,dy = ((0,1) if pop()==0 else (0,-1))
            elif ch == '"': sm = True
            elif ch == ':': v=pop(); st += [v,v]
            elif ch == '\\': b,a=pop(),pop(); st += [b,a]
            elif ch == '$': pop()
            elif ch == '.': out.append(str(pop())+' ')
            elif ch == ',': out.append(chr(pop()%0x110000))
            elif ch == '#': x,y=(x+dx)%W,(y+dy)%H
            elif ch == 'g':
                yy,xx=pop(),pop(); st.append(g[yy][xx] if 0<=xx<W and 0<=yy<H else 0)
            elif ch == 'p':
                yy,xx,v=pop(),pop(),pop()
                if 0<=xx<W and 0<=yy<H: g[yy][xx]=v
            elif ch == '&':
                s=''
                while inp and chr(inp[0]).isspace(): inp.pop(0)
                while inp and chr(inp[0]).isdigit(): s+=chr(inp.pop(0))
                st.append(int(s) if s else -1)
            elif ch == '~': st.append(inp.pop(0) if inp else -1)
            elif ch == '@': return ''.join(out)
        x,y=(x+dx)%W,(y+dy)%H
    raise RuntimeError('step limit')
if __name__ == '__main__':
    src = open(sys.argv[1]).read()
    print(run(src, sys.stdin.readline().rstrip('\n')))

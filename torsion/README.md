# Torsion  (misc, hard)

A flag checker written in Befunge-93. It runs on an 80x25 torus.

    python3 befunge.py torsion.bf
    > Shaastra{...}

`befunge.py` is the reference interpreter. Cells hold unbounded integers,
`~` returns -1 on EOF, and `g`/`p` outside the grid read 0 or do nothing.

Patching it is up to you. It might not like that.

#!/usr/bin/env python3
"""check-sha512.py — hold sha512.c's padding to Python's hashlib.

    ./test_sha512 --sweep | python3 -I check-sha512.py

Every message length 0..256, which is every distinct case the block/padding
logic has: the lengths either side of 111 (where 0x80 leaves no room for the
length field and padding spills into a second block), of 112, and of each
128-byte block edge. hashlib is a separate implementation, so agreement is
evidence; a vector produced by sha512.c itself would not be.
"""
import hashlib, sys

bad = total = 0
for line in sys.stdin:
    line = line.split()
    if len(line) != 2:
        continue
    n, got = int(line[0]), line[1]
    msg = bytes(((i * 7 + 13) & 0xff) for i in range(n))
    want = hashlib.sha512(msg).hexdigest()
    total += 1
    if got != want:
        bad += 1
        print(f"MISMATCH len={n}\n  got  {got}\n  want {want}")

if total == 0:
    sys.exit("check-sha512: no digests on stdin (did --sweep run?)")
print(f"sha512 sweep: {total} lengths checked against hashlib, {bad} mismatches")
sys.exit(1 if bad else 0)

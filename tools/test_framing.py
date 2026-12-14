#!/usr/bin/env python3
"""Check the serial witness framing, on the host side.

The device's half lives in app/src/witness_link.rs and has the same cases as
unit tests there. This checks the half that runs here, because the two halves
have to agree about a wire nobody can see: a framer that disagrees with its
peer by one byte fails as a hang, which is the most expensive way to find out.

    python3 -I tools/test_framing.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import witnessd as w  # noqa: E402

ok = fail = 0


def check(name, got, want):
    global ok, fail
    if got == want:
        ok += 1
        print("ok   %s" % name)
    else:
        fail += 1
        print("FAIL %s: %r != %r" % (name, got, want))


def framed(b):
    return bytearray(w.MAGIC_REQ + len(b).to_bytes(4, "big") + b)


a = framed(b"hello")
check("a whole frame", w.take_request(a), b"hello")
check("  and it is consumed", len(a), 0)

a = bytearray(b"\x00\x00noise") + framed(b"abc")
check("rubbish before the magic is skipped", w.take_request(a), b"abc")

a = framed(b"abcdef")[:10]
check("a partial frame waits", w.take_request(a), None)
check("  and is kept, not eaten", len(a), 10)

# The daemon pads after every frame, because the USB service only hands a
# parked listener what has queued when the next interrupt arrives.
a = framed(b"xy") + bytearray(64)
check("the frame comes out before its padding", w.take_request(a), b"xy")
check("padding is not itself a frame", w.take_request(a), None)
check("  and collapses to nothing", len(a) <= 3, True)

a = framed(b"one") + framed(b"two")
check("two frames in one read: first", w.take_request(a), b"one")
check("two frames in one read: second", w.take_request(a), b"two")

# A length field is the one part of a frame a peer controls for free.
a = bytearray(w.MAGIC_REQ + (2 ** 32 - 1).to_bytes(4, "big")) + framed(b"real")
check("an absurd length is refused without eating the next frame",
      w.take_request(a), b"real")

a = bytearray(b"EWQ")
check("a magic split across two reads waits", w.take_request(a), None)
a += b"1" + (3).to_bytes(4, "big") + b"xyz"
check("  and completes on the next", w.take_request(a), b"xyz")

print("---\n%d ok, %d failed" % (ok, fail))
sys.exit(1 if fail else 0)

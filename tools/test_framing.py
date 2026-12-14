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


# --- receipts -----------------------------------------------------------
#
# The device's receipt is what makes the transfer stop-and-wait; the sender
# resends from the count in it, so misreading one costs a wedged transfer.

def acked(n):
    return bytearray(w.MAGIC_ACK + (4).to_bytes(4, "big") + n.to_bytes(4, "big"))

a = acked(480)
check("a receipt is read", w.take_ack(a), 480)
check("  and consumed", len(a), 0)

a = bytearray(b"junk") + acked(0)
check("rubbish before a receipt is skipped", w.take_ack(a), 0)

# Several can queue up while a chunk is in flight; only the latest says
# anything, because a receipt counts everything the device holds.
a = acked(480) + acked(960) + acked(1440)
check("the latest of several receipts wins", w.take_ack(a), 1440)
check("  and all of them are consumed", len(a), 0)

a = acked(96)[:8]
check("half a receipt waits", w.take_ack(a), None)
a += (96).to_bytes(4, "big")
check("  and completes on the next read", w.take_ack(a), 96)

# The device answers heartbeats on the same wire, so those bytes sit between
# receipts and must not be mistaken for one.
a = bytearray(w.MAGIC_HERE + (0).to_bytes(4, "big")) + acked(512)
check("a device hello between receipts is skipped", w.take_ack(a), 512)

a = bytearray(w.MAGIC_ACK + (99).to_bytes(4, "big")) + acked(7)
check("a receipt with the wrong payload size is refused", w.take_ack(a), 7)

a = bytearray(w.MAGIC_HERE + (0).to_bytes(4, "big"))
check("a hello alone is not a receipt", w.take_ack(a), None)


# --- the frames the daemon sends ----------------------------------------
#
# Spelled out byte for byte rather than by calling the builders' own
# arithmetic, because the mistake this layout invites is writing a payload
# where the LENGTH belongs -- and it does not fail as an error. The device
# read the announcement's total as a length and waited for 38866 bytes that
# were never coming, which looked exactly like a daemon that sent nothing.

check("an announcement is magic, length 4, then the total",
      bytes(w.start_frame(38866)),
      b"EWS1" + b"\x00\x00\x00\x04" + b"\x00\x00\x97\xd2")
check("  and is 12 bytes, not 8", len(w.start_frame(38866)), 12)

check("a chunk is magic, length, offset, bytes",
      bytes(w.chunk_frame(480, b"abc")),
      b"EWC1" + b"\x00\x00\x00\x07" + b"\x00\x00\x01\xe0" + b"abc")
check("  its length covers the offset",
      int.from_bytes(w.chunk_frame(0, b"x" * 480)[4:8], "big"), 484)
check("  and a full chunk still fits one 512-byte packet",
      len(w.chunk_frame(0, b"x" * 480)) <= 512, True)

# The device parses every frame the same way: magic, length, payload. If the
# daemon's frames do not satisfy that shape, nothing downstream can.
for name, f in [("announcement", w.start_frame(1)), ("chunk", w.chunk_frame(0, b"z"))]:
    check("the %s declares its own payload length" % name,
          int.from_bytes(f[4:8], "big"), len(f) - 8)

print("---\n%d ok, %d failed" % (ok, fail))
sys.exit(1 if fail else 0)

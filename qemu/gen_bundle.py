"""Embed a witness bundle as a C array for the freestanding harness.

Aligned to 8: wit_open casts WitHeaderBlock straight onto these bytes, and an
unaligned base would be testing something the device never sees (on the board
the bundle arrives in an allocation, which is at least 8-aligned).
"""
import sys, pathlib

src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
b = src.read_bytes()
out = ["/* Generated from %s by qemu/Makefile. Do not edit. */" % src.name,
       "const unsigned char bundle_bytes[] __attribute__((aligned(8))) = {"]
for i in range(0, len(b), 16):
    out.append("    " + ",".join("0x%02x" % c for c in b[i:i + 16]) + ",")
out += ["};", "const unsigned int bundle_len = %du;" % len(b)]
dst.write_text("\n".join(out) + "\n")
print("%s: %d bytes" % (dst, len(b)))

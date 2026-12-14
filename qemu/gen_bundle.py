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
out += ["};", "const unsigned int bundle_len = %du;" % len(b),
        # The harness prints this. A C array of bytes looks exactly the
        # same whichever bundle produced it, so a stale build reports the
        # previous bundle's answer in full confidence -- a worse failure
        # than not building at all.
        'const char bundle_name[] = "%s";' % src.name]
dst.write_text("\n".join(out) + "\n")
print("%s: %d bytes" % (dst, len(b)))

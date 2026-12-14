#!/usr/bin/env python3
"""Talk to the device over USB HID from a shell, with no browser and no Ledger code.

`tools/hidconsole` does this in a browser, which needs somebody to click. This
does the same exchange from a terminal, so the loop can be driven by whoever is
holding the device or by whoever is reading the log.

libhidapi is bound with ctypes rather than a pip package: it is already on the
machine (homebrew), and a wallet tool that pulls in dependencies to check a
signature is a worse tool.

    python3 -I tools/hidtalk.py enumerate
    python3 -I tools/hidtalk.py version
    python3 -I tools/hidtalk.py address "m/44'/60'/0'/0/0"
    python3 -I tools/hidtalk.py dmk-open
    python3 -I tools/hidtalk.py heartbeat 10
    python3 -I tools/hidtalk.py raw b0010000
    python3 -I tools/hidtalk.py check            # <- the one that answers something
    python3 -I tools/hidtalk.py witness samples/safe_getthreshold.wit
    python3 -I tools/hidtalk.py simulate samples/safe_getthreshold.wit
    python3 -I tools/hidtalk.py verdict          # <- what the last one decided
    python3 -I tools/hidtalk.py build            # <- which image is on the board

`verdict` reads back the status and counts the device drew its last effect
screen from. That answer exists nowhere else: a screen cannot be read by a
test, and a signature is returned whether the effect was shown or refused, so
without this "the device simulated it" rests on a photograph.

`check` derives an address, signs a transaction, and recovers the signer from
the signature: if they differ, the device is signing with a key other than the
one it advertises, which is enough on its own to explain a host that accepts a
signature and then refuses to broadcast.
"""

import ctypes
import ctypes.util
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "host"))
sys.path.insert(0, HERE)
from keccak256 import keccak256                                    # noqa: E402
import checksig                                                     # noqa: E402

LEDGER_VID = 0x2C97

# --- libhidapi via ctypes ---------------------------------------------------


class HidDeviceInfo(ctypes.Structure):
    pass


HidDeviceInfo._fields_ = [
    ("path", ctypes.c_char_p),
    ("vendor_id", ctypes.c_ushort),
    ("product_id", ctypes.c_ushort),
    ("serial_number", ctypes.c_wchar_p),
    ("release_number", ctypes.c_ushort),
    ("manufacturer_string", ctypes.c_wchar_p),
    ("product_string", ctypes.c_wchar_p),
    ("usage_page", ctypes.c_ushort),
    ("usage", ctypes.c_ushort),
    ("interface_number", ctypes.c_int),
    ("next", ctypes.POINTER(HidDeviceInfo)),
    ("bus_type", ctypes.c_int),
]


def _load():
    for cand in ("/opt/homebrew/lib/libhidapi.dylib",
                 "/usr/local/lib/libhidapi.dylib",
                 ctypes.util.find_library("hidapi")):
        if cand and os.path.exists(cand):
            lib = ctypes.CDLL(cand)
            break
    else:
        raise SystemExit("libhidapi not found (brew install hidapi)")
    lib.hid_init.restype = ctypes.c_int
    lib.hid_enumerate.restype = ctypes.POINTER(HidDeviceInfo)
    lib.hid_enumerate.argtypes = [ctypes.c_ushort, ctypes.c_ushort]
    lib.hid_free_enumeration.argtypes = [ctypes.POINTER(HidDeviceInfo)]
    lib.hid_open_path.restype = ctypes.c_void_p
    lib.hid_open_path.argtypes = [ctypes.c_char_p]
    lib.hid_write.restype = ctypes.c_int
    lib.hid_write.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.hid_read_timeout.restype = ctypes.c_int
    lib.hid_read_timeout.argtypes = [ctypes.c_void_p, ctypes.c_char_p,
                                     ctypes.c_size_t, ctypes.c_int]
    lib.hid_error.restype = ctypes.c_wchar_p
    lib.hid_error.argtypes = [ctypes.c_void_p]
    lib.hid_close.argtypes = [ctypes.c_void_p]
    lib.hid_init()
    return lib


LIB = None


def candidates():
    """Every Ledger-vendor HID interface, as dicts."""
    global LIB
    if LIB is None:
        LIB = _load()
    out = []
    head = LIB.hid_enumerate(LEDGER_VID, 0)
    node = head
    while node:
        d = node.contents
        out.append({
            "path": d.path,
            "vid": d.vendor_id, "pid": d.product_id,
            "product": d.product_string, "maker": d.manufacturer_string,
            "usage_page": d.usage_page, "usage": d.usage,
            "interface": d.interface_number,
        })
        node = d.next
    if head:
        LIB.hid_free_enumeration(head)
    return out


# --- Ledger's APDU framing: channel, tag 0x05, sequence, length on seq 0 ----

TAG = 0x05
REPORT = 64
HDR = 5


class Device:
    def __init__(self, path=None, channel=0x0101, trace=False):
        self.channel = channel
        self.trace = trace
        found = candidates()
        if not found:
            raise SystemExit("no Ledger-vendor HID device found; is the board plugged in?")
        # Prefer the vendor usage page Ledger's transport uses (0xffa0); any
        # interface will do if the device does not advertise one.
        pick = next((c for c in found if c["usage_page"] == 0xFFA0), found[0])
        self.info = pick
        self.h = LIB.hid_open_path(path or pick["path"])
        if not self.h:
            raise SystemExit(
                "could not open %s (%s).\nIf a browser tab has the device, close it; "
                "macOS hands out one HID handle at a time to some clients."
                % (pick["path"].decode(), LIB.hid_error(None) or "no reason given"))
        self.drain()

    def drain(self):
        """Throw away anything already queued.

        An abandoned exchange leaves a reply nobody read -- a confirmation
        approved after the host gave up, say. The next exchange would take
        those reports for its own answer and report a stale signature as a
        fresh one, which is the most misleading failure this tool could have.
        """
        buf = ctypes.create_string_buffer(REPORT)
        dropped = 0
        while LIB.hid_read_timeout(self.h, buf, REPORT, 20) > 0:
            dropped += 1
        if dropped:
            print("(dropped %d stale report(s) left over from an earlier exchange)"
                  % dropped)

    def close(self):
        if self.h:
            LIB.hid_close(self.h)
            self.h = None

    def frames(self, apdu):
        out, sent, i = [], 0, 0
        while True:
            p = bytearray(REPORT)
            p[0:2] = self.channel.to_bytes(2, "big")
            p[2] = TAG
            p[3:5] = i.to_bytes(2, "big")
            off = HDR
            if i == 0:
                p[5:7] = len(apdu).to_bytes(2, "big")
                off = HDR + 2
            take = min(len(apdu) - sent, REPORT - off)
            p[off:off + take] = apdu[sent:sent + take]
            out.append(bytes(p))
            sent += take
            i += 1
            if sent >= len(apdu):
                return out

    def send(self, apdu):
        """Write an APDU and return at once, without waiting for its reply."""
        if isinstance(apdu, str):
            apdu = bytes.fromhex(apdu.replace(" ", ""))
        if self.trace:
            print(">> " + apdu.hex())
        for f in self.frames(apdu):
            if LIB.hid_write(self.h, b"\x00" + f, len(f) + 1) < 0:
                raise IOError("hid_write failed: %s" % LIB.hid_error(self.h))

    def recv(self, timeout_ms=120000):
        """Reassemble one reply. Returns (sw, data); raises on timeout."""
        body, want, have, seq = None, 0, 0, 0
        buf = ctypes.create_string_buffer(REPORT)
        deadline = time.monotonic() + timeout_ms / 1000.0
        while True:
            left = int((deadline - time.monotonic()) * 1000)
            if left <= 0:
                raise TimeoutError("no reply in %d ms" % timeout_ms)
            n = LIB.hid_read_timeout(self.h, buf, REPORT, min(left, 1000))
            if n < 0:
                raise IOError("hid_read failed: %s" % LIB.hid_error(self.h))
            if n == 0:
                continue
            r = buf.raw[:n]
            if r[2] != TAG:
                raise IOError("bad tag in report " + r.hex())
            rseq = int.from_bytes(r[3:5], "big")
            if rseq != seq:
                print("  (sequence %d, expected %d)" % (rseq, seq))
            seq += 1
            if body is None:
                want = int.from_bytes(r[5:7], "big")
                body = bytearray(want)
                take = min(want, REPORT - HDR - 2)
                body[0:take] = r[HDR + 2:HDR + 2 + take]
                have = take
            else:
                take = min(want - have, REPORT - HDR)
                body[have:have + take] = r[HDR:HDR + take]
                have += take
            if have >= want:
                break
        sw = int.from_bytes(body[want - 2:want], "big")
        data = bytes(body[:want - 2])
        if self.trace:
            print("<< sw=%04x%s" % (sw, (" data(%d) " % len(data)) + data.hex() if data else ""))
        return sw, data

    def exchange(self, apdu, timeout_ms=120000):
        self.send(apdu)
        return self.recv(timeout_ms)


# --- the commands -----------------------------------------------------------

def path_bytes(path="m/44'/60'/0'/0/0"):
    parts = path.replace("m/", "", 1).split("/")
    out = bytearray([len(parts)])
    for p in parts:
        hard = p.endswith("'") or p.endswith("h")
        n = int(p.rstrip("'h")) + (0x80000000 if hard else 0)
        out += n.to_bytes(4, "big")
    return bytes(out)


def cmd_version(dev):
    sw, data = dev.exchange("b0010000")
    if sw != 0x9000:
        print("GetAppAndVersion refused: %04x" % sw)
        return
    i = 1
    def lv():
        nonlocal i
        n = data[i]; i += 1
        s = data[i:i + n].decode("ascii", "replace"); i += n
        return s
    print('app "%s" version "%s"' % (lv(), lv()), end="")
    print(" flags %s" % data[i + 1:].hex() if i < len(data) else "")


class _WitnessNeeded:
    """The device's answer to "sign this" when it wants a witness first.

    A distinct object rather than None or an exception: it is not a failure
    and not a refusal, it is a question, and a caller that cannot tell those
    apart will either give up or retry forever. See tools/witnessd.py.
    """
    def __repr__(self):
        return "<the device wants a witness for these bytes>"


WITNESS_NEEDED = _WitnessNeeded()
SW_WITNESS_NEEDED = 0x6E10


def cmd_address(dev, path="m/44'/60'/0'/0/0", display=False, quiet=False):
    p = path_bytes(path)
    sw, data = dev.exchange(bytes([0xE0, 0x02, 1 if display else 0, 0, len(p)]) + p)
    if sw != 0x9000:
        print("GetAddress refused: %04x" % sw)
        return None
    # Shape-check before trusting it. A reply left over from an abandoned
    # exchange parses as an address only by accident, and a garbled address is
    # the one output of this tool that must never be believed.
    if len(data) < 2 or data[0] != 65 or 1 + data[0] >= len(data):
        print("GetAddress reply is not an address: %d bytes, %s" % (len(data), data.hex()))
        return None
    pk_len = data[0]
    a_len = data[1 + pk_len]
    raw = data[2 + pk_len:2 + pk_len + a_len]
    if a_len != 40 or any(c not in b"0123456789abcdefABCDEF" for c in raw):
        print("GetAddress reply is not an address: %d bytes, %s" % (len(data), data.hex()))
        return None
    addr = "0x" + raw.decode("ascii")
    if not quiet:
        print("%s -> %s  (pubkey %d bytes)" % (path, addr, pk_len))
    return addr


def cmd_dmk_open(dev):
    for name, apdu in (("GetAppAndVersion", "b0010000"),
                       ("GetOsVersion", "e0010000"),
                       ("GetChallenge", "e0200000"),
                       ("GetAppConfiguration", "e0060000")):
        try:
            sw, data = dev.exchange(apdu, timeout_ms=3000)
            print("%-20s %s -> sw=%04x%s" % (name, apdu, sw,
                  "  " + data.hex() if data else ""))
        except Exception as exc:                                   # noqa: BLE001
            print("%-20s %s -> %s" % (name, apdu, exc))


def cmd_heartbeat(dev, n=10, gap=1.0):
    """What the host does once a second, timed. A miss is why a session dies."""
    worst = 0.0
    for i in range(n):
        t0 = time.monotonic()
        try:
            sw, _ = dev.exchange("b0010000", timeout_ms=2000)
            ms = (time.monotonic() - t0) * 1000
            worst = max(worst, ms)
            print("heartbeat %2d/%d: sw=%04x in %6.1f ms" % (i + 1, n, sw, ms))
        except Exception as exc:                                   # noqa: BLE001
            ms = (time.monotonic() - t0) * 1000
            print("heartbeat %2d/%d: %s after %.0f ms   <-- the host gives up at 800" %
                  (i + 1, n, exc, ms))
        time.sleep(gap)
    print("worst %.1f ms (the host's pinger times out at 800)" % worst)


def push_witness(dev, bundle):
    """Send a witness bundle with E0 F0, 255 bytes at a time.

    The opening chunk carries a 4-byte big-endian total so the device can
    refuse a bundle that stops short rather than verify a prefix of one. The
    device accepts these bytes without believing any of them -- the proofs are
    checked later, all at once, against the block's state root.
    """
    body = len(bundle).to_bytes(4, "big") + bundle
    offs = list(range(0, len(body), 255))
    print("witness: %d bytes in %d chunks" % (len(bundle), len(offs)))
    t0 = time.monotonic()
    for i, off in enumerate(offs):
        chunk = body[off:off + 255]
        p1 = 0x00 if off == 0 else 0x80
        try:
            sw, _ = dev.exchange(bytes([0xE0, 0xF0, p1, 0x00, len(chunk)]) + chunk,
                                 timeout_ms=5000)
        except TimeoutError:
            # WHICH chunk stopped answering is the whole diagnosis. Dying on
            # the first says the command is not reaching the hook at all;
            # dying partway says the device got that far and then stopped,
            # and the byte count says how much it had taken.
            print("  chunk %d/%d (p1=%02x, %d bytes) NO REPLY" %
                  (i + 1, len(offs), p1, len(chunk)))
            print("  the device had accepted %d of %d bytes before it went quiet"
                  % (off, len(body)))
            return False
        if sw != 0x9000:
            print("  chunk %d/%d refused: %04x" % (i + 1, len(offs), sw))
            return False
    print("  accepted in %.0f ms" % ((time.monotonic() - t0) * 1000))
    return True


def cmd_simulate(dev, wit_path, tx_hex=None, path="m/44'/60'/0'/0/0"):
    """Push a bundle, then ask the device to sign the transaction inside it.

    With no transaction given, the one the bundle carries is used -- which is
    the interesting case, because the device compares the two byte for byte
    and refuses if they differ. Passing a DIFFERENT transaction is the test
    that that check works.
    """
    bundle = open(wit_path, "rb").read()
    if not push_witness(dev, bundle):
        return 1
    if tx_hex is None:
        tx = bundle_tx(bundle)
        if tx is None:
            print("the bundle carries no candidate transaction; pass one")
            return 1
        print("using the bundle's own candidate transaction, %d bytes" % len(tx))
        tx_hex = tx.hex()
    rc = cmd_sign(dev, tx_hex, path)
    # The signature is only half the answer. Ask the device what it decided,
    # because that is what the user was shown and a signature says nothing
    # about it.
    print("--- what the device decided:")
    cmd_verdict(dev)
    return rc


SIM_STATUS = {
    0: "ok",
    1: "the witness bundle is malformed",
    2: "a proof in the witness did not check out",
    3: "the witness is for a different transaction",
    4: "this transaction could not be read",
    5: "the witness does not cover the recipient",
    6: "this transaction needs more room than the device has",
    7: "the engine stopped on something it cannot model",
    8: "the sender cannot afford this transaction",
    9: "the device's own result layout did not check out",
    0xff: "nothing has been simulated",
}

CHANGE_WIRE = 1 + 20 + 32 + 32 + 32 + 1 + 20 + 20 + 1


def _dec18(n, dp=18):
    """An integer number of wei as a decimal string. Plain Python integers, so
    this shares no arithmetic with the device."""
    whole, frac = divmod(n, 10 ** dp)
    f = ("%0*d" % (dp, frac)).rstrip("0")
    return "%d.%s" % (whole, f) if f else str(whole)


def show_changes(data):
    """Print what the device said moved.

    Each entry is a difference between a PROOF and an EXECUTION: `before` is
    the value the witness proved against the block's state root, `after` is
    what the engine left. Printing them side by side is what makes the claim
    checkable against the chain -- `before` must equal what eth_getStorageAt
    or eth_getBalance says at that block.
    """
    if len(data) < 78:
        print("  (no change section in this verdict)")
        return
    n, dropped = data[76], data[77]
    print("  changes   %d%s" % (n, " (+%d not kept)" % dropped if dropped else ""))
    for i in range(n):
        at = 78 + i * CHANGE_WIRE
        if at + CHANGE_WIRE > len(data):
            print("    (truncated after %d)" % i)
            return
        kind = data[at]
        acct = data[at + 1:at + 21].hex()
        key = int.from_bytes(data[at + 21:at + 53], "big")
        before = int.from_bytes(data[at + 53:at + 85], "big")
        after = int.from_bytes(data[at + 85:at + 117], "big")
        d = after - before
        attr = data[at + 117]
        who = data[at + 118:at + 138].hex()
        who2 = data[at + 138:at + 158].hex()
        slot_index = data[at + 158]
        if kind == 0:
            print("    0x%s  ETH %s%s" % (acct, "+" if d >= 0 else "-", _dec18(abs(d))))
            print("        %s -> %s wei" % (before, after))
        elif attr == 1:
            print("    0x%s  balanceOf[0x%s] (mapping at slot %d)"
                  % (acct, who, slot_index))
            print("        %d -> %d  (%s%d units)" % (before, after, "+" if d >= 0 else "-", abs(d)))
        elif attr == 2:
            print("    0x%s  allowance[0x%s][0x%s] (slot %d)"
                  % (acct, who, who2, slot_index))
            print("        %d -> %d  (%s%d units)" % (before, after, "+" if d >= 0 else "-", abs(d)))
        else:
            print("    0x%s  slot 0x%064x" % (acct, key))
            print("        0x%064x -> 0x%064x" % (before, after))


def cmd_link(dev):
    """How much of a witness the device's serial reader has actually seen.

    The measurement this channel was missing. "The daemon wrote 38866 bytes
    and the device reported none" has several very different explanations --
    nothing arrived, one packet arrived, all of it arrived but never made a
    frame -- and until this existed they were told apart by inference from
    the host's side, or from a UART log that is silent whenever the app was
    started from the boot console.
    """
    sw, data = dev.exchange(bytes([0xE0, 0xF0, 0x70, 0x00, 0x00]))
    if sw in (0x6D00, 0x6E00):
        print("this build does not answer the link query (so: older than "
              "the one that added it)")
        return None
    if sw == 0x6985:
        print("the device is holding a confirmation; press a button first")
        return None
    if sw != 0x9000 or len(data) < 16:
        print("link query refused: %04x" % sw)
        return None
    total, buffered, assembled, want = (
        int.from_bytes(data[i:i + 4], "big") for i in (0, 4, 8, 12))
    print("serial in     %d bytes" % total)
    print("buffered      %d (not yet a whole frame)" % buffered)
    print("assembled     %d of %d" % (assembled, want))
    if len(data) >= 28:
        FIELDS = ["sizeof(SimResult)", "offsetof(changes)", "offsetof(n_changes)",
                  "offsetof(changes_dropped)", "sizeof(SimChange)",
                  "offsetof(SimChange.before)", "offsetof(SimChange.attr)"]
        seen, bad = data[16], data[17]
        c_val = int.from_bytes(data[20:24], "big")
        r_val = int.from_bytes(data[24:28], "big")
        if not seen:
            print("layout        never checked")
        elif bad == 0:
            print("layout        ok (the device can simulate)")
        else:
            name = FIELDS[bad - 1] if bad - 1 < len(FIELDS) else "field %d" % bad
            print("layout        MISMATCH in %s: C says %d, Rust says %d"
                  % (name, c_val, r_val))
            print("              every confirmation will refuse to simulate "
                  "until these agree")
    return total, buffered, assembled, want


def cmd_build(dev):
    """Which image is on the board.

    Asked over HID because the log is not always readable, and twice in this
    project's history a long diagnosis turned out to have been about a
    different build than the one running.
    """
    sw, data = dev.exchange(bytes([0xE0, 0xF0, 0x60, 0x00, 0x00]))
    if sw == 0x6D00 or sw == 0x6E00:
        print("this build does not answer the build query (so: older than "
              "the one that added it)")
        return None
    if sw != 0x9000:
        print("build query refused: %04x" % sw)
        return None
    try:
        marker = data.decode("ascii")
    except Exception:
        print("build marker is not ASCII: %s" % data.hex())
        return None
    print("build %s" % marker)
    return marker


def cmd_verdict(dev):
    """Ask the device what its LAST simulation decided.

    This is the answer that otherwise only exists on the device's screen. It
    is reported, not recomputed: the device has already acted on it, so these
    bytes cannot change what the user was shown. Layout is documented beside
    `encode_verdict` in app/src/sim.rs.
    """
    # Paged, 48 bytes at a time: the device drops reports beyond about five in
    # a single reply, so a verdict carrying eight changes cannot come back in
    # one. An empty page ends it, which means this side never has to be told a
    # length it would then have to trust.
    data = bytearray()
    for page in range(64):
        sw, part = dev.exchange(bytes([0xE0, 0xF0, 0x40, page, 0x00]))
        if sw != 0x9000:
            print("the device refused page %d: sw=%04x" % (page, sw))
            return 1
        if not part:
            break
        data += part
    data = bytes(data)
    if len(data) < 76:
        print("short verdict: %d bytes" % len(data))
        return 1
    be = lambda o: int.from_bytes(data[o:o + 8], "big")
    st = data[0]
    print("device says: %s" % SIM_STATUS.get(st, "status %d" % st))
    if st == 0xff:
        return 0
    if st != 0:
        return 1
    print("  %s" % ("REVERTED" if data[1] else "success"))
    print("  gas used  %d" % be(2))
    print("  SLOAD %d  SSTORE %d  LOG %d  calls %d (max depth %d)"
          % (be(10), be(18), be(26), be(34), data[42]))
    n = data[43]
    print("  returned  0x%s" % data[44:44 + n].hex() if n else "  returned nothing")
    show_changes(data)
    return 0


def bundle_tx(bundle):
    """Pull the candidate transaction out of a bundle.

    Mirrors WitHeaderBlock in app/host/witness.h, whose offsets are commented
    there byte by byte. Kept here rather than shelling out so this tool stays
    usable when the C does not build. off_tx is BLOB-relative, not
    file-relative -- reading it as a file offset silently yields the wrong
    bytes rather than an error.
    """
    if len(bundle) < 88 or bundle[:4] != b"EWB1":
        return None
    u32 = lambda o: int.from_bytes(bundle[o:o + 4], "little")
    off_blob, off_tx, tx_len = u32(64), u32(72), u32(76)
    if tx_len == 0:
        return None
    start = off_blob + off_tx
    if start + tx_len > len(bundle):
        return None
    return bundle[start:start + tx_len]


def cmd_sign(dev, tx_hex, path="m/44'/60'/0'/0/0", store=False,
             allow_witness_request=False):
    tx = bytes.fromhex(tx_hex.replace("0x", "", 1).replace(" ", ""))
    body = path_bytes(path) + tx
    p2 = 0x01 if store else 0x00
    print("signing %d bytes in %d chunk(s), p2=0x%02x -- approve on the device"
          % (len(tx), (len(body) + 254) // 255, p2))
    sw = data = None
    offs = list(range(0, len(body), 255))
    for i, off in enumerate(offs):
        chunk = body[off:off + 255]
        p1 = 0x00 if off == 0 else 0x80
        # Only the LAST chunk can reach a confirmation screen, so only it gets
        # the long deadline. A non-final chunk that does not answer in a couple
        # of seconds is the device wedged, not a person deciding -- and telling
        # those apart is most of what this command is for.
        last = (i == len(offs) - 1) and not store
        t0 = time.monotonic()
        try:
            sw, data = dev.exchange(bytes([0xE0, 0x04, p1, p2, len(chunk)]) + chunk,
                                    timeout_ms=120000 if last else 3000)
        except TimeoutError as exc:
            print("chunk %d/%d (p1=%02x, %d bytes): %s after %.0f ms"
                  % (i + 1, len(offs), p1, len(chunk), exc,
                     (time.monotonic() - t0) * 1000))
            if last:
                print("  the last chunk is the one that waits for a person;"
                      " if nobody pressed, that is all this says.")
            else:
                print("  a NON-FINAL chunk went unanswered: the device"
                      " stopped talking mid-APDU.")
            return None
        print("chunk %d/%d (p1=%02x, %d bytes) -> sw=%04x%s in %.0f ms"
              % (i + 1, len(offs), p1, len(chunk), sw,
                 " data(%d)" % len(data) if data else "",
                 (time.monotonic() - t0) * 1000))
        if sw == SW_WITNESS_NEEDED and allow_witness_request:
            # Not a refusal: the device is asking for a witness for exactly
            # these bytes and keeping the transaction while it waits. Nothing
            # has been shown and nothing signed.
            return WITNESS_NEEDED
        if sw != 0x9000:
            print("refused at offset %d" % off)
            return None
    if store:
        sw, data = dev.exchange(bytes([0xE0, 0x04, 0x00, 0x02, 0x00]))
        if sw != 0x9000:
            print("start refused: sw=%04x" % sw)
            return None
    if len(data) < 65:
        print("reply has no signature: sw=%04x data=%s" % (sw, data.hex()))
        return None
    return {"tx": tx, "recid": data[0], "r": data[1:33], "s": data[33:65],
            "path": path}


def dump(sig):
    """The signature in checksig.py's input format."""
    lines = []
    def block(label, b):
        lines.append("INFO: ledger: %s (%d bytes)" % (label, len(b)))
        for i in range(0, len(b), 32):
            lines.append("INFO: ledger: %s[%04d] %s" % (label, i, b[i:i + 32].hex()))
    block("tx", sig["tx"])
    lines.append("INFO: ledger: path %s" % sig["path"])
    lines.append("INFO: ledger: signed (recid %d)" % sig["recid"])
    block("sig-r", sig["r"])
    block("sig-s", sig["s"])
    return "\n".join(lines)


# A 0.001 ETH transfer to 0x3535..3535 on Sepolia. Nothing broadcasts it; it is
# something to sign, chosen so the bytes are short enough to read by eye.
PROBE_TX = ("02f283aa36a7028459682f008506fc23ac00825208943535353535353535"
            "35353535353535353535353587038d7ea4c6800080c0")


def cmd_check(dev, tx_hex=PROBE_TX, path="m/44'/60'/0'/0/0", store=False):
    """Derive, sign, recover. Does the key that signs match the key advertised?"""
    print("device: %s %s (vid %04x pid %04x, usage page %04x)"
          % (dev.info["maker"], dev.info["product"], dev.info["vid"],
             dev.info["pid"], dev.info["usage_page"]))
    cmd_version(dev)
    addr = cmd_address(dev, path)
    if not addr:
        return 2
    sig = cmd_sign(dev, tx_hex, path, store)
    if not sig:
        return 2

    digest = keccak256(sig["tx"])
    pt = checksig.recover(digest, int.from_bytes(sig["r"], "big"),
                          int.from_bytes(sig["s"], "big"), sig["recid"])
    print()
    print("hash   %s" % digest.hex())
    print("r      %s" % sig["r"].hex())
    print("s      %s  %s" % (sig["s"].hex(),
          "low-s" if int.from_bytes(sig["s"], "big") * 2 <= checksig.N else "HIGH-S"))
    print("recid  %d" % sig["recid"])
    if pt is None:
        print("\nVERDICT: the signature does not recover to any public key.")
        return 1
    rec = "0x" + checksig.address_of(pt).hex()
    print("signer %s" % rec)
    if rec.lower() == addr.lower():
        print("\nVERDICT: the key that signed IS the key the device advertises.")
        print("So the signature is ours and correct, and a host that accepts it and")
        print("then refuses to broadcast is failing on its own side.")
        return 0
    print("\nVERDICT: MISMATCH. advertised %s, signed with %s." % (addr, rec))
    print("A host that recovers the sender from the signature (ethers does, in")
    print("Transaction.from) will reject this before broadcasting anything.")
    return 1


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, rest = argv[1], argv[2:]

    if cmd == "enumerate":
        found = candidates()
        if not found:
            print("no HID device with vendor id %04x" % LEDGER_VID)
            return 1
        for c in found:
            print("pid %04x  %-12s %-10s usage %04x:%04x  iface %d  %s"
                  % (c["pid"], c["maker"], c["product"], c["usage_page"],
                     c["usage"], c["interface"], c["path"].decode()))
        return 0

    dev = Device(trace=("--trace" in rest))
    rest = [a for a in rest if a != "--trace"]
    store = "--store" in rest
    rest = [a for a in rest if a != "--store"]
    try:
        if cmd == "version":
            cmd_version(dev)
        elif cmd == "address":
            cmd_address(dev, *(rest or []))
        elif cmd == "dmk-open":
            cmd_dmk_open(dev)
        elif cmd == "heartbeat":
            cmd_heartbeat(dev, int(rest[0]) if rest else 10)
        elif cmd == "raw":
            sw, data = dev.exchange(rest[0])
            print("sw=%04x%s" % (sw, "  " + data.hex() if data else ""))
        elif cmd == "sign":
            sig = cmd_sign(dev, rest[0] if rest else PROBE_TX, store=store)
            if sig:
                print(dump(sig))
        elif cmd == "check":
            return cmd_check(dev, rest[0] if rest else PROBE_TX, store=store)
        elif cmd == "witness":
            return 0 if push_witness(dev, open(rest[0], "rb").read()) else 1
        elif cmd == "verdict":
            return cmd_verdict(dev)
        elif cmd == "build":
            return 0 if cmd_build(dev) else 1
        elif cmd == "link":
            return 0 if cmd_link(dev) else 1
        elif cmd == "simulate":
            return cmd_simulate(dev, rest[0], rest[1] if len(rest) > 1 else None)
        else:
            print("unknown command %r" % cmd)
            return 2
    finally:
        dev.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

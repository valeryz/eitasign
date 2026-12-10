"""How long does each heartbeat take to be answered, while the device is busy?

The Ledger device-management-kit pings GetAppAndVersion every 1000 ms and
fails the ping after 800 ms (PINGER_TIMEOUT). What matters is therefore the
LATENCY OF EACH PING, not the spacing between answers -- a tool that pings
once a second and measures the gap between replies reports ~1000 ms even when
every ping was answered instantly, and would call a healthy device dead.

So: ping on the host's schedule, time each one from send to its own reply, and
report the worst.
"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hidtalk

PING = bytes([0xB0, 0x01, 0x00, 0x00, 0x00])

# Big enough to need three chunks and a real confirmation screen: a bare
# transfer is answered too fast to stress anything.
DEFAULT_TX = ("02f9026e83aa36a7028459682f008506fc23ac0008304e200944e1dcf7ad4e4"
              "60cfd30791ccc4f9c8a4f820ec6780b902401688f0b9")
tx = bytes.fromhex(open(sys.argv[1]).read().strip() if len(sys.argv) > 1 else DEFAULT_TX)
body = hidtalk.path_bytes() + tx
dev = hidtalk.Device()
try:
    offs = list(range(0, len(body), 255))
    for off in offs[:-1]:
        dev.send(bytes([0xE0, 0x04, 0x00 if off == 0 else 0x80, 0x00,
                        len(body[off:off + 255])]) + body[off:off + 255])
        dev.recv(5000)
    last = body[offs[-1]:]
    print("sent %d of %d chunks; the last one triggers the screen" % (len(offs) - 1, len(offs)))

    t0 = time.monotonic()
    dev.send(bytes([0xE0, 0x04, 0x80, 0x00, len(last)]) + last)

    outstanding = []          # send times of pings not yet answered
    lat = []                  # answered latencies
    worst, worst_at, timed_out = 0.0, 0.0, 0
    next_ping = time.monotonic()
    sig = None
    while time.monotonic() - t0 < 120:
        now = time.monotonic()
        if now >= next_ping:
            dev.send(PING)
            outstanding.append(now)
            next_ping = now + 1.0
        # A ping still unanswered past the host's budget is a failed ping,
        # counted once.
        while outstanding and time.monotonic() - outstanding[0] > 0.8:
            timed_out += 1
            gap = time.monotonic() - outstanding.pop(0)
            if gap > worst:
                worst, worst_at = gap, time.monotonic() - t0
        try:
            sw, data = dev.recv(100)
        except TimeoutError:
            continue
        if len(data) >= 65:
            sig = data
            print("  signature after %.1f s" % (time.monotonic() - t0))
            break
        if outstanding:
            d = time.monotonic() - outstanding.pop(0)
            lat.append(d)
            if d > worst:
                worst, worst_at = d, time.monotonic() - t0

    print("\n%d heartbeats answered, worst latency %.0f ms (at t+%.1f s)"
          % (len(lat), (max(lat) if lat else 0) * 1000, worst_at))
    print("%d heartbeat(s) went unanswered past the host's 800 ms budget" % timed_out)
    print("\nVERDICT: %s" % ("the session survives this confirmation"
                             if timed_out == 0 else
                             "the host would declare the device gone"))
    if not sig:
        print("(no signature: nobody pressed. The latencies are still the measurement.)")
finally:
    dev.close()

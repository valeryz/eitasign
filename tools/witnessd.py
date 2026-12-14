#!/usr/bin/env python3
"""witnessd — the witness server, running continuously beside the device.

Two channels, because one of them cannot reach the hosts that matter.

**Over HID** (`serve`, `sign`). USB HID is polled by the host and the Ledger
transport is strictly request/response, so there is no frame a device may send
unbidden. The callback is therefore a REFUSAL the host knows how to answer:

    host -> device   sign these bytes            (0x04)
    device -> host   SW_WITNESS_NEEDED           "not until I can examine them"
    host             builds a witness for EXACTLY those bytes
    host -> device   witness, in 64-byte chunks  (0xf0 FIRST/MORE)
    host -> device   sign these bytes            (0x04, unchanged)
    device           verifies, executes, SHOWS THE EFFECT, waits for a press
    device -> host   signature

The device only asks a host that opened with 0xf0/ANNOUNCE, so a stock Ledger
host -- MetaMask, the Safe UI -- never meets the new status and keeps the
behaviour it had: the device shows what it can prove from the bytes alone and
says on screen that nothing was simulated.

**Over serial** (`listen`). The HID paths above own the device: nothing else
can sign while they hold it, which makes them useless to MetaMask or Safe --
those hold the HID interface in a browser, and will never speak the witness
protocol on our say-so. So the device asks on a pipe no signing host uses: its
USB CDC serial.

    device -> us     "EWQ1" + the exact transaction bytes
    us               build a witness for exactly those bytes
    us -> device     "EWR1" + the bundle
    device           verifies, executes, SHOWS THE EFFECT, signs for the browser

`listen` touches no HID at all. The browser signs as usual and never learns any
of this happened; the only difference it can observe is that the device took a
couple of seconds longer and described the transaction completely.

    python3 -I tools/witnessd.py listen            # park on serial, no HID
    python3 -I tools/witnessd.py listen --from 0x…  # if HID is already held

Why a daemon rather than a flag on a one-shot tool: building a bundle takes
nine RPC round trips, and a confirmation the user is standing in front of
should not wait for them to be discovered from cold. This process keeps the
endpoint warm and the block header cached, so the answer to the device's
question is a few hundred milliseconds rather than several seconds.

    python3 -I tools/witnessd.py serve
    python3 -I tools/witnessd.py sign 02e983aa...
    python3 -I tools/witnessd.py sign 02e9... --rpc https://my-node.example

The endpoint comes from --rpc, else $ETH_RPC_URL, else a public Sepolia one.
A configured endpoint that does not answer falls back to the public one and
says so.

`serve` holds the device and listens on 127.0.0.1:8732 for transactions to
sign. `sign` is the same loop run once, for a transaction given on the command
line, and is what the demo uses.

It is NOT a trusted component. Everything it produces is checked on the
device: wit_verify walks every proof against the block's state root, and
wit_sim requires the bundle's candidate transaction to be the same bytes the
host asked to sign. A witnessd that lies produces a refusal, not a wrong
screen. That is the entire reason this may be an ordinary Python script
talking to a public RPC.
"""

import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import hidtalk  # noqa: E402  -- the transport, shared so there is one of it

SW_OK = 0x9000
SW_WITNESS_NEEDED = 0x6E10

DEFAULT_RPC = "https://ethereum-sepolia-rpc.publicnode.com"
DEFAULT_PATH = "m/44'/60'/0'/0/0"


def log(msg):
    print("[witnessd] %s" % msg, flush=True)


class Unreachable(Exception):
    """No usable RPC endpoint. Reported as one line, not as a traceback: it is
    a fact about the network, not a bug in this program, and a stack trace
    tells the reader nothing they can act on."""


class Producer:
    """The witness side. Shells out to host/make_witness.py.

    A subprocess rather than an import because make_witness.py is a program
    with its own refusals and its own argument checking, and reaching inside
    it to reuse half of it is how the two drift apart. The cost is one process
    per bundle, which is nothing beside nine RPC round trips.
    """

    def __init__(self, rpc=None, verbose=False):
        self.rpc = rpc or os.environ.get("ETH_RPC_URL") or DEFAULT_RPC
        self.verbose = verbose
        self.built = 0
        self._cache = {}

    @staticmethod
    def _block_number(url):
        """`eth_blockNumber` from `url`, or None. Never raises."""
        out = subprocess.run(
            ["curl", "-s", "--max-time", "8", url,
             "-H", "content-type: application/json",
             "--data", '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}'],
            capture_output=True, text=True)
        try:
            return int(json.loads(out.stdout)["result"], 16)
        except Exception:
            return None

    def warm(self):
        """Prove an endpoint answers before a device is waiting on one.

        A daemon that discovers its RPC is unreachable at the moment someone
        is looking at a confirmation screen has failed at the one thing it is
        for -- so the check happens here, at startup, and not on the path a
        person is waiting on.

        A configured endpoint that does not answer falls back to the public
        one, LOUDLY. Silently switching which node answers "what is the state
        of the chain" would be the wrong kind of convenience; saying so and
        carrying on is the right kind, and the producer refuses anyway if the
        endpoint turns out to be on a different chain than the bundle is for.
        """
        t0 = time.time()
        n = self._block_number(self.rpc)
        if n is None and self.rpc != DEFAULT_RPC:
            log("%s did not answer eth_blockNumber" % self.rpc)
            log("falling back to %s" % DEFAULT_RPC)
            self.rpc = DEFAULT_RPC
            t0 = time.time()
            n = self._block_number(self.rpc)
        if n is None:
            raise Unreachable(
                "no RPC endpoint answered. Tried %s.\n"
                "Give one with --rpc, or set ETH_RPC_URL." % self.rpc)
        log("rpc %s is at block %d (%.0f ms)" % (self.rpc, n, 1000 * (time.time() - t0)))
        return n

    def build(self, tx_hex, sender):
        """A bundle for EXACTLY these bytes, or None with the reason logged.

        Cached by (transaction, sender). Building one costs an RPC round trip
        per proof, about 1.4 s here, and the device is waiting the whole time
        -- so a second signature of the same transaction, which is what every
        retry and every rehearsal of a demo is, answers in milliseconds.

        Keyed on the exact bytes, so the cache can never answer a question it
        was not asked: that is the same rule the device enforces when it
        refuses to simulate a bundle whose candidate transaction is not the
        one being signed.
        """
        key = (tx_hex, sender)
        hit = self._cache.get(key)
        if hit is not None:
            return hit
        out_path = os.path.join("/tmp", "witnessd-%d.wit" % os.getpid())
        argv = [sys.executable, "-I",
                os.path.join(ROOT, "host", "make_witness.py"),
                "--rpc", self.rpc,
                "--from", sender,
                "--tx", tx_hex,
                "--out", out_path]
        if self.verbose:
            argv.append("-v")
        t0 = time.time()
        r = subprocess.run(argv, capture_output=True, text=True, cwd=os.path.join(ROOT, "host"))
        if r.returncode != 0:
            log("could not build a witness:")
            for line in (r.stderr or r.stdout).strip().splitlines()[-6:]:
                log("  " + line)
            return None
        with open(out_path, "rb") as f:
            bundle = f.read()
        os.unlink(out_path)
        self.built += 1
        log("built a %d-byte witness in %.0f ms" % (len(bundle), 1000 * (time.time() - t0)))
        self._cache[key] = bundle
        return bundle


def announce(dev):
    """Tell the device this host can serve witnesses.

    Once per connection. A device that has not heard this never asks, which is
    what keeps every stock host working unchanged.
    """
    sw, _ = dev.exchange("e0f0200000")
    if sw == SW_OK:
        log("announced: this host serves witnesses")
        return True
    if sw == 0x6D00:
        log("this device does not know the witness protocol (sw=6d00); "
            "it will sign without simulating")
        return False
    log("the device refused the announcement: sw=%04x" % sw)
    return False


def sign_with_witness(dev, producer, tx_hex, path=DEFAULT_PATH, attempts=3):
    """The loop. Returns the signature dict, or None.

    The device decides when it has enough to show someone; this side only
    answers the question it is asked. Bounded, because a host that cannot
    build a witness should fall back to signing rather than spin.
    """
    sender = hidtalk.cmd_address(dev, path, quiet=True)
    if not sender:
        log("the device would not say which address it signs as")
        return None

    for attempt in range(1, attempts + 1):
        sig = hidtalk.cmd_sign(dev, tx_hex, path, allow_witness_request=True)
        if sig is not hidtalk.WITNESS_NEEDED:
            return sig
        log("the device asked for a witness (attempt %d)" % attempt)
        bundle = producer.build(tx_hex, sender)
        if bundle is None:
            log("no witness to give it; asking it to sign anyway")
            # The device gives up on its own after WITNESS_ASK_LIMIT and shows
            # an unsimulated screen, so the next attempt goes through.
            continue
        if not hidtalk.push_witness(dev, bundle):
            log("the device would not take the witness")
            return None
    log("gave up after %d attempts" % attempts)
    return None


def serve(dev, producer, host="127.0.0.1", port=8732):
    """Hold the device and answer transactions submitted over a local socket.

    One request at a time, deliberately: there is one device, one screen and
    one person, and a queue of confirmations is not something a signing device
    should have.
    """
    import http.server

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("content-length") or 0)
            body = self.rfile.read(n)
            try:
                req = json.loads(body)
                tx_hex = req["tx"]
            except Exception as e:
                self.send_error(400, "expected {\"tx\": \"02...\"}: %s" % e)
                return
            log("asked to sign %d bytes" % (len(tx_hex) // 2))
            sig = sign_with_witness(dev, producer, tx_hex,
                                    req.get("path", DEFAULT_PATH))
            if sig is None:
                self.send_error(502, "the device did not sign")
                return
            out = json.dumps({
                "r": sig["r"].hex(), "s": sig["s"].hex(),
                "recid": sig["recid"], "path": sig["path"],
            }).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = http.server.HTTPServer((host, port), Handler)
    log("listening on http://%s:%d  (POST {\"tx\": \"02...\"})" % (host, port))
    log("the device holds the screen; approve there when it asks")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        log("stopping")



# ---------------------------------------------------------------------------
# The serial side-channel.
#
# `serve` and `sign` drive the device themselves over HID, which means they own
# it: nothing else can sign while they hold it. That is fine for a test and
# useless for MetaMask or Safe, which hold the HID interface in a browser and
# do not speak the witness protocol at all.
#
# `listen` holds no HID. It parks on the device's USB CDC serial -- a pipe no
# signing host uses -- and answers the device's own requests. The browser signs
# as usual; the device fetches its witness out of band and shows a real effect.
# That is what "the dabao calls back to the daemon" means in practice.

MAGIC_REQ = b"EWQ1"      # device -> us: here is a transaction, send a witness
MAGIC_START = b"EWS1"    # us -> device: a witness of this many bytes follows
MAGIC_CHUNK = b"EWC1"    # us -> device: one piece of it
MAGIC_ACK = b"EWA1"      # device -> us: how many bundle bytes it holds

# Bytes of bundle per chunk. A chunk plus its 8-byte header must fit whatever
# this channel can carry in one go; past that the frame arrives in pieces, the
# pieces behind the first are lost, and the transfer stalls at zero.
#
# Measured on the board rather than reasoned about, with `witnessd probe`:
#
#     frame  320   ok, 382 KB/s
#     frame  384   never completes
#     frame  488   never completes
#
# So 248 + 8 = 256, which is comfortably under the lowest size seen to fail
# and still carries a 38866-byte bundle in 122 ms. The guess this replaces was
# 480, from the device's SERIAL_MAX_PACKET_SIZE of 512 -- which is its buffer,
# not what the wire will take. Overridable with --chunk.
CHUNK = 248
MAGIC_HELLO = b"EWH1"    # us -> device: somebody is listening
MAGIC_HERE = b"EWD1"     # device -> us: the device is listening

# Twice a second. The device treats a heartbeat as stale after two seconds, so
# this tolerates three missed beats -- including those missed while we are busy
# building a bundle, which takes longer than that.
HELLO_EVERY_S = 0.5


def serial_candidates():
    """CDC ports that might be the device, newest first.

    The bootloader presents one too, and it is not the app's: there is no way
    to tell them apart from the name, so try them and let a request frame
    settle it.
    """
    import glob
    paths = sorted(glob.glob("/dev/cu.usbmodem*") + glob.glob("/dev/ttyACM*"))
    return paths


def open_serial(path):
    """Open a CDC port raw, with no pyserial.

    termios directly, because the one thing this must not do is depend on a
    package a reviewer then has to trust: a wallet tool that pulls in
    dependencies to read a pipe is a worse tool.
    """
    import termios
    fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    a = termios.tcgetattr(fd)
    a[0] = 0                       # iflag: no translation, no flow control
    a[1] = 0                       # oflag
    a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    a[3] = 0                       # lflag: raw, no echo, no canon
    a[6][termios.VMIN] = 0
    a[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, a)
    return fd


def take_request(acc):
    """One complete request frame off the front of `acc`, or None.

    Mirrors `take_frame` in app/src/witness_link.rs: resynchronise on the
    magic, so a terminal that was attached earlier costs a few discarded
    bytes rather than a wedged channel.
    """
    while True:
        if len(acc) < 8:
            return None
        if acc[:4] != MAGIC_REQ:
            nxt = acc.find(MAGIC_REQ, 1)
            if nxt < 0:
                del acc[:max(0, len(acc) - 3)]
                return None
            del acc[:nxt]
            continue
        n = int.from_bytes(acc[4:8], "big")
        if n > 256 * 1024:
            del acc[:4]
            continue
        if len(acc) < 8 + n:
            return None
        body = bytes(acc[8:8 + n])
        del acc[:8 + n]
        return body


def start_frame(total):
    """`EWS1` + length 4 + the total, as the device's take_frame reads it.

    Every frame on this wire is magic, a 4-byte big-endian LENGTH, then that
    many payload bytes. Writing the total where the length belongs is the one
    mistake this layout invites, and it costs a transfer that hangs rather
    than one that errors: the device read 38866 as the length and sat waiting
    for a frame that was never coming.
    """
    return MAGIC_START + (4).to_bytes(4, "big") + total.to_bytes(4, "big")


def chunk_frame(offset, data):
    """`EWC1` + length + the offset + the bytes.

    The offset is inside the payload, so the length covers it: a chunk of n
    bytes is a frame of n + 4.
    """
    return (MAGIC_CHUNK + (len(data) + 4).to_bytes(4, "big")
            + offset.to_bytes(4, "big") + data)


def take_ack(acc):
    """The most recent receipt in `acc`, or None, consuming up to its end.

    Only the latest matters: a receipt is a count of everything the device
    holds, not of one chunk, so an older one says strictly less.
    """
    best = None
    while True:
        at = acc.find(MAGIC_ACK)
        if at < 0 or len(acc) < at + 12:
            if best is not None:
                return best
            # Nothing usable. Keep a possible straddling magic and the tail.
            if at < 0:
                del acc[:max(0, len(acc) - 3)]
            return None
        n = int.from_bytes(acc[at + 4:at + 8], "big")
        if n != 4:
            del acc[:at + 4]
            continue
        best = int.from_bytes(acc[at + 8:at + 12], "big")
        del acc[:at + 12]


def send_bundle(fd, bundle, chunk=None, timeout=2.0, log=None):
    """Send a witness one acknowledged chunk at a time.

    Chunking is not pacing, and pacing is not enough. This channel loses data
    whenever two writes are in flight, and the loss is in the USB service, not
    in the timing. Its interrupt handler does:

        if let Ok(count) = serial.read(&mut usb.serial_rx) {
            xous::try_send_message(usb.conn, scalar(IrqSerialRx, count)).ok();
        }

    `usb.serial_rx` is ONE buffer shared with the main loop, which copies
    `cu.serial_rx[..valid_bytes]` out when it gets that message. Nothing
    synchronises the two: a second packet arriving before the main loop has
    copied the first overwrites it, and the notification itself is dropped
    outright when the server's queue is full. A burst does not arrive slowly;
    most of it does not arrive at all. That is why an 8-byte heartbeat every
    500 ms always worked while a 38 KB bundle vanished entirely, and why
    writing it in 512-byte pieces 4 ms apart changed nothing -- each piece is
    still eight packets back to back.

    So: announce the length, then send one chunk and wait for the device to
    say how much it holds before sending the next. The device sends that
    receipt after `serial_wait_binary` has returned, which is after the main
    loop has copied the bytes out of the shared buffer -- so the receipt does
    not merely pace this sender, it proves the hazard has passed.

    The chunk may be up to a packet, and `SERIAL_MAX_PACKET_SIZE` on this
    board is 512, not 64: a 38 KB bundle is about 80 round trips.

    Because the receipt is a count and not an index, a chunk that goes missing
    costs one retransmission from exactly where the device got to, and neither
    side has to keep a window.

    Returns the seconds taken. Raises if the device stops acknowledging.
    """
    # Resolved here, not in the signature: a default is bound when the
    # function is DEFINED, so `chunk=CHUNK` froze the value --chunk was meant
    # to change, and a sweep over five chunk sizes silently measured one.
    chunk = CHUNK if chunk is None else chunk
    began = time.time()
    acc = bytearray()

    def write(frame):
        sent = 0
        stalled = 0.0
        while sent < len(frame):
            try:
                sent += os.write(fd, frame[sent:])
            except BlockingIOError:
                time.sleep(0.002)
                stalled += 0.002
                if stalled > 5.0:
                    raise RuntimeError("the serial port stopped accepting")

    def wait_for_ack(deadline):
        """The device's byte count, or None if it went quiet."""
        while time.time() < deadline:
            try:
                data = os.read(fd, 4096)
            except (BlockingIOError, OSError):
                data = b""
            if not data:
                time.sleep(0.0005)
                continue
            acc.extend(data)
            have = take_ack(acc)
            if have is not None:
                return have
        return None

    write(start_frame(len(bundle)))
    have = wait_for_ack(time.time() + timeout)
    if have is None:
        raise RuntimeError("the device did not acknowledge the announcement")

    retries = 0
    while have < len(bundle):
        piece = bundle[have:have + chunk]
        # The offset goes in the frame: a receipt that is lost makes this
        # resend a chunk the device already has, and without the offset the
        # device would append it twice and assemble a bundle that is quietly
        # wrong. A transfer that fails is much better than that.
        write(chunk_frame(have, piece))
        got = wait_for_ack(time.time() + timeout)
        if got is None or got <= have:
            # Either the chunk or its receipt was lost. Resend from where the
            # device says it is, which is the only number either side trusts.
            retries += 1
            if retries > 40:
                raise RuntimeError(
                    "the device stopped at %d of %d bytes" % (have, len(bundle)))
            # A device that answers 0 to a chunk never saw the announcement
            # and is waiting for one; resending chunks at it forever would
            # just burn the retry budget.
            if retries % 8 == 0:
                write(start_frame(len(bundle)))
                got = wait_for_ack(time.time() + timeout)
            if got is not None:
                have = got
            continue
        have = got

    took = time.time() - began
    if log:
        log("the device has all %d bytes: %d chunks in %d ms (%.0f KB/s)%s"
            % (len(bundle), (len(bundle) + chunk - 1) // chunk, took * 1000,
               len(bundle) / 1024.0 / max(took, 1e-6),
               "" if not retries else ", %d resent" % retries))
    return took


def listen(producer, sender, path=None):
    """Answer the device's witness requests over serial, forever.

    Heartbeats while it waits. Three reasons, in order of what each cost to
    learn:

    * The device cannot otherwise tell "no daemon" from "a slow daemon", so
      without this every signature pays the full timeout before giving up --
      and a daemon started after the app is never found at all.
    * The traffic keeps the pipe busy, and the USB service hands a parked
      listener what has queued only when the NEXT interrupt arrives.
    * It makes a dead channel visible. The first time this was tried nothing
      happened and there was no way to tell which half was silent. Now each
      side says so, unprompted, before any transaction is involved.
    """
    paths = [path] if path else serial_candidates()
    if not paths:
        print("[witnessd] no CDC serial port found; is the device plugged in?")
        return 1
    fds = []
    for pth in paths:
        try:
            fds.append((pth, open_serial(pth)))
            log("listening on %s" % pth)
        except OSError as e:
            log("cannot open %s: %s" % (pth, e))
    if not fds:
        return 1
    import datetime
    mt = datetime.datetime.fromtimestamp(os.path.getmtime(__file__))
    log("running %s, last modified %s" % (os.path.basename(__file__),
                                          mt.strftime("%H:%M:%S")))
    log("waiting for the device to ask. The browser can hold the HID interface;")
    log("this side never touches it.")
    accs = {pth: bytearray() for pth, _ in fds}
    hello = MAGIC_HELLO + (0).to_bytes(4, "big")
    last_hello = 0.0
    seen_device = set()
    try:
        while True:
            now = time.time()
            if now - last_hello >= HELLO_EVERY_S:
                last_hello = now
                for _, fd in fds:
                    try:
                        os.write(fd, hello)
                    except (BlockingIOError, OSError):
                        pass
            quiet = True
            for pth, fd in fds:
                try:
                    data = os.read(fd, 4096)
                except (BlockingIOError, OSError):
                    data = b""
                if not data:
                    continue
                quiet = False
                accs[pth].extend(data)
                if MAGIC_HERE in accs[pth] and pth not in seen_device:
                    seen_device.add(pth)
                    log("%s: the device answered -- both directions work" % pth)
                # The device's answers are left in the buffer on purpose.
                # take_request discards everything before a request magic, so
                # they cost a few bytes and nothing else -- whereas trimming
                # to the last answer, which an earlier version of this did,
                # would throw away a REQUEST that arrived just before one.

                while True:
                    tx = take_request(accs[pth])
                    if tx is None:
                        break
                    log("%s: asked for a witness for %d bytes" % (pth, len(tx)))
                    try:
                        bundle = producer.build(tx.hex(), sender)
                    except Exception as e:
                        log("could not build one: %s" % e)
                        continue
                    log("sending %d bytes" % len(bundle))
                    try:
                        send_bundle(fd, bundle, log=log)
                    except RuntimeError as e:
                        log("the write did not finish: %s" % e)
            if quiet:
                time.sleep(0.01)
    except KeyboardInterrupt:
        log("stopping")
    finally:
        for _, fd in fds:
            os.close(fd)
    return 0


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd = argv[1]
    rest = argv[2:]
    verbose = "-v" in rest
    rest = [a for a in rest if a != "-v"]

    rpc = None
    if "--rpc" in rest:
        i = rest.index("--rpc")
        if i + 1 >= len(rest):
            print("--rpc needs a URL")
            return 2
        rpc = rest[i + 1]
        del rest[i:i + 2]

    global CHUNK
    if "--chunk" in rest:
        i = rest.index("--chunk")
        if i + 1 >= len(rest):
            print("--chunk needs a size in bytes")
            return 2
        CHUNK = int(rest[i + 1])
        del rest[i:i + 2]

    producer = Producer(rpc=rpc, verbose=verbose)
    try:
        producer.warm()
    except Unreachable as e:
        print("[witnessd] %s" % e)
        return 1

    # Measure the channel on its own: send a synthetic bundle and report what
    # got through, with no signature, no button press and no HID.
    #
    # The device's reader assembles it and hands it to a channel nobody is
    # reading, which costs one buffer until the next request drains it. That
    # is a small price for being able to answer "what is this pipe's real
    # ceiling" in one command instead of a flash cycle and a press.
    if cmd == "probe":
        size = 38866
        if rest and rest[0].isdigit():
            size = int(rest[0])
        cands = serial_candidates()
        path = cands[0] if cands else None
        if path is None:
            print("[witnessd] no CDC port; is the board plugged in?")
            return 1
        fd = open_serial(path)
        try:
            # Recognisable bytes, so a device that assembles the wrong ones
            # says so. Not random: a repeat run should be comparable.
            bundle = bytes((i * 7 + 11) & 0xff for i in range(size))
            print("[witnessd] probing %s: %d bytes in %d-byte chunks"
                  % (path, size, CHUNK))
            try:
                took = send_bundle(fd, bundle, log=lambda m: print("[witnessd] " + m))
                print("[witnessd] %.0f bytes/s" % (size / max(took, 1e-6)))
                return 0
            except RuntimeError as e:
                print("[witnessd] %s" % e)
                return 1
        finally:
            os.close(fd)

    # `listen` holds no HID: that is the whole point of it.
    if cmd == "listen":
        sender = None
        if "--from" in rest:
            i = rest.index("--from")
            if i + 1 >= len(rest):
                print("--from needs an address")
                return 2
            sender = rest[i + 1]
            del rest[i:i + 2]
        prewarm = []
        while "--prewarm" in rest:
            i = rest.index("--prewarm")
            if i + 1 >= len(rest):
                print("--prewarm needs a transaction in hex")
                return 2
            prewarm.append(rest[i + 1].lower().removeprefix("0x"))
            del rest[i:i + 2]
        if sender is None:
            # Ask the device, then LET GO of the HID interface before parking
            # on serial: holding it is the thing `listen` exists not to do.
            try:
                d = hidtalk.Device()
                try:
                    sender = hidtalk.cmd_address(d, DEFAULT_PATH, quiet=True)
                finally:
                    d.close()
                log("signing as %s (asked the device, then released HID)" % sender)
            except Exception as e:
                print("[witnessd] could not ask the device for its address (%s)." % e)
                print("           If a browser already holds it, pass --from 0x...")
                return 2
        path = rest[0] if rest else None
        # Build ahead of being asked. A cold build is about 1.4 s of RPC with
        # the device waiting through all of it; a rehearsal should not pay
        # that every take.
        for tx in prewarm:
            log("pre-building a witness for %s..." % (tx[:16] + "..."))
            if producer.build(tx, sender) is None:
                log("  could not; it will be built when asked")
        return listen(producer, sender, path)

    dev = hidtalk.Device()
    try:
        announce(dev)
        if cmd == "serve":
            serve(dev, producer)
            return 0
        if cmd == "sign":
            if not rest:
                print("usage: witnessd.py sign <tx-hex>")
                return 2
            sig = sign_with_witness(dev, producer, rest[0])
            if sig is None:
                return 1
            print(hidtalk.dump(sig))
            print("--- what the device decided:")
            hidtalk.cmd_verdict(dev)
            return 0
        print("unknown command %r" % cmd)
        return 2
    finally:
        dev.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv))

#!/usr/bin/env python3
"""witnessd — the witness server, running continuously beside the device.

The device cannot call anything. USB HID is polled by the host and the Ledger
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
        """A bundle for EXACTLY these bytes, or None with the reason logged."""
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

    producer = Producer(rpc=rpc, verbose=verbose)
    try:
        producer.warm()
    except Unreachable as e:
        print("[witnessd] %s" % e)
        return 1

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

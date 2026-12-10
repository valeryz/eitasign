"""JSON-RPC over HTTP with the standard library only.

Two things here are deliberate rather than incidental:

* **TLS verification is never disabled.** The node is not trusted for state —
  every value it returns is proved against a state root the user checks — but it
  IS trusted for the anchor it reports as `latest`, and a stripped connection
  would let anyone choose which block we anchor to. Some Python builds on macOS
  ship without a CA bundle, so we fall back to the OS one at a known path
  instead of to an unverified context.
* **No identifying headers.** The request carries a generic client name; the
  `from` address is already visible in the call parameters, and there is no
  reason to add anything else about whoever is running this.
"""

import json
import os
import ssl
import time
import urllib.error
import urllib.request

DEFAULT_URL = "https://ethereum-sepolia-rpc.publicnode.com"
SEPOLIA_CHAIN_ID = 11155111

_OS_CA_BUNDLE = "/etc/ssl/cert.pem"


class RpcError(Exception):
    """The node answered, and the answer was an error (or unusable)."""


def _context():
    ctx = ssl.create_default_context()
    # A python.org framework build with no certificates installed verifies
    # nothing and fails every handshake; the system bundle is the right CAs,
    # not a reason to turn verification off.
    if ctx.cert_store_stats().get("x509_ca", 0) == 0 and os.path.exists(_OS_CA_BUNDLE):
        ctx.load_verify_locations(cafile=_OS_CA_BUNDLE)
    return ctx


class Rpc:
    # 20 s is long enough for an eth_getProof with many slots and short enough
    # that an endpoint which is not there is reported rather than waited on.
    def __init__(self, url=None, timeout=20, retries=3, verbose=False):
        self.url = url or os.environ.get("ETH_RPC_URL") or DEFAULT_URL
        self.timeout = timeout
        self.retries = retries
        self.verbose = verbose
        self._ctx = _context() if self.url.startswith("https:") else None
        self._id = 0
        self.calls = 0

    def call(self, method, params):
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id,
                           "method": method, "params": params}).encode()
        req = urllib.request.Request(
            self.url, data=body,
            headers={"content-type": "application/json",
                     "accept": "application/json",
                     "user-agent": "eita-witness-producer/1"})
        payload = None
        for attempt in range(self.retries):
            last_error = None
            try:
                with urllib.request.urlopen(req, timeout=self.timeout,
                                            context=self._ctx) as r:
                    payload = json.loads(r.read())
            except (urllib.error.URLError, OSError, ValueError) as e:
                # A public endpoint rate-limits; a transport error is worth a
                # retry before we declare the bundle unbuildable.
                last_error = "transport failure: %s" % e
            else:
                if "error" not in payload:
                    break
                last_error = "node returned error %s" % (payload["error"],)
                if not _transient(payload["error"]):
                    break
            if attempt + 1 == self.retries:
                raise RpcError("%s%s: %s (after %d tries)"
                               % (method, _short(params), last_error,
                                  self.retries))
            time.sleep(0.6 * (attempt + 1))
        self.calls += 1
        if "error" in payload:
            raise RpcError("%s%s: node returned error %s"
                           % (method, _short(params), payload["error"]))
        if "result" not in payload:
            raise RpcError("%s: node returned no result" % method)
        if self.verbose:
            print("  rpc %s%s -> ok" % (method, _short(params)))
        return payload["result"]


# A public endpoint is usually a load balancer over several nodes, and a block
# the head reports can be absent from whichever backend answers the next call.
# That reads as an error about the chain and is really an error about the
# cluster, so it is retried; anything else is reported as the node said it,
# because a producer that retries a real refusal just takes longer to refuse.
_TRANSIENT = ("block not found", "header not found", "missing trie node",
              "unknown block", "cannot query unfinalized data",
              "request failed or timed out", "temporarily unavailable",
              "too many requests", "rate limit", "capacity")


def _transient(error):
    msg = str(error.get("message", "") if isinstance(error, dict) else error).lower()
    return any(p in msg for p in _TRANSIENT)


def _short(params):
    s = json.dumps(params)
    return s if len(s) <= 120 else s[:117] + "..."


# ---- hex helpers; every one of these REFUSES rather than coercing ----------
#
# A silent 0 from a malformed quantity would end up in a bundle as a real
# nonce or balance, so each of these raises instead.

def hex_int(s, what="quantity"):
    if not isinstance(s, str) or not s.startswith("0x") or len(s) < 3:
        raise RpcError("%s is not a hex quantity: %r" % (what, s))
    return int(s, 16)


def hex_bytes(s, what="data", size=None):
    if not isinstance(s, str) or not s.startswith("0x"):
        raise RpcError("%s is not hex data: %r" % (what, s))
    body = s[2:]
    if len(body) % 2:
        raise RpcError("%s has an odd number of hex digits" % what)
    b = bytes.fromhex(body)
    if size is not None and len(b) != size:
        raise RpcError("%s is %d bytes, expected %d" % (what, len(b), size))
    return b


def hex_word(s, what="word"):
    """A 32-byte value, tolerating the short form nodes use for quantities.

    `eth_getProof` returns storage values as QUANTITIES ("0x12", "0x0"), not as
    padded words, so a strict 32-byte parse would reject real responses.
    """
    v = hex_int(s, what)
    try:
        return v.to_bytes(32, "big")
    except OverflowError:
        raise RpcError("%s does not fit in 256 bits: %r" % (what, s)) from None


def hex_addr(s, what="address"):
    b = hex_bytes(s, what, size=20)
    return b

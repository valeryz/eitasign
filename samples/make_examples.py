#!/usr/bin/env python3
"""Build the example witness bundles, against real contracts on Sepolia.

Each example is a transaction the device's own key can actually send, so the
screen it produces is the screen a user would get -- not a mock. Several are
chosen BECAUSE they succeed for an account holding nothing: approve and
setApprovalForAll write a slot whatever your balance is, and WETH's deposit
turns ether into a token balance. An example that needed a funded account
would be an example nobody else could reproduce.

One of them reverts on purpose. A device that only ever shows successful
transactions has not been shown to be useful: telling you that a transaction
will fail BEFORE you pay for it is most of the value, and it is the case a
blind signer cannot give you at all.

    python3 -I samples/make_examples.py            # all of them
    python3 -I samples/make_examples.py weth       # just one
    python3 -I samples/make_examples.py --recipes  # the cast commands, checked
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RPC = os.environ.get("EXAMPLES_RPC") or "https://ethereum-sepolia-rpc.publicnode.com"

ME = "0x401df6a92be71fd51e3246774bf6d113cc808921"

# Sepolia, verified present by eth_getCode before this file was written.
WETH = "0xfFf9976782d46CC05630D1f6eBAb18b2324d6B14"
USDC = "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"
SAFE = "0xabE58ac25a6eb95e30cbBBD4c650ae974A1a8a91"
SOMEONE = "0xc4c5a64b8dcd62360aa5a44ab411793f175cc815"
# A real ERC-721: supportsInterface(0x80ac58cd) returns 1 and name() reads
# "Uniswap V3 Positions NFT-V1". Chosen because setApprovalForAll succeeds on
# it whether or not this account holds a position, so the example reproduces
# for anyone.
NFT = "0x1238536071E1c677A632429e3655c799b22cDA52"


def word(x):
    """A 32-byte ABI word from an int or a 0x-address."""
    if isinstance(x, str):
        x = int(x, 16)
    return "%064x" % x


# A transaction that REVERTS has no honest gas estimate: eth_createAccessList
# reports the gas the failure used, and make_witness refuses rather than quietly
# building a bundle around it. So the failing examples say what gas they carry,
# which is what a wallet UI would have put there anyway.
EXAMPLES = [
    # name, description, to, value, calldata, gas, what the screen should
    # show, the call in `cast` form, its arguments
    ("weth-deposit",
     "wrap 0.005 ETH into WETH -- a DeFi deposit",
     WETH, "0.005eth", "0xd0e30db0", None,
     "ETH leaves the account and a WETH balance slot appears",
     "deposit()", []),

    ("erc20-approve",
     "approve 100 USDC to a spender -- what every DeFi UI asks for first",
     USDC, "0", "0x095ea7b3" + word(SOMEONE) + word(100 * 10 ** 6), None,
     "one storage slot: the allowance, 0 -> 100000000",
     "approve(address,uint256)", [SOMEONE, "100000000"]),

    ("erc20-transfer-that-fails",
     "send 100 USDC this account does not have",
     USDC, "0", "0xa9059cbb" + word(SOMEONE) + word(100 * 10 ** 6), 120000,
     "REVERTS -- the fee is charged and nothing moves",
     "transfer(address,uint256)", [SOMEONE, "100000000"]),

    ("nft-approve-all",
     "give an operator control of every NFT in this collection",
     NFT, "0", "0xa22cb465" + word(SOMEONE) + word(1), None,
     "one storage slot: _operatorApprovals[us][operator], 0 -> 1 -- the"
     " approval a drainer asks for, and the one a blind signer cannot show",
     "setApprovalForAll(address,bool)", [SOMEONE, "true"]),

    # setApprovalForAll is an NFT method. Sent to a token that is not an NFT it
    # reverts -- which is exactly the mistake a user makes when they paste the
    # wrong contract address, and exactly what a blind signer cannot warn about.
    ("wrong-contract",
     "an NFT approve-all sent to a token that is not an NFT",
     USDC, "0", "0xa22cb465" + word(SOMEONE) + word(1), 120000,
     "REVERTS -- the address is wrong and the device says so before you pay",
     "setApprovalForAll(address,bool)", [SOMEONE, "true"]),

    ("safe-getthreshold",
     "read a Safe's signing threshold -- a call that changes nothing",
     SAFE, "0", "0xe75235b8", None,
     "no changes, and the returned value",
     "getThreshold()", []),

    ("eth-to-safe",
     "send 0.01 ETH to a Safe -- a transfer that runs code",
     SAFE, "0.01eth", "0x", None,
     "two balances move",
     None, []),
]


def build(name, desc, to, value, data, gas, expect, sig, args):
    out = os.path.join(HERE, name + ".wit")
    argv = [sys.executable, "-I", os.path.join(ROOT, "host", "make_witness.py"),
            "--rpc", RPC, "--from", ME, "--to", to, "--value", value,
            "--no-access-list", "--out", out]
    if data and data != "0x":
        argv += ["--data", data]
    if gas:
        argv += ["--gas", str(gas)]
    print("=== %s -- %s" % (name, desc))
    r = subprocess.run(argv, capture_output=True, text=True,
                       cwd=os.path.join(ROOT, "host"))
    if r.returncode != 0:
        print("    FAILED:")
        for line in (r.stderr or r.stdout).strip().splitlines()[-5:]:
            print("      " + line)
        return False
    print("    %d bytes -> %s" % (os.path.getsize(out), os.path.relpath(out, ROOT)))
    print("    expect: %s" % expect)
    return True


def recipes():
    """Print each example as the `cast` commands that produce it, and CHECK
    that cast agrees with the calldata the bundle was actually built from.

    A recipe nobody runs drifts from the thing it describes. This one is run:
    the selector and every argument are re-derived by an independent tool and
    compared byte for byte, so a mismatch is an error rather than a
    documentation bug discovered on camera.
    """
    cast = os.path.expanduser("~/.foundry/bin/cast")
    if not os.path.exists(cast):
        cast = "cast"
    bad = 0
    for name, desc, to, value, data, gas, expect, sig, args in EXAMPLES:
        print("### %s -- %s" % (name, desc))
        print("    contract: https://sepolia.etherscan.io/address/%s#writeContract"
              % to)
        if sig is None:
            print("    (no calldata: a plain value transfer)")
        else:
            cmd = [cast, "calldata", sig] + list(args)
            try:
                got = subprocess.run(cmd, capture_output=True, text=True,
                                     check=True).stdout.strip()
            except Exception as e:
                print("    cast failed: %s" % e)
                bad += 1
                continue
            shown = " ".join(["cast calldata", "'%s'" % sig] + list(args))
            print("    $ %s" % shown)
            print("    %s" % got)
            if got.lower() != data.lower():
                print("    MISMATCH -- the bundle was built from %s" % data)
                bad += 1
        print("    $ python3 -I tools/hidtalk.py simulate samples/%s.wit" % name)
        print("    screen: %s" % expect)
        print()
    print("---")
    print("%d recipe(s) disagree with the calldata in the bundles" % bad
          if bad else "every recipe reproduces its bundle's calldata exactly")
    return 1 if bad else 0


def main(argv):
    if len(argv) > 1 and argv[1] == "--recipes":
        return recipes()
    want = argv[1:] or None
    ok = failed = 0
    for name, desc, to, value, data, gas, expect, sig, args in EXAMPLES:
        if want and not any(w in name for w in want):
            continue
        if build(name, desc, to, value, data, gas, expect, sig, args):
            ok += 1
        else:
            failed += 1
    print("---\n%d built, %d failed" % (ok, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

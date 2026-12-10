# The Ledger-identity images

`loader.uf2` and `xous.uf2` here are built from xous-core branch `ledger-vid`
(`cargo xtask dabao-ledger`), at v0.10.0 plus one commit. They differ from the
images in the parent directory in exactly one way: the USB stack presents
**Ledger's vendor id (0x2c97)** and a vendor-defined HID usage page instead of
the Baochip id and the FIDO usage page.

The product id is `0x6001`. Hosts identify the model from its high byte
against a closed table — `0x10` Nano S, `0x40` Nano X, `0x50` Nano S Plus,
`0x60` Stax, `0x70` Flex, `0x80` Apex — so an id outside it is not a new
device class but an unidentifiable one. `0x60` is the closest of the six to
what this actually is: a device with a large screen.

Kept separate rather than replacing the stock images, because this is not a
change you want to forget you made.

## Why the usage page matters as much as the id

Chromium blocks WebHID access to any top-level collection on the FIDO usage
page, so a web page cannot reach a security key and bypass WebAuthn. The stock
image's 64-byte HID pipe is exactly that, so changing only the USB id would
have produced a device the browser still refused to open. These images present
usage page 0xFFA0, which is what a real Ledger uses.

## Before you pair it with a wallet that knows real Ledgers

**"Forget this device" is class-wide.** In MetaMask it removes EVERY
Ledger-derived account, not only the one plugged in. Pairing this board and
then clearing it out cost three real Ledgers' accounts in MetaMask — the keys
were safe on the devices, but every account had to be re-added by hand.

So before pairing this board with a browser profile that already holds real
hardware wallets:

- Write down each existing account's address, its index, and **which HD path
  it was added under** — "Ledger Live" is `m/44'/60'/i'/0/0`, "BIP44 Standard"
  is `m/44'/60'/0'/0/i`, and the same seed gives entirely different addresses
  under the two. Re-adding under the wrong one yields valid accounts that are
  not yours.
- Better: use a separate browser profile for this board, so its pairing state
  cannot touch the one holding real devices.
- Never have this board and a real Ledger plugged in together. Software
  choosing "the Ledger" may choose this one.

## What this means

A board flashed with these claims to be a **Ledger Stax** to every piece of
software on the host, not only to the application you are testing.
That is impersonating another vendor's USB identity: fine on a bench, not
something to ship, and not something to leave on a board you hand to someone
else.

To go back, flash the `loader.uf2` and `xous.uf2` in the parent directory.

## Flashing

All three images, after a cold boot (unplug and replug — the `BAOCHIP` volume
appears only then):

    loader.uf2   from here
    xous.uf2     from here
    apps.uf2     from the parent directory (the wallet app; unchanged by this)

`apps.uf2` is in the parent directory and not here on purpose: the USB
identity lives in the kernel's USB service, so the application is the same
binary either way and there is only one copy of it. It is built against the
same v0.10.0 revision, so the ABI matches.

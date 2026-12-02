# The Ledger-identity images

`loader.uf2` and `xous.uf2` here are built from xous-core branch `ledger-vid`
(`cargo xtask dabao-ledger`), at v0.10.0 plus one commit. They differ from the
images in the parent directory in exactly one way: the USB stack presents
**Ledger's vendor id (0x2c97)** and a vendor-defined HID usage page instead of
the Baochip id and the FIDO usage page.

Kept separate rather than replacing the stock images, because this is not a
change you want to forget you made.

## Why the usage page matters as much as the id

Chromium blocks WebHID access to any top-level collection on the FIDO usage
page, so a web page cannot reach a security key and bypass WebAuthn. The stock
image's 64-byte HID pipe is exactly that, so changing only the USB id would
have produced a device the browser still refused to open. These images present
usage page 0xFFA0, which is what a real Ledger uses.

## What this means

A board flashed with these claims to be a **Ledger Nano S Plus** to every
piece of software on the host, not only to the application you are testing.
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

`apps.uf2` is built against the same v0.10.0 revision, so the ABI matches.

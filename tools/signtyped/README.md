# typed-data probe

A page that asks the injected wallet for `eth_signTypedData_v4` over a Safe
`SafeTx`, so the device's APDU trace can be captured without Safe{Wallet},
without deploying anything, and without a network switch.

Safe's own flow drags in connector churn — switching chains makes it drop the
wallet and ask to reconnect, in cycles — and none of that tells us anything
about the device. This does.

```sh
cd tools/signtyped && python3 -m http.server 8731
```

Then open <http://localhost:8731/>. `file://` will not work: MetaMask does not
inject into file URLs unless the extension is specifically allowed to.

Press Connect, then Sign. Watch the device log for which commands arrive —
`0x1a` / `0x1c` mean the host is streaming the structure, `0x0c` with P2=0
means it fell back to the two hashes.

The signature is meaningless on chain: `verifyingContract` is a real Safe's
address but this device is not one of its owners, and nothing is broadcast.

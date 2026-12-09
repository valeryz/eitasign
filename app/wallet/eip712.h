/* eip712.h — EIP-712 typed-data hashing, computed on the device.
 *
 * There are two ways a host can ask for a typed-data signature, and the
 * difference is the whole point of this file.
 *
 * The HASHES-ONLY way sends `domainSeparator` and `hashStruct` — two 32-byte
 * values — and asks the device to sign them. The device cannot display
 * anything, because it never received anything to display. That is blind
 * signing, and it is where the expensive mistakes live: an EIP-712 signature
 * is off-chain and invisible until someone exercises it, so a `Permit` is an
 * unlimited token approval and a marketplace order can sell an asset for
 * nothing.
 *
 * The FULL way sends the type definitions and the field values, and the
 * device computes both hashes itself. That is what this implements, and it
 * gives a stronger guarantee than the transaction decoder next door: there
 * is no host-supplied hash to check against, because the hash is DERIVED
 * from the fields that were displayed. The screen and the signature cannot
 * disagree — a lying host can only lie in a way the person can see.
 *
 * Nothing here parses a type string at run time. The device knows the layouts
 * it supports, identified by their type hash, which is a commitment to the
 * exact field list: a different struct cannot collide with it. An
 * unrecognised type is refused rather than guessed at.
 */
#ifndef EITA_WALLET_EIP712_H
#define EITA_WALLET_EIP712_H
#include <stdint.h>
#include <stddef.h>

/* The type hashes, computed from their type STRINGS rather than written out
   as 32 hand-copied bytes: the string is what the standard specifies and can
   be read, a literal hash cannot be checked by eye.
   "EIP712Domain(uint256 chainId,address verifyingContract)" is the domain a
   Safe uses; other dapps use longer domains carrying a name and version, and
   those are different types with different hashes. */
const uint8_t *eip712_domain_safe_typehash(void);
const uint8_t *eip712_safe_tx_typehash(void);

/* The fields of a Safe transaction, as the struct carries them.
 *
 * These describe a transaction the Safe will execute, which is why this is
 * worth recognising specially: `to`, `value` and `data` are exactly what an
 * EVM needs to say what the signature authorises, with the Safe itself as
 * the sender. */
typedef struct {
    uint8_t  to[20];
    uint8_t  value[32];
    const uint8_t *data;
    uint32_t data_len;
    uint8_t  operation;        /* 0 = CALL, 1 = DELEGATECALL */
    uint8_t  safe_tx_gas[32];
    uint8_t  base_gas[32];
    uint8_t  gas_price[32];
    uint8_t  gas_token[20];
    uint8_t  refund_receiver[20];
    uint8_t  nonce[32];
} Eip712SafeTx;

/* domainSeparator = hashStruct(EIP712Domain) for the chainId/verifyingContract
   domain. `verifying` is the Safe's own address. */
void eip712_domain_safe(uint8_t out[32], uint64_t chain_id,
                        const uint8_t verifying[20]);

/* hashStruct(SafeTx) — keccak(typeHash ‖ encodeData), where `data` enters as
   keccak256 of its bytes because EIP-712 hashes dynamic values. */
void eip712_hash_safe_tx(uint8_t out[32], const Eip712SafeTx *t);

/* The value that is actually signed: keccak(0x19 ‖ 0x01 ‖ domain ‖ struct). */
void eip712_signing_hash(uint8_t out[32], const uint8_t domain[32],
                         const uint8_t hash_struct[32]);

/* Generic helpers, for types beyond Safe and for the tests.
 *
 * `encodeData` is the concatenation of each field's 32-byte encoding; this
 * hashes a caller-built buffer with its type hash. Static fields are
 * left-padded to 32 bytes, dynamic ones (bytes, string) are replaced by
 * their keccak. */
void eip712_hash_struct(uint8_t out[32], const uint8_t type_hash[32],
                        const uint8_t *encoded_data, size_t len);

/* keccak of a type string, for building a type hash. */
void eip712_type_hash(uint8_t out[32], const char *encoded_type);

#endif

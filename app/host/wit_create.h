/*
 * wit_create.h — contract-creation addresses, and describing a deployment
 * the device does not execute.
 *
 * ## Why this exists separately from the CALL family
 *
 * `cb_create` refuses: evaluating a CREATE means running the initcode, and
 * holding what it returns needs a writable account overlay the bundle design
 * does not have (docs/trusted-surface.md, and the CREATE note in wit_host.c).
 * But there is a case where refusing to execute is not a limitation — it is
 * the RIGHT answer:
 *
 *   **a deployment transaction.** The user is being asked "deploy this
 *   bytecode?". The honest display is the address it lands at and the hash of
 *   the code going in, not an execution trace of the constructor.
 *
 * So the device derives the address ITSELF — it has every input — and
 * describes the deployment. Nothing here is taken from the producer:
 *
 *   CREATE    keccak256(rlp([sender, nonce]))      nonce from the proved account
 *   CREATE2   keccak256(0xff ‖ sender ‖ salt ‖ keccak256(initcode))
 *
 * For CREATE2 every input comes from execution or from the transaction, so the
 * address is fully derivable with no witness at all beyond the sender. For
 * CREATE the nonce comes from the bundle, where it is proved against the
 * anchor state root.
 *
 * ## What this deliberately does NOT claim
 *
 * **The constructor is not evaluated.** Its storage writes, its logs, its own
 * sub-calls and the code it finally deposits are all unknown. A renderer must
 * say so rather than present a deployment as a fully-understood transaction —
 * so `WitDeployment.constructor_evaluated` exists, is always 0 today, and is a
 * field rather than a comment precisely so a renderer has to read it.
 *
 * This is strictly more than a blind signature and strictly less than clear
 * signing. Calling it the latter would be the lie this whole layer is built to
 * avoid.
 *
 * ## Scope
 *
 * Deriving the address is the consensus-critical part and is tested against
 * external vectors: EIP-1014's seven published CREATE2 examples and five real
 * mainnet deployments (test_wit_create.c). Extracting `nonce`, `value` and the
 * initcode from a signed transaction is the transaction layer's job — EIP-2718
 * typed envelopes, EIP-1559 fields, access lists — and does not exist yet, so
 * `wit_describe_deployment` takes the fields already extracted.
 */
#ifndef EITA_WIT_CREATE_H
#define EITA_WIT_CREATE_H

#include "witness.h"

#ifdef __cplusplus
extern "C" {
#endif

/* `CallParams.kind`, from evm_state.h. */
#define WIT_CREATE  4
#define WIT_CREATE2 5

/* keccak256(rlp([sender, nonce])), low 160 bits. `sender` is read as the low
 * 160 bits of the word, as the engine passes addresses. */
void wit_create_address(const u256_t *sender, uint64_t nonce, u256_t *out);

/* keccak256(0xff ‖ sender ‖ salt ‖ keccak256(initcode)), low 160 bits.
 * `initcode` may be NULL when `len` is 0 — EIP-1014's example 6. */
void wit_create2_address(const u256_t *sender, const u256_t *salt,
                         const uint8_t *initcode, uint64_t len, u256_t *out);

/* What the device can honestly say about a deployment it will not execute. */
typedef struct {
    int      kind;                  /* WIT_CREATE or WIT_CREATE2 */
    u256_t   deployer;
    uint64_t nonce;                 /* CREATE only; 0 for CREATE2 */
    u256_t   salt;                  /* CREATE2 only; zero for CREATE */
    u256_t   address;               /* derived here, not supplied */
    u256_t   initcode_hash;         /* keccak256 of the code going in */
    uint64_t initcode_len;
    u256_t   value;                 /* wei sent to the new contract */

    /* ALWAYS 0 today. A renderer must branch on this and say that the
     * constructor's effects — storage, logs, sub-calls, the code actually
     * deposited — were not evaluated. A field, not a comment, so that it
     * cannot be forgotten silently. */
    int      constructor_evaluated;
} WitDeployment;

/* Fill `d` from the fields of a creation. Returns WIT_E_FORK for an unknown
 * kind; otherwise WIT_OK — there is nothing here that can fail, which is the
 * point: no lookup, no proof, no producer input. */
WitStatus wit_describe_deployment(WitDeployment *d, int kind,
                                  const u256_t *deployer, uint64_t nonce,
                                  const u256_t *salt, const u256_t *value,
                                  const uint8_t *initcode, uint64_t initcode_len);

#ifdef __cplusplus
}
#endif
#endif /* EITA_WIT_CREATE_H */

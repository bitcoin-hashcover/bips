```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: OP_CHECKSHRINCS: SHRINCS Signatures in Tapscript
  Authors: Brandon Black <freedom@reardencode.com>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: BSD-2-Clause
  Requires: 341, 342
```

## Abstract

This document adds three opcodes to BIP342 tapscript (leaf version 0xc0) that verify SHRINCS hash-based signatures: `OP_CHECKSHRINCS`, `OP_CHECKSHRINCSVERIFY`, and `OP_CHECKSHRINCSADD`. Each redefines an `OP_SUCCESSx` opcode.

SHRINCS signatures are 548 to 5,777 bytes, plus an optional hash-type byte. For scripts containing any of these opcodes, BIP342's 520-byte limit on initial witness stack elements and pushes is raised to 6,000 bytes; scripts without them are unaffected.

The opcodes work wherever tapscript runs: P2MR ([BIP360](bip-0360.mediawiki)) leaves and P2TR script paths.

## Motivation

Concerns over breaks in elliptic-curve cryptography motivate adding a non-ECC signature scheme to Bitcoin. This proposal does so minimally, without introducing new cryptographic assumptions beyond SHA-256.

SHRINCS ([draft BIP](https://github.com/bitcoin/bips/pull/2407)) is a hash-based signature scheme built solely on SHA-256, pairing compact stateful signatures with a stateless fallback.

Adding SHRINCS verification as ordinary tapscript opcodes:

- lets SHRINCS checks compose with secp256k1 and other signature schemes in a single script (for example, `<k1> OP_CHECKSIGVERIFY <shrincs> OP_CHECKSHRINCS`);
- requires no new leaf version, so P2MR (which executes leaf version 0xc0 unchanged) and P2TR script paths both gain it from one deployment.

### Relationship to BIP360

[BIP360](bip-0360.mediawiki) defines Pay-to-Merkle-Root (P2MR), an output committing to a tapscript tree with no key-path spend. It removes the elliptic-curve key present in every P2TR output, but adds no signature scheme, leaving non-ECC signatures to a separate proposal such as this one.

The two are intended to be deployed and used together, with SHRINCS keys in P2MR leaves.[^hashcover] P2TR script paths also gain the opcodes, though P2TR outputs remain vulnerable to an elliptic-curve break via their key path.

[^hashcover]: [Hashcover](https://hashcover.org) proposes activating P2MR and SHRINCS verification together.

## Specification

### Opcodes

| Opcode                  | Value      | Replaces        |
| ----------------------- | ---------- | --------------- |
| `OP_CHECKSHRINCS`       | 0xd2 (210) | `OP_SUCCESS210` |
| `OP_CHECKSHRINCSVERIFY` | 0xd3 (211) | `OP_SUCCESS211` |
| `OP_CHECKSHRINCSADD`    | 0xd4 (212) | `OP_SUCCESS212` |

The values are provisional, chosen to avoid `OP_SUCCESSx` assignments in merged and open bitcoin/bips proposals as of 2026-12-09 (including 0xd0 and 0xd1 in bitcoin/bips#2360).

### SHRINCS public keys

A tapscript SHRINCS public key is the 48-byte key (`pk_seed || sl_root || sf_root`) defined by the SHRINCS specification, pinned to version 0.2.0 (commit `7bfbd44` of bitcoin/bips#2407) until assigned a BIP number. Its signatures use *key_version* 0x03. As in BIP342's `OP_CHECKSIG*`, keys of any other non-zero length are treated as unknown key types to allow future parameter sets via soft fork.

### Opcode semantics

`OP_CHECKSHRINCS` pops the public key *pk* (top) and then the signature *sig*. If fewer than 2 elements are on the stack, the script MUST fail.

1. If *sig* is not empty and *len(pk)* = 48, decrement BIP342's sigops budget by 750 if *sig*[0] = 255, and by 75 otherwise. If the budget falls below zero, the script MUST fail. A check with a key of any other length is not charged.
2. If *pk* is empty, the script MUST fail.
3. If *sig* is empty, push the empty vector and continue.
4. If *len(pk)* ≠ 48, *pk* is an unknown key type: push 0x01 and continue.
5. Parse *sig*:
   1. Let *b* = *sig*[0], the SHRINCS indicator byte, and let *S* be the signature length it implies:
      - if *b* = 255, then *S* = 5,777 (stateless);
      - otherwise, let *D* = 255 − *b*. Then *S* = 1 + 16 + ⌈min(*D*, 64)/8⌉ + 2 + 512 + 16·*D* (stateful; 548 ≤ *S* ≤ 4,619).
   2. If *len(sig)* = *S*, then *hash_type* = 0x00 and *sig'* = *sig*.
   3. If *len(sig)* = *S* + 1, then *hash_type* = *sig*[*S*] and *sig'* = *sig*[0:*S*]. If *hash_type* = 0x00, the script MUST fail.
   4. Any other length MUST fail.
6. Compute *msg* as in BIP342: *hash<sub>TapSighash</sub>*(0x00 || *SigMsg(hash_type, 1)* || *ext*), with *key_version* = 0x03. If *hash_type* is invalid under BIP341, the script MUST fail.
7. If `shrincs_verify(msg, sig', ctx = "bitcoin/tapscript", pk)` is false, the script MUST fail.
8. Push 0x01.

The other two opcodes:

- **`OP_CHECKSHRINCSVERIFY`** executes `OP_CHECKSHRINCS`, then pops the result. If the result is false, the script MUST fail.

- **`OP_CHECKSHRINCSADD`** pops *pk*, then *n*, then *sig*. If fewer than 3 elements are on the stack, or *n* is larger than 4 bytes, the script MUST fail. Then it applies steps 1–8 with these pushes in place of the ones above:

  - where step 3 would push the empty vector, push *n*;
  - where step 4 or step 8 would push 0x01, push *n* + 1.

  These are the same rules as BIP342's `OP_CHECKSIGADD`.

### Stack element size

This rule applies to a tapscript if, and only if, it contains `OP_CHECKSHRINCS`, `OP_CHECKSHRINCSVERIFY`, or `OP_CHECKSHRINCSADD` anywhere (including unexecuted branches, matching BIP342's static `OP_SUCCESSx` scan). If the script also contains an undefined `OP_SUCCESSx`, it still succeeds unconditionally per BIP342.

In such a script, BIP342's 520-byte `MAX_SCRIPT_ELEMENT_SIZE` limit is raised to 6,000 bytes:

1. **Initial stack:** The script MUST fail if any initial witness stack element exceeds 6,000 bytes. The 1,000-element stack limit is unchanged.
2. **Pushes:** The script MUST fail if any push opcode pushes more than 6,000 bytes.

All other opcodes operate on elements up to 6,000 bytes normally (copying, moving, hashing, comparing, or leaving them on the stack), while keeping their own operand constraints (4-byte numeric operands, `MINIMALIF`, and BIP340 signature lengths in `OP_CHECKSIG*`).

## Rationale

### Opcodes and leaf version

- `OP_SUCCESSx` is BIP342's upgrade hook for new opcodes. Its pre-execution scan runs before the 520-byte witness element check, so redefining `OP_SUCCESS210`–`OP_SUCCESS212` with a 6,000-byte limit strictly tightens scripts that are currently unconditionally valid.
- Dedicated opcodes separate SHRINCS keys from elliptic-curve keys without a type byte or dispatch convention.
- Reusing leaf version 0xc0 avoids allocating a new leaf version and works immediately in P2MR leaves.

### 6,000-byte element limit

The largest SHRINCS signature is 5,777 bytes (5,778 with a hash type); a 6,000-byte limit covers this with modest room for a future parameter set of similar size.

Two alternatives were rejected:

- **Unbounded, non-copyable elements:** Allowing arbitrarily large inputs while forbidding opcodes that copy them requires implementations to agree on which opcodes copy. In Bitcoin Core, `OP_TOALTSTACK`, `OP_FROMALTSTACK`, `OP_2ROT`, and `OP_ROLL` copy elements even though they are moves conceptually. A fixed limit avoids this classification and only changes a constant at the two existing size checks.
- **Chunking across stack elements:** Reassembling signatures from multiple stack elements pops a witness-controlled number of elements, which complicates static analysis and lets witness data drive parsing.

Raising the flat limit has bounded costs, limited to scripts containing `OP_CHECKSHRINCS*`:

- Opcodes such as `OP_DUP OP_SHA256 OP_DROP` can hash or copy up to 6,000 bytes instead of 520 (about 11.5× more bytes per script byte), with constant per-opcode cost.
- Copying a 6,000-byte element can expand stack memory to 6 MB (1,000 elements), up from 520 kB.
- Future opcodes must account for 6,000-byte inputs when executed in these scripts.

In return, script authors can duplicate signatures (for example, to verify and also hash or compare a single witness copy), reuse Miniscript fragments that move signatures with `OP_SWAP`, write k-of-n thresholds with `OP_CHECKSHRINCSADD` or copies, and push constants up to 6,000 bytes.

### Keys, sighash, and signature parsing

- **Bare 48-byte keys:** Raw SHRINCS public keys add no wrapper or version-byte overhead. The public key commits to the flexible eXtended Merkle Signature Scheme (FXMSS) tree root without encoding tree shape or depth; the signer needs those parameters to reconstruct the tree, while the verifier obtains the leaf position, authentication path, and height from the signature and its indicator byte.
- **Unknown key lengths:** Following BIP342's unknown-key-type hook, other non-zero key lengths succeed so future parameter sets or hash-based schemes can be soft-forked in without a new opcode or leaf version. Because the opcode rather than key length selects the scheme, consensus does not prevent passing a 48-byte SHRINCS key to `OP_CHECKSIG*` or a 32-byte x-only key to `OP_CHECKSHRINCS*` (both succeed as unknown key types on any non-empty signature); wallets and descriptors must enforce key/opcode matching.
- **Indicator-determined length:** Although SHRINCS signatures are variable-length, the indicator byte fixes the exact length *S*, making an optional trailing hash-type byte unambiguous and letting `SIGHASH_DEFAULT` omit it, as in BIP342.
- **`key_version` 0x03 and fixed `ctx`:** `key_version` 0x03 domain-separates SHRINCS sighashes from other key types. The fixed context string `"bitcoin/tapscript"` prevents cross-protocol replay if a key also signs outside Bitcoin transactions, and can be hard-coded in hardware signers.

### Sigops budget

- **75 (stateful) and 750 (stateless):** Based on benchmarks relative to BIP340 verification (cost 50 in BIP342), stateful verification is charged 1.5× BIP340 (75) and stateless verification 15× (750). A single cost would either overcharge stateful signatures or undercharge stateless ones.
- **Up-front charging via the indicator byte:** Inspecting `sig[0]` distinguishes stateful from stateless signatures before any hashing or verification, allowing the budget to be decremented up front.
- **Zero cost for unknown key types:** Unlike BIP342 (which has only one defined cost, 50), these opcodes have two, neither of which predicts a future scheme's verification cost. Unknown keys do no verification work, and assigning a cost in a future soft fork only tightens validity.
- **Budget sufficiency and copied signatures:** Each check of a 48-byte key with its own signature adds at least 601 bytes to the sigops budget for a stateful signature (548-byte signature, 3-byte length, 49-byte key push, and opcode; 551 if the key is reused) or 5,780 for a stateless one, well above the 75 and 750 charges. Reusing a copied signature adds no budget, so the sigops cost bounds repeated checks just as with copied BIP340 signatures.

## Backward compatibility

This is a soft fork. Scripts containing `OP_SUCCESS210`–`OP_SUCCESS212` are currently valid unconditionally; after activation they follow these rules.

## Policy

This document specifies no relay policy. Two Bitcoin Core standardness rules affect SHRINCS spends:

- Core discourages undefined `OP_SUCCESSx` opcodes and unknown key types in `OP_CHECKSIG*`; the reference implementation applies the same policy to unknown key types in `OP_CHECKSHRINCS*`.
- Core limits tapscript witness stack items to 80 bytes in P2TR and P2MR spends, so SHRINCS spends will not relay through unmodified nodes. The reference implementation raises this limit to 5,778 bytes (a stateless signature with its hash type) for tapscripts containing `OP_CHECKSHRINCS*`, and keeps 80 bytes otherwise.

## Deployment

TBD. This proposal is intended to activate together with BIP360, though it has no technical dependency on BIP360 and can activate independently.

## Test vectors

[`src/test/data/pq_script_assets.json`](https://github.com/bitcoin-hashcover/bitcoin/blob/a1ccb975db4e16aa95f54bbc741a4b2460e0c4b8/src/test/data/pq_script_assets.json) in the reference implementation provides script-level vectors in Bitcoin Core's `script_assets_test` format (transaction, prevouts, input, consensus flags, witness, and expected error). Entries prefixed `p2mr/` cover SHRINCS spends in P2MR leaves.

## Reference implementation

There are three draft implementations:

- Bitcoin Core: the [`p2mr-checkshrincs`](https://github.com/bitcoin-hashcover/bitcoin/tree/p2mr-checkshrincs) branch of [bitcoin-hashcover/bitcoin](https://github.com/bitcoin-hashcover/bitcoin).
- rbitcoin: the [`consensus/pq-1-p2mr-checkshrincs`](https://github.com/rbitcoin-org/rbitcoin/tree/consensus/pq-1-p2mr-checkshrincs) branch of [rbitcoin](https://github.com/rbitcoin-org/rbitcoin).
- libbitcoin: the main branch of [libbitcoin-system](https://github.com/libbitcoin/libbitcoin-system) (merged in [#2242](https://github.com/libbitcoin/libbitcoin-system/pull/2242)).

## Copyright

This document is licensed under the 2-clause BSD license.

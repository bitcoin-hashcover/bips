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

This document adds three opcodes to BIP342 tapscript (leaf version 0xc0) that verify SHRINCS hash-based signatures: `OP_CHECKSHRINCS`, `OP_CHECKSHRINCSVERIFY`, and `OP_CHECKSHRINCSADD`. Each redefines one `OP_SUCCESSx` opcode.

SHRINCS signatures are 548 to 5,777 bytes, plus an optional hash-type byte. For scripts containing one of these opcodes, this proposal raises BIP342's 520-byte limit on initial witness stack elements and on pushes to 6,000 bytes. Every opcode treats such elements as it treats any other. Scripts without these opcodes are unaffected.

The opcodes work wherever tapscript runs: P2MR ([BIP360](bip-0360.mediawiki)) leaves and P2TR script paths.

## Motivation

Recent concerns over breaks in elliptic-curve cryptography are prompting the adoption
of non-ECC cryptosystems in Bitcoin. This proposal seeks to do so in a minimal way,
without introducing new cryptographic assumptions to Bitcoin.

SHRINCS ([draft BIP](https://github.com/bitcoin/bips/pull/2407)) is a hash-based signature scheme that relies solely on the security of its underlying hash function, SHA-256. Small stateful signatures are paired with a stateless fallback.

Adding it to tapscript as ordinary opcodes:

- lets SHRINCS checks compose with secp256k1 and other signatures in one script. Hybrids are written as scripts, for example `<k1> OP_CHECKSIGVERIFY <shrincs> OP_CHECKSHRINCS`;
- needs no new leaf version, so P2MR (which runs leaf version 0xc0 unchanged) and P2TR both gain it from one deployment.

### Relationship to BIP360

[BIP360](bip-0360.mediawiki) defines Pay-to-Merkle-Root (P2MR): an output that commits to a tapscript tree and has no key path spend. It removes the elliptic-curve key that every P2TR output carries, but adds no signature scheme, so a P2MR leaf can still only check secp256k1 signatures. BIP360 leaves non-ECC signatures to a separate proposal. This document is one.

The two are expected to be deployed and used together, with SHRINCS keys in P2MR leaves.[^hashcover] P2TR script paths gain the opcodes as well, but a P2TR output stays spendable by its key path, so SHRINCS adds nothing to its security against an elliptic-curve break.

[^hashcover]: [Hashcover](https://hashcover.org) is a proposal to activate exactly this pair: P2MR and SHRINCS verification, and nothing else.

## Design

- **Opcodes that mirror `OP_CHECKSIG*`.** The three opcodes have the stack behaviour, empty-signature rule, unknown-key-type rule and signature message of BIP342's signature opcodes, with their own *key_version*.
- **A fixed 6,000-byte element limit.** SHRINCS signatures are larger than tapscript's 520-byte stack element limit. In a script that contains one of the opcodes, the limit is 6,000 bytes, enough for the largest SHRINCS signature and its hash type. The existing per-element, push, and stack-count limits then apply unchanged, with 6,000 in place of 520.
- **Cost by signature kind.** A stateless signature costs about ten times as much to verify as a stateful one, so the two are charged different amounts of the sigops budget.

## Specification

### Opcodes

| Opcode                  | Value      | Replaces        |
| ----------------------- | ---------- | --------------- |
| `OP_CHECKSHRINCS`       | 0xd2 (210) | `OP_SUCCESS210` |
| `OP_CHECKSHRINCSVERIFY` | 0xd3 (211) | `OP_SUCCESS211` |
| `OP_CHECKSHRINCSADD`    | 0xd4 (212) | `OP_SUCCESS212` |

The values are provisional. They avoid every `OP_SUCCESSx` value used by BIPs merged in bitcoin/bips and by open bitcoin/bips pull requests as of 2026-12-09, in any leaf version. In particular they skip 0xd0 and 0xd1, which bitcoin/bips#2360 assigns.

### SHRINCS public keys

A tapscript SHRINCS public key is the 48-byte SHRINCS public key (`pk_seed || sl_root || sf_root`), with the parameters and algorithms of the SHRINCS specification. Its signatures use *key_version* 0x03. Keys of any other non-zero length are unknown key types in `OP_CHECKSHRINCS*`, as they are in BIP342's `OP_CHECKSIG*`: an upgrade hook for other parameter sets.

The SHRINCS specification is pinned to version 0.2.0 (commit `7bfbd44` of bitcoin/bips#2407) until the SHRINCS BIP is assigned a number.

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

**Applicability.** This rule applies to a tapscript if, and only if, the script contains `OP_CHECKSHRINCS`, `OP_CHECKSHRINCSVERIFY`, or `OP_CHECKSHRINCSADD` anywhere. This is the same static scan BIP342 performs for `OP_SUCCESSx`, so it includes branches that are not executed. If the script also contains an `OP_SUCCESSx` that is still undefined, it succeeds unconditionally, exactly as in BIP342.

In such a script, the 520-byte limit (`MAX_SCRIPT_ELEMENT_SIZE`) is replaced by 6,000 bytes wherever it applies:

1. **Initial stack.** The script MUST fail if an initial witness stack element is larger than 6,000 bytes. The 1,000-element stack limit is unchanged.

2. **Pushes.** The script MUST fail if a push opcode pushes more than 6,000 bytes.

Nothing else changes. Every opcode treats an element of up to 6,000 bytes as it treats any other: it may be copied, moved, hashed, compared, and left as the final stack element. Opcodes with their own size rules still apply them: numeric operands remain limited to 4 bytes, `MINIMALIF` still applies, and `OP_CHECKSIG*` fails on wrong signature lengths for BIP340 keys.

## Rationale

**Why opcodes, and why in leaf version 0xc0.**

- `OP_SUCCESSx` is BIP342's designated hook for new opcodes. Its pre-execution scan runs before the 520-byte witness check — Bitcoin Core's comment reads "OP_SUCCESSx processing overrides everything, including stack element size limits". So every rule above is a tightening of scripts that are currently valid unconditionally.
- A dedicated opcode keeps SHRINCS keys apart from elliptic-curve keys. No length collision, type byte, or dispatch convention is needed.
- Leaf version 0xc0 is what P2MR runs, so no new leaf version is allocated.

**Why 6,000 bytes.** The largest SHRINCS signature is 5,777 bytes, 5,778 with a hash type. 6,000 leaves some room for a future parameter set of similar size.

**Why a flat limit, not unbounded elements that cannot be copied.** In Bitcoin Core, `OP_TOALTSTACK`, `OP_FROMALTSTACK`, `OP_2ROT`, and `OP_ROLL` copy elements, though they are moves in the abstract, so an unbounded element could be copied once per opcode. A fixed limit needs no such classification. Every implementation already enforces a per-element limit at the same two places, and changing a constant there is easy to get right.

**What the flat limit costs.**

- One opcode may now hash or copy up to 6,000 bytes instead of 520. In a script that contains `OP_CHECKSHRINCS*`, a sequence such as `OP_DUP OP_SHA256 OP_DROP`, repeated over one 6,000-byte witness element, hashes about 11.5 times as many bytes per script byte as the same sequence can over a 520-byte element. The scripts that may do so are only those that contain `OP_CHECKSHRINCS*`, and their cost per opcode stays a constant.
- By copying, the stack may hold up to 1,000 elements of 6,000 bytes, 6 MB, against 520 kB today, from a single 6,000-byte witness element.
- Opcodes added later must take their inputs' size into account in these scripts. 

**What it gives script authors.** A SHRINCS signature can be duplicated, so a script can verify a signature and also hash or compare it with one copy in the witness. Miniscript fragments that move signatures with `OP_SWAP` work unchanged, k-of-n thresholds may use either `OP_CHECKSHRINCSADD` or copies, and the script can push constants of up to 6,000 bytes.

**Why bare 48-byte keys, and unknown lengths that succeed.**

- The key is the SHRINCS key as the SHRINCS specification defines it, with no encoding of this document's. Each key costs no byte beyond the scheme's own.
- Other lengths follow BIP342's unknown key types, the hook through which new key types are soft-forked in. A future parameter set, or another hash-based scheme, can take a new length in these opcodes without a new opcode or leaf version. A version byte would do the same work at one byte per key.
- The opcode, not the key, selects the scheme, so no key length has to differ from the elliptic-curve ones. The flip side is that consensus does not stop a SHRINCS key being used with the wrong opcode: pushed with `OP_CHECKSIG*`, a 48-byte key is an unknown key type there, which any non-empty signature satisfies. Wallets and descriptors must keep SHRINCS keys with `OP_CHECKSHRINCS*`, as they keep x-only keys out of `OP_CHECKSHRINCS*`, where a 32-byte key is likewise an unknown type.
- The public key commits to the root of the flexible eXtended Merkle Signature Scheme (FXMSS) tree but does not encode the tree's shape or depth. The signer needs those parameters to reconstruct the tree; the verifier does not, because the signature supplies the used leaf's position and authentication path, and the indicator byte gives its height.

**Why the indicator byte determines the length.** SHRINCS signatures are variable-length, and BIP342 signals an explicit hash type with one extra byte. The SHRINCS indicator fixes the exact signature length, so the extra byte is unambiguous. SIGHASH_DEFAULT therefore costs no byte, as in BIP342.

**Why `key_version` 0x03 and a fixed `ctx`.**

- The `key_version` separates SHRINCS sighashes from those of every other key type.
- The context string prevents cross-protocol use of signatures when the same SHRINCS key also signs messages outside Bitcoin transactions. Hardware signers can hard-code it.

**Why 75 and 750.** The weights come from benchmarks of SHRINCS verification against BIP340 verification, which BIP342 charges 50: 75 for a stateful signature and 750 for a stateless one, that is 1.5 and 15 BIP340 verifications. The two kinds differ in cost by a factor of ten, so one weight for both would either overcharge every stateful signature or undercharge every stateless one.

**Why the indicator byte chooses the weight.** The kind of signature is known only from the signature, but the indicator byte names it before anything else is read: no hashing is needed to choose the weight. So the budget is still decremented before any verification work.

**Why keys of unknown lengths are not charged.** BIP342 charges a key of an unknown type 50, the weight of the one key type it defines. These opcodes define two weights, and either would be a guess at the cost of a key type not yet specified. A check with an unknown key does no verification work, so it costs what any other opcode costs. The soft fork that defines a key length sets its weight: a charge where there was none only makes scripts invalid that were valid, so it is a tightening.

**Why the budget is enough for signatures of their own.** A check of a 48-byte key with a signature of its own adds at least 601 bytes of budget (a 548-byte stateful signature with its 3-byte length, plus the 49-byte key push and the opcode), or 551 when a key is reused; a stateless signature adds at least 5,780. Both exceed their weight several times over, and checks with other keys are not charged, so a script that gives each `OP_CHECKSHRINCS*` check its own signature never runs out of budget.

A SHRINCS signature can be copied, as a BIP340 signature can, and a check that reuses a copied signature brings no budget. There the weight, not the signature's bytes, bounds repeated checks, as it does for copied BIP340 signatures.

**Why not chunk signatures across stack elements.** Every opcode that reassembles chunks pops a witness-controlled number of elements. That complicates static analysis and off-chain verifiers, and it lets witness data direct how it is parsed. Admitting large inputs directly avoids all of that.

## Backward compatibility

This is a soft fork. Scripts containing `OP_SUCCESS210`–`OP_SUCCESS212` are currently valid unconditionally; after activation they follow these rules.

## Policy

This document specifies no relay policy. Two rules of Bitcoin Core's affect it:

- Core discourages undefined `OP_SUCCESSx` opcodes and unknown key types in `OP_CHECKSIG*`. The reference implementation discourages unknown key types in `OP_CHECKSHRINCS*` likewise.
- Core limits tapscript witness stack items to 80 bytes, in P2TR and P2MR spends alike, so SHRINCS spends will not relay through unmodified nodes. The reference implementation allows items of up to 5,778 bytes (a stateless signature with its hash type) in a tapscript that contains `OP_CHECKSHRINCS*`, and keeps 80 bytes in any other.

## Deployment

TBD. This document is proposed for activation together with BIP360, as one deployment: the new output type and the non-ECC signatures it needs arrive at once. Nothing in it depends on BIP360, so it could also activate alone.

## Test vectors

[`src/test/data/pq_script_assets.json`](https://github.com/bitcoin-hashcover/bitcoin/blob/a1ccb975db4e16aa95f54bbc741a4b2460e0c4b8/src/test/data/pq_script_assets.json) in the reference implementation holds script-level vectors in the form of Bitcoin Core's `script_assets_test`: a transaction, its prevouts, the input, the consensus flags, and a valid or invalid witness, with the expected error.

Entries starting with `p2mr/` include SHRINCS spends in P2MR leaves.

## Reference implementation

There are 3 drafted implementations:

- Bitcoin Core: the [`p2mr-checkshrincs`](https://github.com/bitcoin-hashcover/bitcoin/tree/p2mr-checkshrincs) branch of [bitcoin-hashcover/bitcoin](https://github.com/bitcoin-hashcover/bitcoin).
- rbitcoin: the [`consensus/pq-1-p2mr-checkshrincs`](https://github.com/rbitcoin-org/rbitcoin/tree/consensus/pq-1-p2mr-checkshrincs) branch of [rbitcoin](https://github.com/rbitcoin-org/rbitcoin).
- libbitcoin: the main branch of [libbitcoin-system](https://github.com/libbitcoin/libbitcoin-system/pull/2242) (merged in
  [#2242](https://github.com/libbitcoin/libbitcoin-system/pull/2242)).

## Copyright

This document is licensed under the 2-clause BSD license.

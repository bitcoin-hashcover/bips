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

SHRINCS signatures are 548 to 5,777 bytes, plus an optional hash-type byte. For scripts containing one of these opcodes, this proposal relaxes BIP342's existing 520-byte limit on initial witness stack elements. Large elements may be consumed by any opcode, but no opcode may produce one. Scripts without these opcodes are unaffected.

The opcodes work wherever tapscript runs: P2MR (BIP360) leaves and P2TR script paths.

## Motivation

SHRINCS ([draft BIP](https://github.com/SHRINCS/bips/blob/7bfbd444c4dd8b3899413509b4c0fec5a5c3a1de/bip-XXXX.md), version 0.2.0, submitted as [bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407) and pinned at its commit `7bfbd44`) is a hash-based signature scheme that relies solely on the security of its underlying hash function, SHA-256. Small stateful signatures are paired with a stateless fallback.

Adding it to tapscript as ordinary opcodes:

- lets SHRINCS checks compose with secp256k1 and other signatures in one script. Hybrids are written as scripts, for example `<k1> OP_CHECKSIGVERIFY <shrincs> OP_CHECKSHRINCS`;
- needs no new leaf version, so P2MR (which runs leaf version 0xc0 unchanged) and P2TR both gain it from one deployment.

SHRINCS signatures are larger than tapscript's 520-byte stack element limit. A design that admits them must not make the interpreter vulnerable to memory or CPU exhaustion. It must stay safe even if opcodes such as `OP_CAT` are enabled later. This document admits large elements only as opcode inputs, never as outputs. That bounds all work on large data by the witness size, independent of future opcodes.

## Specification

### Opcodes

| Opcode                  | Value      | Replaces        |
| ----------------------- | ---------- | --------------- |
| `OP_CHECKSHRINCS`       | 0xd2 (210) | `OP_SUCCESS210` |
| `OP_CHECKSHRINCSVERIFY` | 0xd3 (211) | `OP_SUCCESS211` |
| `OP_CHECKSHRINCSADD`    | 0xd4 (212) | `OP_SUCCESS212` |

The values are provisional. They avoid every `OP_SUCCESSx` value used by BIPs merged in bitcoin/bips and by open bitcoin/bips pull requests as of 2026-12-09, in any leaf version. In particular they skip 0xd0 and 0xd1, which bitcoin/bips#2360 assigns to `OP_MACRO` and `OP_CALLMACRO` in leaf version 0xc2. That keeps the numbers usable unchanged if these opcodes are ever also defined in 0xc2.

### SHRINCS public keys

A tapscript SHRINCS public key is the 48-byte SHRINCS public key (`pk_seed || sl_root || sf_root`), with the parameters and algorithms of the SHRINCS specification. Its signatures use *key_version* 0x03. Keys of any other non-zero length are unknown key types in `OP_CHECKSHRINCS*`, as they are in BIP342's `OP_CHECKSIG*`: an upgrade hook for other parameter sets.

The SHRINCS specification is pinned to version 0.2.0 (commit `7bfbd44` of bitcoin/bips#2407) until the SHRINCS BIP is assigned a number. Its `shrincs_verify` accepts exactly the signatures of the earlier `SHRINCS/shrincs-bip` draft (`5a6878a`) these opcodes were first written against. The signature-length rule below restates `shrincs_verify`'s length checks and must track the specification.

### Opcode semantics

`OP_CHECKSHRINCS` pops the public key *pk* (top) and then the signature *sig*:

1. If *sig* is not empty and *len(pk)* = 48, decrement the validation weight budget by 750 if *sig*[0] = 255, and by 75 otherwise. If the budget falls below zero, the script MUST fail. A check with a key of any other length is not charged.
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

- **`OP_CHECKSHRINCSADD`** pops *pk*, then *n*, then *sig*. If *n* is larger than 4 bytes, the script MUST fail. Then it applies steps 1–8 with these pushes in place of the ones above:

  - where step 3 would push the empty vector, push *n*;
  - where step 4 or step 8 would push 0x01, push *n* + 1.

  These are the same rules as BIP342's `OP_CHECKSIGADD`.

Steps 1 to 4 are BIP342's `OP_CHECKSIG*` rules in BIP342's order, with 48 bytes in place of 32 as the defined key length, and a weight that depends on the signature's first byte in place of 50 and is charged for that length only. That byte is the SHRINCS indicator of step 5: 255 marks a stateless signature, and any other value a stateful one.

### Large stack elements

**Applicability.** These rules apply to a tapscript if, and only if, the script contains `OP_CHECKSHRINCS`, `OP_CHECKSHRINCSVERIFY`, or `OP_CHECKSHRINCSADD` anywhere. This is the same static scan BIP342 performs for `OP_SUCCESSx`, so it includes branches that are not executed.

If the script also contains an `OP_SUCCESSx` that is still undefined, it succeeds unconditionally, exactly as in BIP342. In what follows, a *large element* is a stack element longer than 520 bytes (`MAX_SCRIPT_ELEMENT_SIZE`).

1. **Initial stack.** The check that fails a tapscript when an initial witness stack element is larger than 520 bytes is not applied. Elements of any size are permitted, bounded only by transaction weight. The 1,000-element stack limit is unchanged.

2. **No production of large elements.** During execution, an opcode MUST fail if it creates or copies a large element onto the stack or the alternate stack. That covers:

   - push opcodes, which are already limited to 520 bytes;
   - copies (`OP_DUP`, `OP_2DUP`, `OP_3DUP`, `OP_OVER`, `OP_2OVER`, `OP_PICK`, `OP_TUCK`, `OP_IFDUP`);
   - computed results of any opcode.

3. **Moves are not production of large elements.** `OP_TOALTSTACK`, `OP_FROMALTSTACK`, `OP_SWAP`, `OP_2SWAP`, `OP_ROT`, `OP_2ROT`, and `OP_ROLL` reorder elements without copying them. They may move large elements.

4. **Consumption is unrestricted.** Any opcode may take a large element as input. For example:

   - `OP_SHA256` and the other hash opcodes may hash it;
   - `OP_EQUAL` may compare it;
   - `OP_DROP` may discard it;
   - `OP_CHECKSHRINCS*` may verify it.

   Opcodes with their own size rules still apply them. Numeric operands remain limited to 4 bytes, `MINIMALIF` still applies, and `OP_CHECKSIG*` fails on wrong signature lengths for BIP340 keys.

5. **`OP_SIZE` may inspect a large element.** It pushes its length and leaves the element in place.

6. **Final stack.** If execution ends with a large element as the single remaining stack element, the script MUST fail.

## Rationale

**Why opcodes, and why in leaf version 0xc0.**

- `OP_SUCCESSx` is BIP342's designated hook for new opcodes. Its pre-execution scan runs before the 520-byte witness check — Bitcoin Core's comment reads "OP_SUCCESSx processing overrides everything, including stack element size limits". So every rule above is a tightening of scripts that are currently valid unconditionally.
- A dedicated opcode keeps SHRINCS keys apart from elliptic-curve keys. No length collision, type byte, or dispatch convention is needed.
- Leaf version 0xc0 is what P2MR runs, so no new leaf version is allocated.

**Why "consume but never produce".** Without copies, every large byte entering the stack from the witness is consumed by at most one opcode. Script work on large data is therefore linear in witness size, which the transaction already pays for:

- BIP342's argument that hashing costs per witness byte stay close to signature-check costs continues to hold: each large element is hashed at most once;
- no stack-byte budget or memory cap is needed;
- no hash cache or copy-on-write implementation is needed.

The property does not depend on which opcodes exist. A future `OP_CAT` limited to 520-byte outputs cannot derive new large elements from large inputs, because the output would itself be large. Compare the CHECKSIGMUX draft, which raises the element limit to 6,000 bytes for inputs and pushes alike and leaves copying unrestricted. Its rationale states that its mitigations "suffice so long as mutation opcodes (OP_CAT, OP_XOR, OP_SUBSTR, etc.) remain disabled" ([CHECKSIGMUX](https://github.com/pqc-workgroup/CHECKSIGMUX/blob/b94dcc30fb6624ed6c4dc7cb18eae9b89ac72ade93f1ca1bdf019c6913982ac2/leaf-version-0xc2.mediawiki), commit `b94dcc30`).

**Why moves are allowed.** Miniscript's `s:` wrapper and `thresh` fragment use `OP_SWAP` to bring the next signature into position. Forbidding moves would break those templates for SHRINCS keys and gain nothing, since moves create no bytes.

**What the rule costs script authors.**

- A large signature cannot be duplicated. A script that both verifies a SHRINCS signature and hashes or compares it must receive the signature twice in the witness. Committing to a specific signature is rare, and paying for the bytes is the correct cost.
- k-of-n thresholds need `OP_CHECKSHRINCSADD`, which consumes signatures in place, as `OP_CHECKSIGADD` does.
- SHRINCS public keys are 48 bytes, so duplicating keys (as in `OP_DUP OP_HASH160 … OP_EQUALVERIFY` patterns) is unaffected.
- Constants larger than 520 bytes cannot be pushed from the script.

**Why the final-stack rule.** It keeps the invariant that large data enters only to be consumed by an opcode. A script cannot be satisfied by leaving an arbitrary large witness element as its result. Large data then has a single role, as opcode input, and implementations that track large elements need no special case at termination.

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

**Why the indicator byte chooses the weight.** The kind of signature is known only from the signature, but the indicator byte names it before anything else is read: no hashing is needed to choose the weight. So the budget is still decremented before any verification work, in BIP342's order.

**Why keys of unknown lengths are not charged.** BIP342 charges a key of an unknown type 50, the weight of the one key type it defines. These opcodes define two weights, and either would be a guess at the cost of a key type not yet specified. A check with an unknown key does no verification work, so it costs what any other opcode costs. The soft fork that defines a key length sets its weight: a charge where there was none only makes scripts invalid that were valid, so it is a tightening.

**Why SHRINCS checks never exhaust the budget on their own.** Each check of a 48-byte key adds at least 601 bytes of budget (a 548-byte stateful signature with its 3-byte length, plus the 49-byte key push and the opcode), or 551 even when a key is reused; a stateless signature adds at least 5,780. Both exceed their weight several times over, and checks with other keys are not charged, so no script whose only signature checks are `OP_CHECKSHRINCS*` runs out of budget.

Unlike bk signatures, a SHRINCS signature can never be copied: it is larger than 520 bytes, and the element rule forbids producing such an element. Each check therefore brings its own signature bytes, which fund the budget at a rate of verification work per byte about a sixth of BIP340's. The weight is not what bounds validation time for these keys; it only has to stay within the bytes each check adds. It binds only in a script that also has `OP_CHECKSIG*` checks, whose short signatures can be copied: there it takes its share of the budget that the SHRINCS signature's bytes add.

**Why not chunk signatures across stack elements.** Every opcode that reassembles chunks pops a witness-controlled number of elements. That complicates static analysis and off-chain verifiers, and it lets witness data direct how it is parsed. Admitting large inputs directly avoids all of that.

## Backward compatibility

- **Soft fork.** Scripts containing `OP_SUCCESS210`–`OP_SUCCESS212` are currently valid unconditionally; after activation they follow these rules.
- **Policy.** Bitcoin Core's relay policy discourages these opcodes today, and the reference implementation discourages unknown key types in them, as it does in `OP_CHECKSIG*`. Core also limits tapscript witness stack items to 80 bytes, in P2TR and P2MR spends alike, so SHRINCS spends will not relay through such nodes until that changes. That is a relay concern, not a consensus one.

## Deployment

TBD. This document is proposed for activation together with BIP360, as one deployment: the new output type and the post-quantum signatures it needs arrive at once. Nothing in it depends on BIP360, so it could also activate alone. In the reference implementation, the buried deployment `p2mr` enables both, from height 1 on regtest (`-testactivationheight=p2mr@<height>`).

## Test vectors

[`src/test/data/pq_script_assets.json`](https://github.com/bitcoin-hashcover/bitcoin/blob/6c4ad6b946cbcb7830385735d20ff75cd5217a61/src/test/data/pq_script_assets.json) in the reference implementation holds script-level vectors in the form of Bitcoin Core's `script_assets_test`: a transaction, its prevouts, the input, the consensus flags, and a valid or invalid witness, with the expected error. Entries whose comment starts with `checkshrincs/` cover:

- stateful signatures (including a 3-byte leaf index) and stateless signatures, with and without an explicit hash type; hash types 0x00 and 0x04; lengths *S* − 1 and *S* + 2;
- an altered signature, a signature over `key_version` 0, over an empty context, and by another key;
- empty signatures in all three opcodes, `OP_CHECKSHRINCSADD` 2-of-2, and a secp256k1 + SHRINCS hybrid;
- keys of unknown types (49 and 32 bytes) with empty and non-empty signatures, in `OP_CHECKSHRINCS` and `OP_CHECKSHRINCSADD`, and 200 checks of a 1-byte key, which are not charged;
- the validation weight of a 48-byte key: a 100-byte signature with a stateful indicator (charged 75, then failing on its length) and with a stateless one (failing on the weight of 750 first), and a valid stateful and a valid stateless signature after copied `OP_CHECKSIG*` checks of an unknown key type, on a budget of exactly the total charge and of one less;
- an empty key, with an empty signature and with a non-empty one;
- each move and copy opcode, and the consuming `OP_SHA256`, `OP_SIZE`, `OP_DROP` and `OP_NIP`, on a 600-byte element, a copy of a 520-byte element, a large and a 520-byte final element, a large element in a script without the opcodes, and an undefined `OP_SUCCESSx` beside them;
- some of these spends with the deployment inactive.

Entries starting with `p2mr/` include SHRINCS spends in P2MR leaves. A valid entry stays valid under every subset of its flags and an invalid one fails under every superset. Each entry also lists, in `requires`, the deployments whose rules it exercises: an invalid entry fails with the same error when only those are active, so an implementation of some of the drafts can run the entries that need only those. On this branch the file holds the entries of this activation (BIP360 and this document); the branches of the later activations add theirs. rbitcoin runs every entry of each.

## Reference implementation

The `p2mr-checkshrincs` branch of [bitcoin-hashcover/bitcoin](https://github.com/bitcoin-hashcover/bitcoin/tree/p2mr-checkshrincs), at commit [`6c4ad6b946`](https://github.com/bitcoin-hashcover/bitcoin/commit/6c4ad6b946cbcb7830385735d20ff75cd5217a61). The SHRINCS verifier (`src/crypto/shrincs.cpp`) is by PortlandHodl, checked against the SHRINCS reference implementation, whose `shrincs_verify` is unchanged in the pinned version.

A second implementation, on the [`consensus/pq-1-p2mr-checkshrincs`](https://github.com/rbitcoin-org/rbitcoin/tree/consensus/pq-1-p2mr-checkshrincs) branch of rbitcoin, has its own SHRINCS verifier in Rust and passes the same vectors.

## Copyright

This document is licensed under the 2-clause BSD license.

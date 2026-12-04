# Draft: PSBT fields for P2MR and SHRINCS

```
Title:   PSBT support for P2MR inputs and outputs, and for SHRINCS keys in leaf version 0xc2
Status:  Draft for discussion. Prototype only. Not reviewed by a Bitcoin developer or a cryptographer.
Written: 2026-12-04, by an AI coding agent, for the regtest prototype in this repository.
Needs:   BIP 174, BIP 370, BIP 371, BIP 360, the leaf version 0xc2 draft, SHRINCS,
         doc/p2mr-wallet/shrincs-derivation.md, doc/p2mr-wallet/mr-descriptors.md
```

## Abstract

A P2MR spend is a Taproot script-path spend without the key path. This draft lets PSBTs carry P2MR spends
by reusing the BIP 371 script-path fields, and adds three fields for keys that name their algorithm in leaf
version 0xc2, such as SHRINCS keys.

## Specification

### P2MR inputs and outputs reuse BIP 371

A P2MR input is an input whose spent output is `OP_2 <32 bytes>`. A P2MR output is such an output.

| Field | Use for P2MR |
|---|---|
| `PSBT_IN_TAP_LEAF_SCRIPT` (0x15) | Key data: the BIP 360 control block, `1 + 32*m` bytes with `m >= 1`. Value: the script, then its leaf version byte. |
| `PSBT_IN_TAP_SCRIPT_SIG` (0x14) | Schnorr signatures of secp256k1 keys, in 0xc0 leaves and in 0xc2 leaves. Key data: the 32-byte x-only key and the leaf hash. |
| `PSBT_IN_TAP_BIP32_DERIVATION` (0x16) | BIP 32 origins of secp256k1 keys in P2MR leaves of either version. |
| `PSBT_OUT_TAP_TREE` (0x06) | The script tree of a P2MR output: depth, leaf version and script of each leaf, depth first. |
| `PSBT_OUT_TAP_BIP32_DERIVATION` (0x07) | As for inputs. |

- A reader tells a P2MR control block from a Taproot one by the spent output's witness version. Both have
  sizes of the form `1 + 32*m`.
- `PSBT_OUT_TAP_TREE` may list the leaves in any depth-first order that rebuilds a tree with the
  output's root. A mirrored tree has the same root and the same control blocks, because BIP 341 sorts
  the two children of each branch before it hashes them. Bitcoin Core writes the leaves from right to
  left, for Taproot as for P2MR, so its bytes can differ from those of a writer that goes left to right.
- `PSBT_IN_TAP_KEY_SIG`, `PSBT_IN_TAP_INTERNAL_KEY`, `PSBT_IN_TAP_MERKLE_ROOT` and
  `PSBT_OUT_TAP_INTERNAL_KEY` have no meaning for P2MR, which has no key path. Creators must not set them for
  P2MR inputs and outputs. Signers ignore them there.
- A depth-0 control block (1 byte) cannot be expressed, because `PSBT_IN_TAP_LEAF_SCRIPT` needs at least 33
  bytes of key data. That is intended: a depth-0 leaf is not run, so anyone can spend it.
- In a 0xc2 leaf, a secp256k1 key appears in the script as `0x02 || x-only key`. Its signature commits to
  `key_version = 0x02` (BIP 342 signature message, with the 0xc2 rule that the key version is the key's
  flag). The leaf hash in the key data tells the leaf version, so one map serves both leaf versions.

The one other P2MR PSBT implementation found, bitcoinjs-lib pull request 2312 (open, checked 4 Dec 2026),
reuses the same BIP 371 fields for P2MR.

### New fields

All three fields name a key by its flag byte and its public key, as it appears after the flag in a 0xc2
script. This version defines flag `0x01`, SHRINCS, with a 48-byte public key.

| Name | Type | Key data | Value |
|---|---|---|---|
| `PSBT_IN_PQ_SCRIPT_SIG` | `0x21` | `flag || pubkey || leaf hash (32)` | the signature, as pushed in the witness |
| `PSBT_IN_PQ_KEY_DERIVATION` | `0x22` | `flag || pubkey` | `<compact size n> <n leaf hashes, 32 bytes each> <4-byte fingerprint> <4-byte steps>*` |
| `PSBT_OUT_PQ_KEY_DERIVATION` | `0x0b` | `flag || pubkey` | as `PSBT_IN_PQ_KEY_DERIVATION` |

- The type numbers are the first free ones in the BIP 174 type registry on 4 Dec 2026. They are
  provisional until a BIP assigns them.
- Flag `0x02` (secp256k1) must not use these fields. Its signatures and origins use the BIP 371 fields.
- For flag `0x01`:
  - the key data of `PSBT_IN_PQ_SCRIPT_SIG` is exactly 81 bytes after the type byte;
  - its value is a SHRINCS signature of exactly the length its first byte implies, or that length plus a
    sighash byte that is not `0x00`;
  - the derivation value uses the SHRINCS fingerprint and path of the derivation draft. Every step is
    hardened, and steps are written little-endian, as in BIP 174. The number of leaf hashes may be 0, as
    in BIP 371, but an updater should list every leaf that holds the key;
  - the key data of the derivation fields is exactly 49 bytes after the type byte.
- A reader must reject an entry with flag `0x01` that breaks these rules. A reader that does not know a flag
  keeps that entry unchanged, as BIP 174 asks for unknown fields.
- `PSBT_IN_PQ_SCRIPT_SIG` and `PSBT_IN_PQ_KEY_DERIVATION` are input fields. They may appear for P2MR and,
  in principle, for 0xc2 leaves in Taproot. This repository's signer only signs 0xc2 leaves in P2MR.

### Sighash

As for Taproot, a P2MR input uses `SIGHASH_DEFAULT` unless the PSBT says otherwise. A Schnorr signature with
`SIGHASH_DEFAULT` is 64 bytes, and a SHRINCS signature has no extra byte. Any other sighash adds one byte to
either signature. A signer refuses to sign when the PSBT's sighash field differs from the sighash it was
asked for, or when a signature already in the PSBT carries another sighash.

### Roles

- **Updater.** Adds `PSBT_IN_TAP_LEAF_SCRIPT` for each leaf it knows, the derivation fields of each key,
  and, for P2MR outputs, `PSBT_OUT_TAP_TREE` and the output derivation fields.
- **Signer.** For each leaf it can satisfy, it computes the BIP 341/342 signature message with
  `key_version = 0` in a 0xc0 leaf and `key_version = flag` in a 0xc2 leaf, and adds signatures. A signer
  must check that a control block commits to the spent output's root before it signs for that leaf. A
  signer must follow the state rules of the derivation draft: without a trusted state record, it signs
  SHRINCS statelessly.
- **Finalizer.** Picks a leaf whose signatures are complete, preferring the smallest witness, and builds the
  witness: the satisfaction, the script, the control block. It uses only control blocks that commit to the
  spent output's root, so a wrong control block from an updater never ends up in a witness. In a `multi_a`
  leaf it uses the threshold's smallest signatures, and an unused key gets an empty element. Then it
  removes the other fields, as BIP 174 says. That includes `PSBT_IN_PQ_SCRIPT_SIG` and
  `PSBT_IN_PQ_KEY_DERIVATION`: the final witness holds what they held, and SHRINCS signatures are large.

## Rationale

- **Reuse of BIP 371.** P2MR leaves, leaf hashes and signature messages are the BIP 341/342 ones. New
  fields for the same data would split tools for no gain.
- **New fields only for flagged keys.** BIP 371 keys are 32-byte x-only keys. SHRINCS keys are 48 bytes and
  their signatures up to 5,777 bytes, so they need their own fields. Putting the flag in the key data lets a
  later algorithm reuse the fields.
- **Leaf hashes in the derivation value.** As in BIP 371, a signer then knows which leaves to sign without
  parsing every script.

## Backward compatibility

Old parsers keep the new fields as unknown fields. A BIP 371 signer that does not know P2MR ignores P2MR
inputs, because their witness version is 2.

## Test vectors

`src/test/data/p2mr_psbt.json` holds valid and invalid PSBTs with the new fields, made by the Python code
in `test/functional/test_framework/p2mr_wallet.py`. `src/test/p2mr_psbt_tests.cpp` checks that the node
reads and writes each one byte for byte, and that each finished witness spends its output. The functional
test `rpc_p2mr_wallet.py` runs the flow on regtest, from descriptor to mined spend: one signer, two signers
joined by `combinepsbt`, an external signer with a stateful SHRINCS signature, and `SIGHASH_ALL`.
Bitcoin Core's `psbt` fuzz target, started from these vectors, checks that every field, the new ones and
the tree of a P2MR output included, survives a round trip through the PSBT format and through the
signer's data.

## Reference implementation

`src/psbt.h`, `src/psbt.cpp`, `src/script/sign.cpp` and `src/rpc/rawtransaction.cpp` in this repository.
`decodepsbt` shows the new input fields as `pq_script_path_sigs` and `pq_key_derivations`, and the new
output field as `pq_key_derivations`. Each entry names its `algorithm` (`shrincs`) and its `pubkey`
without the flag byte.

`analyzepsbt` treats a P2MR input as it treats a Taproot input:

- While signatures are missing, it names the updater as the next role, not the signer. Bitcoin Core lists
  only ECDSA keys as missing signatures.
- It sizes an unsigned input with a placeholder signature for each key: 64 bytes for a Schnorr key, and
  5,777 bytes (a stateless signature) for a SHRINCS key. Neither has a sighash byte, so with a sighash
  other than `SIGHASH_DEFAULT` the estimate is one byte short for each signature.
- Once all signatures are in, it gives no size estimate. Its estimate pass checks the signatures again
  without the spent outputs, which the BIP 341 signature message needs, and that check fails.

The functional test checks all three for a SHRINCS key with `SIGHASH_DEFAULT`. It also checks the first
and the last against a Taproot input.

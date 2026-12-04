# Draft: `mr()` output script descriptors

```
Title:   mr() descriptors for P2MR outputs, with SHRINCS keys in leaf version 0xc2
Status:  Draft for discussion. Prototype only. Not reviewed by a Bitcoin developer or a cryptographer.
Written: 2026-12-04, by an AI coding agent, for the regtest prototype in this repository.
Needs:   BIP 360 (P2MR), BIP 380, BIP 386, BIP 387, the leaf version 0xc2 draft, SHRINCS,
         doc/p2mr-wallet/shrincs-derivation.md
```

## Abstract

This draft adds the `mr(TREE)` descriptor for BIP 360 P2MR outputs, and SHRINCS key expressions for the
script leaves of leaf version 0xc2 (keys that name their algorithm in a flag byte).

## Motivation

Descriptors tell a wallet which outputs it can spend and how. P2MR has none yet, and neither has any
post-quantum key. Without them a wallet cannot back up, import or share a P2MR address, and a PSBT signer
cannot learn where its keys sit.

## Specification

### `mr(TREE)`

- Allowed only at the top level.
- `TREE` is a `SCRIPT` expression or `{TREE,TREE}`, as `TREE` in BIP 386. The tree may be at most 128
  levels deep.
- **The tree must have at least two leaves.** BIP 360 does not run the script of a leaf at depth 0: anyone
  who has seen that leaf can spend the output. So `mr(pk(K))` is invalid, and `mr({pk(K),pk(L)})` is the
  smallest valid form.
- The output script is `OP_2 <32-byte Merkle root>`. The root is computed as in BIP 341 (tagged hashes
  `TapLeaf` and `TapBranch`, sorted children), as BIP 360 specifies.
- The address is the BIP 350 address of witness version 2 (`bc1z...`, `tb1z...`, `bcrt1z...`).

### Leaves

Each leaf is one of two kinds.

1. **A BIP 342 leaf (leaf version 0xc0)** when the leaf has no SHRINCS key. Any `SCRIPT` that BIP 386 allows
   in a `tr()` leaf is allowed, with the same meaning and the same script: `pk()`, `multi_a()`,
   `sortedmulti_a()` and miniscript, with secp256k1 keys only.
2. **A leaf version 0xc2 leaf** when the leaf has at least one SHRINCS key. Only these forms are allowed:

   | Expression | Script |
   |---|---|
   | `pk(K)` | `<K*> OP_CHECKSIG` |
   | `multi_a(k,K1,...,Kn)` | `<K1*> OP_CHECKSIG <K2*> OP_CHECKSIGADD ... <Kn*> OP_CHECKSIGADD <k> OP_NUMEQUAL` |
   | `sortedmulti_a(k,K1,...,Kn)` | as `multi_a`, with the `Ki*` in ascending byte order |

   `K*` is the key with its algorithm flag: `0x01 || 48-byte key` for a SHRINCS key, and
   `0x02 || 32-byte x-only key` for a secp256k1 key. `1 <= k <= n <= 999`, as in BIP 387. `<k>` is pushed as
   in BIP 387. The same SHRINCS key must not appear twice in one leaf.

Further rules:

- A miniscript expression with a SHRINCS key is invalid. Miniscript does not know flagged keys or SHRINCS
  signature sizes.
- `musig()` is not allowed anywhere inside `mr()` in this version.
- A leaf with only secp256k1 keys is always a 0xc0 leaf. No descriptor makes a 0xc2 leaf without a SHRINCS
  key, because it would only cost one byte more per key.

### SHRINCS key expressions

A SHRINCS key expression is allowed only as a key of a leaf inside `mr()`. It is:

- optionally, key origin information `[fingerprint/path]`, where `fingerprint` is the SHRINCS fingerprint
  of the derivation draft (8 hex characters) and every path step is hardened; followed by
- either a **public key**: 96 hex characters (48 bytes), with no path after it;
- or a **private key**: an `sprv` (mainnet) or `tspr` (test networks) extended private key from the
  derivation draft, followed by zero or more `/NUM'` or `/NUMh` steps. Every step is hardened. Ranges
  (`/*`, `/*'`) and multipath steps (`/<a;b>`) are not allowed. The steps must not take the node past depth
  255, the derivation draft's limit. The key is the SHRINCS key pair of the node that the path reaches.

The private form has a public counterpart: the key origin, then the 96-hex public key. Its fingerprint and
path are the explicit origin, if any, followed by the steps after the extended key. Without an explicit
origin, they are the fingerprint of the extended key's own node and the steps after it. Example:

```
private: mr({pk(<tpub>/0/0),pk(<tspr of the master node>/360'/1'/0'/0'/0')})
public:  mr({pk(<tpub>/0/0),pk([<its fingerprint>/360'/1'/0'/0'/0']<96 hex characters>)})
```

The test vectors hold full examples.

**Hardened markers.** A key expression may mix `'` and `h`. It is written back with one marker for the
whole expression, as Bitcoin Core writes every other key: the marker of its last hardened step, in the
steps after the key, or else in the origin. The public form, the private form and the origin all use that
marker. A normalized form uses `h` throughout. Example: `[d34db33f/360h/1h/0']tspr.../0h/1h` is written back
as `[d34db33f/360h/1h/0h]tspr.../0h/1h`.

**Errors.** An error message must not quote an extended private key, because error messages end up in
logs and support requests. That includes errors that quote part of the descriptor, such as an unknown
function with its arguments, or a key with a typo before it. This repository's parser shows each `sprv` or
`tspr` string in an error as `<SHRINCS private key>`. It finds keys by that prefix, so a key whose prefix
itself has a typo can still appear in an error.

A descriptor checksum (BIP 380) covers the whole string, as usual.

**Why no ranged SHRINCS keys.** A ranged key needs a public form that can derive child keys, and SHRINCS
has none. A wallet that wants one address per payment writes one descriptor per address, or a later
revision adds a list form. Ranged secp256k1 keys still work inside `mr()`.

### Key information for signers

When a descriptor is expanded, a signer learns, for each SHRINCS key: its public key, its origin
(fingerprint and path), and, for the private form, its secret key. A PSBT carries the first two in the
fields of `doc/p2mr-wallet/p2mr-psbt.md`.

### Satisfaction size

A wallet sets fees from the largest witness a descriptor can need. For `mr()` it is the largest, over all
leaves, of: the leaf's largest satisfaction, plus the script and the control block, each with its length
prefix. A SHRINCS signature counts at its largest, 5,778 bytes (a stateless signature and a hashtype byte),
so 5,781 bytes with its prefix. A BIP 340 signature counts 66 bytes and an unused `multi_a` key 1 byte. The
witness has the satisfaction's items plus two: the script and the control block.

A signer picks the leaf with the smallest witness it can make. With SHRINCS keys it signs statelessly,
because a descriptor holds no signing state.

## Wallet guidance (not enforced by the descriptor)

Section 11.7 of this repository's README lists a safe layout. In short:

- Every leaf should need a SHRINCS signature. A leaf with only secp256k1 keys, or a `multi_a` whose
  secp256k1 keys alone reach `k`, can be spent by a quantum attacker once its script is known.
- Use P2MR, never a Taproot output, for SHRINCS keys. Taproot's key path stays open to a quantum attacker.
- Before the 0xc2 rules are active, a 0xc2 leaf is an unknown leaf version, which anyone can spend.

## Rationale

- **Leaf version from the keys.** A leaf needs flagged keys exactly when it has a SHRINCS key. Choosing the
  version from the keys keeps one spelling per script and needs no new syntax.
- **No miniscript in 0xc2 leaves.** Miniscript's type system, resource limits and fee estimates assume
  32-byte keys and 64-byte signatures. SHRINCS signatures are 548 to 5,777 bytes. The three fixed forms
  cover single keys, hybrid AND (`multi_a(2,E,S)`) and k-of-n across algorithms.
- **At least two leaves.** A depth-0 leaf is not run (BIP 360). Refusing it here stops the simplest
  mistake a new wallet could make.

## Backward compatibility

`mr()` and SHRINCS key expressions are new. Existing descriptors parse and expand exactly as before.

## Test vectors

`src/test/data/p2mr_descriptors.json` lists valid descriptors with their scripts, leaf versions, control
blocks, addresses and satisfaction sizes. It also lists invalid descriptors, each with the secret keys
that its error must not quote. The independent Python code in
`test/functional/test_framework/p2mr_wallet.py` computes the expected values, and
`contrib/p2mr-wallet/gen_vectors.py` writes the file. The unit tests also express BIP 360's own construction
vectors whose leaves are all `pk()` leaves as `mr()` descriptors, and compare the outputs.

The fuzz target `mocked_mr_descriptor_parse` parses random `mr()` trees of secp256k1 and SHRINCS keys. For
each tree that parses, it checks that the string form parses back to itself, that the output is a P2MR
output, and that the largest dummy witness fits the satisfaction size above. For each error, it checks that
the error quotes no extended private key. `pq_leaf_match` checks that the signer reads exactly the leaf
version 0xc2 scripts that these descriptors write.

## Reference implementation

`src/script/descriptor.cpp` in this repository (`MRDescriptor`, `PQLeafDescriptor` and the SHRINCS key
providers).

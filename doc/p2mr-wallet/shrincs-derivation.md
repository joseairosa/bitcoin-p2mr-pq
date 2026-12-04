# Draft: SHRINCS key derivation from a seed

```
Title:   Hash-only hierarchical derivation of SHRINCS keys
Status:  Draft for discussion. Prototype only. Not reviewed by a Bitcoin developer or a cryptographer.
Written: 2026-12-04, by an AI coding agent, for the regtest prototype in this repository.
Needs:   SHRINCS (draft BIP, reference ab78e53e), BIP 39 (optional), BIP 360 (for its use in P2MR)
```

## Abstract

This draft derives any number of SHRINCS key pairs from one seed, such as a BIP 39 seed. It uses only
HMAC-SHA512. No elliptic-curve key, extended public key or chain code that a wallet ever shows can lead to
a SHRINCS key, so a quantum computer that breaks secp256k1 learns nothing about them.

## Motivation

- Users back up one seed. A post-quantum key must come back from that same backup.
- BIP 32 builds keys with elliptic-curve arithmetic. Shor's algorithm turns any secp256k1 public key into
  its private key. With an extended public key (a public key and its chain code), an attacker then derives
  every child below that node, hardened ones included. A SHRINCS key derived from a BIP 32 node is
  therefore only as safe as every secp256k1 public key above it.
- SHRINCS has no public derivation: nobody can make a child public key from a parent public key. So the
  tree here has hardened steps only, and it has no extended public key.

## Specification

### Notation

- `HMAC-SHA512(Key, Data)`: RFC 2104 HMAC with SHA-512.
- `ser32(i)`: the 32-bit unsigned integer `i`, 4 bytes, most significant byte first.
- `a || b`: concatenation. `x[i:j]`: bytes `i` to `j-1` of `x`.
- Strings in double quotes are their ASCII bytes, without a terminator.
- A *node* is a pair `(k, c)` of a 32-byte node key `k` and a 32-byte chain code `c`.

### Seed

The seed `S` is 16 to 64 bytes. A wallet that uses BIP 39 takes the 64-byte BIP 39 seed (the PBKDF2 output
of the mnemonic and passphrase), the same seed that BIP 32 takes. Other lengths are invalid.

### Master node

```
I   = HMAC-SHA512(Key = "Bitcoin SHRINCS seed", Data = S)
k_m = I[0:32]
c_m = I[32:64]
```

### Child nodes

Only hardened children exist. For an index `i` with `2^31 <= i < 2^32`:

```
I   = HMAC-SHA512(Key = c_par, Data = 0x00 || k_par || ser32(i))
k_i = I[0:32]
c_i = I[32:64]
```

An index below `2^31` is invalid. Every 32-byte value is a valid node key, so, unlike BIP 32, no index is
ever skipped. The master node has depth 0 and each step adds 1. The depth is written in one byte, so a
node at depth 255 has no children.

Paths use BIP 32 notation: `m/360'/1'/0'/0'/5'` is the master node followed by five hardened steps.

### Fingerprint

```
fingerprint(k, c) = HMAC-SHA512(Key = "Bitcoin SHRINCS fingerprint", Data = k)[0:4]
```

It plays the role of the BIP 32 fingerprint in key origins (`[fingerprint/path]` in descriptors, and the
PSBT derivation fields). It reveals nothing useful about `k`.

### Key pair of a node

```
seed48            = HMAC-SHA512(Key = "Bitcoin SHRINCS keygen", Data = k)[0:48]
(seckey, pubkey)  = shrincs_keygen(seed48, shape = 0, depth = 31)
```

`seed48` is `sk_seed || sk_prf || pk_seed`, 16 bytes each, as `shrincs_keygen` expects. Shape 0 is the
unbalanced FXMSS tree (UXMSS). The public key is 48 bytes and the secret key 82 bytes.

Version 0.1 of this draft fixes the structure to UXMSS of depth 31, the first structure in the SHRINCS
specification's key generation table, and the one it names for personal wallets:

- 32 stateful signatures per key, of 548 to 1,031 bytes, growing with use;
- after that, or whenever the state is unknown, stateless signatures of 5,777 bytes;
- key generation costs 309,054 SHA-256 compressions (SHRINCS specification, key generation table).

The node at the path itself makes the key. Its children are separate keys.

### Recommended paths

```
m / 360' / coin_type' / account' / change' / index'
```

- `360'`: SHRINCS keys for P2MR outputs (BIP 360). This value is provisional.
- `coin_type'`: `0'` for mainnet and `1'` for every test network (SLIP-44).
- `change'`: `0'` for receiving, `1'` for change.
- `index'`: one key per address. A wallet should not reuse a key in a new address.

### Extended private key

A node is written like a BIP 32 extended private key: 78 bytes, then Base58Check.

```
version (4) || depth (1) || parent fingerprint (4) || child number (4) || chain code (32) || 0x00 || k (32)
```

- Version `0x0420B902` for mainnet (strings start with `sprv`) and `0x0436939E` for test networks
  (strings start with `tspr`). Neither is a BIP 32 version (`0x0488ADE4` for `xprv` and `0x04358394` for
  `tprv`), so a parser that checks the version refuses these strings as BIP 32 keys, and Bitcoin Core's
  does. This draft has not checked them against the SLIP-132 registry.
- The child number is 4 bytes, most significant first, as in BIP 32.
- A decoder rejects: a wrong length or checksum; a version that is not the one for its network; a pad byte
  that is not `0x00`; depth 0 with a non-zero parent fingerprint or child number; and depth above 0 with a
  child number below `2^31`.
- There is no extended public key.

### State after a restore

SHRINCS lets each key sign 32 times with small stateful signatures, as long as no counter value is ever used
twice. The SHRINCS specification ("On Managing State") forbids backing up or restoring state counters.
Derivation adds a new way to break that rule: a seed brings back every key, but not their counters.

1. A signer MUST NOT sign statefully with a key unless it holds that key's state record, made on the device
   that first used the key, and has kept it since without any copy or rollback.
2. A key pair that was derived again from the seed, as in a restore, MUST sign statelessly only.
3. Two devices with the same seed MUST NOT both sign statefully. A wallet should let at most one device
   sign statefully, and have every other one sign statelessly.
4. A signer that keeps no state at all signs statelessly. Bitcoin Core's descriptor RPCs in this prototype
   are such signers.

One reused counter value is enough for a forgery: section 11.3 of this repository's README forges a
spend from four public signatures in under a second.

## Rationale

- **HMAC-SHA512 and the BIP 32 layout.** SLIP-0010 already derives hardened-only trees for curves that
  lack public derivation. This draft uses the same construction with its own key strings, so a node of this
  tree never equals a BIP 32 node of the same seed.
- **Why a seed and not a BIP 32 key.** A tree rooted at a BIP 32 private key is exposed whenever that key's
  extended public key is shared, as old wallets did with their root key. The BIP 39 seed is never shared.
- **Separate strings for the key, the fingerprint and the key generation seed.** Each output then comes from
  an independent pseudo-random function of `k`, so publishing `pk_seed` (part of every public key) or the
  fingerprint reveals nothing about `sk_seed`, `sk_prf` or the children.
- **One fixed structure.** A restore needs the same structure to find the same public keys. Fixing it
  removes one thing a user must back up. Signers that need many stateful signatures per key need another
  structure and a later revision.

## Backward compatibility

Nothing changes for BIP 32, BIP 39 or existing descriptors. The `sprv` and `tspr` strings are new.

## Test vectors

`src/test/data/shrincs_derivation.json` holds vectors from the independent Python implementation in
`test/functional/test_framework/p2mr_wallet.py`. `contrib/p2mr-wallet/gen_vectors.py` makes them.
They cover:

- the first BIP 39 test mnemonic with passphrase "TREZOR", and the seeds of BIP 32 test vectors 1 and 2;
- every node on each path, with its fingerprint, `sprv` or `tspr` string, `seed48` and public key;
- invalid seeds, unhardened indexes and invalid extended keys.

The fuzz target `shrincs_extkey` checks that a decoder accepts exactly the extended keys that follow the
rules above, that it writes each one back byte for byte, and that children and seeds follow the rules.

## Reference implementation

- `src/script/shrincs_derivation.h` and `.cpp` in this repository (C++).
- `test/functional/test_framework/p2mr_wallet.py` (Python, written apart from the C++).

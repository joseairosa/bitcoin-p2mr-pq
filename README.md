Bitcoin, post-quantum: a soft-fork prototype
============================================

> **Research code, regtest only.** This repository is Bitcoin Core v32.1 plus a prototype that adds
> post-quantum signatures to Bitcoin as a soft fork. The new rules never activate on mainnet, testnet,
> testnet4 or signet. Bitcoin Core's developers have not reviewed this code.
>
> - **Never pay to a `bc1z` address on mainnet.** Until a soft fork activates, anyone can spend a witness
>   version 2 output.
> - **Never use this code's SHRINCS signers for real funds.** The one in `src/crypto/shrincs.h` keeps no
>   signing state. The stateful one in `src/common/shrincs_signer.h` keeps it in a plain file, which the spec
>   calls unprotected storage. No outside reviewer has checked it, and the code under both is not
>   constant-time.
> - **Never pay to the example addresses in this file.** Their private keys come from public strings.
> - **A P2MR address is only as safe as its weakest leaf.** Read section 11 before you design a wallet for it.

The original Bitcoin Core README follows [at the end](#bitcoin-core-integrationstaging-tree).

## In one minute

- **The problem.** Every Bitcoin signature today uses one elliptic curve, secp256k1, through ECDSA or
  Schnorr. A large quantum computer running Shor's algorithm can turn a public key into its private key.
  On 2 Dec 2026 the NSA advised an immediate move to post-quantum cryptography and asked that systems
  "support cryptographic agility". Bitcoin has no post-quantum signature yet.
- **The fix.** Two soft-fork rules. **P2MR** ([BIP 360][bip360]) addresses hold no public key, only the
  root of a script tree. **Leaf version 0xc2** adds signatures that name their algorithm: `0x01` is
  SHRINCS, a hash-based post-quantum signature, and `0x02` is today's Schnorr. Its draft is still changing,
  and [BIP 441][bip441] also uses leaf version 0xc2 (section 2.2).
- **Cryptographic agility.** One coin can need two algorithms at once (AND), offer a choice of them (OR),
  or need any *k* of *n* keys across algorithms. New algorithms can be added later through reserved flags,
  each with its own soft fork.
- **Same chain.** No new coin, network or blockchain. Nodes that do not upgrade keep following the same
  chain. A four-node devnet test runs stock v32.1 next to upgraded nodes to show it.
- **Proof.** The full test run passed 143 of 143 unit test suites, 15 of 15 functional test runs and the
  devnet, and 4 fuzz targets ran without a crash. The draft wallet standards came after it. Their own run
  passed all 146 suites and 11 functional test runs, and 8 fuzz targets ran without a crash (section 8.1).
  All 11 speed benchmarks of today's checks are within 1.6% of v32.1.
- **Security.** The review found no bug in the new consensus code that lets anyone steal, crash a node or
  split the chain. Five wallet mistakes can still lose coins: a curve-only leaf, a 0xc2 leaf in Taproot, a
  reused SHRINCS state, a one-leaf tree and an undefined flag. Tests show four of them at work (section 11).
- **Cost.** Block space, not CPU. A stateful SHRINCS check (16.3 µs) is faster than a Schnorr check
  (27.4 µs). A stateful SHRINCS spend weighs 2.3 times as much as a Taproot spend. The slowest block of
  SHRINCS checks takes 0.12 s to check on one core. The slowest block of Schnorr checks, possible today,
  takes 2.2 s.

## Contents

1. [Why we built this](#1-why-we-built-this)
2. [What this fork adds](#2-what-this-fork-adds)
3. [How it fixes the problem with today's cryptography](#3-how-it-fixes-the-problem-with-todays-cryptography)
4. [Cryptographic agility: ready for the next broken algorithm](#4-cryptographic-agility-ready-for-the-next-broken-algorithm)
5. [Addresses: before and after](#5-addresses-before-and-after)
6. [Why this beats the other options](#6-why-this-beats-the-other-options)
7. [Same chain: a soft fork, not a new blockchain](#7-same-chain-a-soft-fork-not-a-new-blockchain)
8. [Proof](#8-proof)
9. [Performance and block space](#9-performance-and-block-space)
10. [Can Bitcoin be made substantially faster?](#10-can-bitcoin-be-made-substantially-faster)
11. [Security review: can this be exploited?](#11-security-review-can-this-be-exploited)
12. [Limits and open questions](#12-limits-and-open-questions)
13. [Where everything is](#13-where-everything-is)
14. [Sources](#14-sources)

## 1. Why we built this

### 1.1 How we got here

On 3 Dec 2026, after the NSA advisory, we asked two questions. Can Bitcoin move to post-quantum
signatures? And can it rely on more than one signature function at a time, so that one broken function is
not fatal? We weighed four options: better coin hygiene, a working prototype, a draft BIP and a scanner for
exposed keys. We built the prototype, with performance and security as the main priorities. Later
questions shaped the rest of this file:

- Does everything that works today still work the same way? (section 8)
- Does this need a new network or blockchain, or can today's Bitcoin be adjusted? (section 7)
- Can Bitcoin be made substantially faster? (section 10)
- How does the design stay safe when an algorithm breaks in the future? (section 4)
- What do the addresses look like before and after? (section 5)
- Does it work on a network of real nodes, next to nodes that never upgraded? (section 8.4)
- Can these changes be exploited, or can a cryptographic weakness make them useless? (section 11)

### 1.2 What Bitcoin's signatures rest on

- ECDSA (legacy and SegWit v0 outputs) and Schnorr ([BIP 340][bip340], Taproot) both use the curve
  secp256k1. Their security rests on one problem: finding a private key from its public key, the
  elliptic-curve discrete logarithm.
- Shor's algorithm solves that problem in polynomial time on a large enough quantum computer. The choice
  of curve does not help: it breaks every elliptic curve, secp256k1 included.
- Hash functions are different. Grover's algorithm gives a quantum computer only a square-root speed-up
  against them. Mining, transaction ids and Merkle trees use SHA-256, which keeps a wide margin. The
  signatures are the weak point, not the hashes.

### 1.3 What changed in late 2026

| Date | Event | What it says |
|---|---|---|
| 30 Nov 2026 | Anthropic: four papers and a Lean 4 proof of a quantum quasi-polynomial algorithm against structured (module) lattices | Its README: "The results are asymptotic, and the algorithms are not practical for the parameter sets of ML-KEM and ML-DSA." Lattices are the main family of standard post-quantum signatures. VentureBeat quotes Anthropic as lowering its long-term confidence in them (not checked at the source). |
| 2 Dec 2026 | NSA press release and advisory PP-26-4956 | Inventory "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, ...", a set that includes secp256k1. Move to CNSA 2.0. "Ensure systems support cryptographic agility." |
| 2 Dec 2026 | NSA, plus a joint ONCD, NSA and CISA statement | "Frontier SI companies" disclosed "recent discoveries that impact the security of some cryptographic systems currently in use". The joint statement says they "do not present an immediate and widespread threat". No algorithm is named. |

Readings differ, and none is proven. Filippo Valsorda thinks 256-bit curves are "likely broken or
significantly weaker than we thought", by a classical attack. Adam Back notes that the curve list matches
CNSA 1.0 from 2016. No public evidence shows that secp256k1 is broken today.

Two lessons shaped the design. First, the new signature should not rest on lattices or curves: SHRINCS is
hash-based. Second, no single algorithm should be able to lose a coin: see section 4.

### 1.4 Which coins are exposed

There are two kinds of attack:

- **Long exposure.** A public key sits on chain for months or years, and an attacker has all that time to
  compute its private key.
- **Short exposure.** A spend shows its public key in the mempool. The attacker must compute the key and
  get a competing spend mined before the real one confirms, about 10 minutes on average.

| Output type | Address starts with | On chain before a spend | Long exposure | Short exposure |
|---|---|---|---|---|
| P2PK (early coins) | (no address) | The public key | Exposed | Exposed |
| P2PKH | `1` | A hash of the key | Safe until a spend reveals the key, then exposed while the address holds coins | Exposed |
| P2WPKH (SegWit v0) | `bc1q` | A hash of the key | Same as P2PKH | Exposed |
| P2TR (Taproot) | `bc1p` | A public key (the tweaked key) | Exposed | Exposed |
| P2TR with a 0xc2 SHRINCS leaf (this fork) | `bc1p` | A public key (the tweaked key) | Exposed: the key path stays open (section 11.2) | Exposed |
| P2MR with only Schnorr leaves ([BIP 360][bip360] alone) | `bc1z` | A Merkle root | Safe until a spend or a shared descriptor shows a leaf's key, then exposed while the address holds coins | Exposed |
| P2MR with a SHRINCS leaf next to a curve-only leaf (this fork) | `bc1z` | A Merkle root | Exposed once the curve-only leaf's script and path are known (section 11.1) | Exposed when a spend shows them |
| P2MR where every leaf needs SHRINCS (this fork) | `bc1z` | A Merkle root | Safe | Safe |

[BIP 361][bip361] says that over 34% of all BTC had a revealed public key on 1 Mar 2026 (their figure, not
checked).

## 2. What this fork adds

Two draft soft forks on Bitcoin Core v32.1, active on regtest only. The full rules, with every error code,
are in [doc/p2mr-pq.md](doc/p2mr-pq.md).

### 2.1 P2MR: addresses without a public key (BIP 360)

- A P2MR output is a SegWit version 2 output: `OP_2 <32-byte Merkle root>`. Its address starts with `bc1z`
  (`bcrt1z` on regtest).
- The root commits to a tree of scripts, called leaves. There is no key path, so no public key appears on
  chain until a spend.
- A spend reveals one leaf script and its Merkle path, in a control block of `1 + 32·m` bytes for a leaf at
  depth `m`. The other leaves stay hidden.
- It reuses Taproot's leaf and branch hashes and its signature hash ([BIP 341][bip341]).

### 2.2 Leaf version 0xc2: signatures that name their algorithm

In a 0xc2 leaf, the first byte of every key given to `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and
`OP_CHECKSIGADD` names the algorithm:

| Flag | Algorithm | Key | Signature |
|---|---|---:|---:|
| `0x01` | SHRINCS, hash-based and post-quantum | 48 bytes | 548 bytes for a key's first signature, up to 5,777 bytes stateless |
| `0x02` | BIP 340 Schnorr, as in Taproot | 32 bytes | 64 bytes |
| any other | Reserved for future soft forks (section 4.4) | any size | any non-empty signature passes consensus; policy refuses it |

- The rest is [BIP 342][bip342] tapscript. 0xc2 leaves work in P2MR outputs and in Taproot script paths,
  as the draft says. **In Taproot they give no quantum protection.** A Taproot output is itself a public
  key, so a quantum attacker spends through the key path and never meets the leaf (section 11.2).
- The signature hash commits to the flag, as BIP 342's `key_version`. A signature made for one algorithm
  can never verify as another.
- **The draft changed.** These rules follow the earlier 0xc2 draft on the `main` branch of
  [shrincs-bip][shrincs-repo], at commit `ab78e53e`. On 5 Dec 2026 (UTC) its authors merged a rewrite,
  [CHECKSIGMUX][checksigmux], as commit `5fda7f96`. In each point where this prototype and CHECKSIGMUX
  differ, the prototype accepts the same spends or fewer, so every spend it accepts is also valid under
  CHECKSIGMUX. Here a known flag with a key of the wrong size fails even with an empty signature. A reserved
  flag costs 50. Script pushes stay at 520 bytes, and only seven opcodes may touch a large element
  (section 2.4). Open issues on CHECKSIGMUX question its larger pushes and propose limits on which opcodes
  may touch a large element. CHECKSIGMUX does not define SHRINCS yet. "Deviations from the drafts" in
  [doc/p2mr-pq.md](doc/p2mr-pq.md) lists every difference.
- **Leaf version 0xc2 is also taken.** [BIP 441][bip441] (Great Script Restoration) defines it too, so
  both cannot deploy as written. One of the CHECKSIGMUX authors wrote on the pull request that changing it
  "should be trivial". In the node it is one constant, `TAPROOT_LEAF_TAPSCRIPT_PQ` in
  `src/script/interpreter.h`. The test framework has one more, and the test vectors that encode it,
  including those of the wallet drafts, would have to be made again.

### 2.3 SHRINCS

- A hash-based signature scheme for Bitcoin, proposed on [Delving Bitcoin][shrincs-delving]. Its security
  rests only on SHA-256.
- **Stateful mode** for normal use: 548 bytes for a key's first signature, then 16 bytes more for each
  later one. The wallet counts its signatures and must never sign two messages with the same state, because
  that reveals one-time key material.
- **Stateless mode** as a fallback, for example after a wallet is restored from its seed and the count is
  lost: 5,777 bytes.
- The C++ code here matches the reference Python code ([shrincs-bip][shrincs-repo] at commit `ab78e53e`) on
  its test vectors. The functional tests sign with the reference code, and the node verifies with the C++
  code.

### 2.4 Limits against denial of service

- Each signature check pays validation weight before it runs: 50 for Schnorr (as in Taproot), 210 for a
  stateful SHRINCS signature, 1,100 for a stateless one. Each SHRINCS weight is its worst-case number of
  SHA-256 compressions at 50 weight per 128 compressions, rounded up. Compile-time asserts check both bounds.
- Witness elements in 0xc2 leaves may hold up to 6,000 bytes, enough for a stateless signature. Script
  pushes stay at 520 bytes. An element over 520 bytes may only be consumed or measured, so a script can
  never copy, hash or compare one.
- The weights are conservative. A stateless SHRINCS spend takes 3.2 times as long to check as a Schnorr
  spend (90.9 µs against 28.0 µs), but pays 22 times the weight.

### 2.5 Activation

- Two deployments, `p2mr` and `pqsig`, are set to "never" on every network. Regtest turns them on with
  `-testactivationheight=p2mr@<height>` and `-testactivationheight=pqsig@<height>`. Every other network
  refuses these two names at startup.
- Policy refuses the new spends until the rules are active. Paying *to* a P2MR output has always been
  standard.

### 2.6 Draft wallet standards

Three drafts in [doc/p2mr-wallet/](doc/p2mr-wallet/) tell wallets how to use P2MR and SHRINCS keys. They
change no consensus or policy rule.

- **SHRINCS keys from a seed** ([shrincs-derivation.md](doc/p2mr-wallet/shrincs-derivation.md)). One BIP 39
  seed gives every SHRINCS key through HMAC-SHA512 only, so no secp256k1 key leads to them. A key that was
  derived again after a restore signs statelessly only, because its state is lost.
- **`mr()` descriptors** ([mr-descriptors.md](doc/p2mr-wallet/mr-descriptors.md)). `mr({pk(K),pk(L)})`
  describes a P2MR output. A leaf with a SHRINCS key becomes a 0xc2 leaf. A tree with one leaf is refused.
- **PSBT fields** ([p2mr-psbt.md](doc/p2mr-wallet/p2mr-psbt.md)). P2MR reuses Taproot's script-path fields,
  and three new fields carry SHRINCS signatures and key origins.

The node's descriptor and PSBT RPCs support all three: `getdescriptorinfo`, `deriveaddresses`,
`utxoupdatepsbt`, `descriptorprocesspsbt`, `combinepsbt`, `finalizepsbt` and `decodepsbt`. Bitcoin Core's
wallet itself does not.

## 3. How it fixes the problem with today's cryptography

| Threat | Today | With a P2MR address whose every leaf needs SHRINCS |
|---|---|---|
| Long exposure | P2TR outputs, reused addresses and P2PK outputs show their public keys for years | The address holds only a Merkle root. There is no key to attack. |
| Short exposure | Every spend shows its public key, and Shor's algorithm could forge a competing spend | The spend needs a SHRINCS signature. Shor's algorithm does not help against hash-based signatures. |
| A flaw in the new SHRINCS code or scheme | Not applicable | A hybrid leaf still needs a valid Schnorr signature, which holds until large quantum computers exist |
| A wallet that reuses a SHRINCS signing state | Not applicable | Anyone who sees the signatures can forge. A hybrid leaf still needs Schnorr (section 11.3). |
| A break of SHA-256 | Mining, transaction ids and Merkle trees fail | SHRINCS fails with them. It adds no new assumption. |

The protection holds only if **every** leaf needs a SHRINCS signature. A curve-only leaf next to SHRINCS
leaves gives a quantum attacker a way in (section 11.1).

- **No new trust.** SHRINCS rests only on SHA-256, which Bitcoin already trusts for mining, transaction ids
  and Merkle trees.
- **What it does not fix.** Coins whose public key is already on chain stay at risk until their owners move
  them to P2MR addresses. Lost coins can never move. Lightning channels need their own upgrade.

## 4. Cryptographic agility: ready for the next broken algorithm

The principle: **no single algorithm should be able to lose a coin.** A coin can rely on more than one
algorithm at the same time, and the network can add or retire algorithms later with soft forks. This
follows the NSA's advice to "support cryptographic agility". A test proves each tool below.

| Tool | How it works | Proof |
|---|---|---|
| A named algorithm in every key | The key's first byte names its algorithm, and the signature hash commits to it | `pq_leaf_bip340`, `pq_leaf_shrincs`, `pq_leaf_pubkey_rules` |
| AND: hybrid leaf | `<0x02‖Schnorr key> OP_CHECKSIGVERIFY <0x01‖SHRINCS key> OP_CHECKSIG`: both signatures must be valid | `pq_leaf_hybrid`, `feature_p2mr_pq.py`, the devnet |
| OR: several leaves in one address | One P2MR tree holds, for example, a hybrid leaf, a SHRINCS leaf and a Schnorr leaf. The owner spends through any one, and so can an attacker: the address is only as safe as its weakest leaf (section 11.1). | The devnet spends one address through four different leaves |
| *k* of *n* across algorithms | `OP_CHECKSIGADD` counts valid signatures of every algorithm | `pq_leaf_hybrid` (2 of 2, 2 of 3), the devnet (2 of 3) |
| Room for new algorithms | Unknown flags pass consensus with any non-empty signature, so a later soft fork can define them | `pq_leaf_pubkey_rules` (4 flags × 4 key sizes × 3 signatures), `feature_p2mr_pq.py` |
| Domain separation | A signature for one flag never verifies under another. SHRINCS has its own signing context and its own signature-cache salt. | `pq_leaf_bip340`, `pq_leaf_shrincs`, `shrincs_signature_cache` |

### 4.1 AND: an attacker must break both

A hybrid leaf needs a valid Schnorr signature *and* a valid SHRINCS signature. A quantum computer can forge
the first but not the second. A flaw in the new SHRINCS code alone is not enough either, because the
Schnorr signature still protects the coins until large quantum computers exist. The unit test checks that a
missing or changed signature of either kind fails, and that swapped signatures fail.

### 4.2 OR: a spare way in

One P2MR address can hold several leaves, and a spend reveals only the leaf it uses. The devnet address has
four:

| Leaf | Version | Script | Use |
|---|---|---|---|
| `hybrid` | 0xc2 | `<0x02‖Schnorr> OP_CHECKSIGVERIFY <0x01‖SHRINCS 1> OP_CHECKSIG` | Daily spends: needs both algorithms |
| `shrincs` | 0xc2 | `<0x01‖SHRINCS 1> OP_CHECKSIG` | For when secp256k1 falls |
| `2of3` | 0xc2 | `<0x02‖Schnorr> OP_CHECKSIG <0x01‖SHRINCS 1> OP_CHECKSIGADD <0x01‖SHRINCS 2> OP_CHECKSIGADD 2 OP_NUMEQUAL` | Keys kept in different places |
| `schnorr` | 0xc0 | `<Schnorr> OP_CHECKSIG` | Today's tapscript |

A spend through the `shrincs` leaf never shows the Schnorr key. The devnet test checks that.

**OR is only as strong as its weakest leaf.** This tree shows every leaf type working. It is not a safe
wallet layout:

- The `schnorr` leaf falls to a quantum computer. A spend through `2of3` shows the Schnorr key and every
  hash of the `schnorr` leaf's path. The devnet test rebuilds that path from the `2of3` spend alone, then
  spends through it (section 11.1).
- The `shrincs` and `2of3` leaves fall to a flaw in SHRINCS alone, because two SHRINCS keys meet the 2 of 3.

If one algorithm breaks, the network could switch it off with a soft fork (section 4.5). That helps only if
the soft fork activates before attackers strike. Until then, every leaf that relies on the broken algorithm
alone is open. A safe layout puts a SHRINCS signature in every leaf (section 11.7).

### 4.3 *k* of *n* across algorithms

`OP_CHECKSIGADD` adds 1 for each valid signature, whatever its algorithm. The `2of3` leaf above passes with
any two of its three signatures: Schnorr and SHRINCS 1, Schnorr and SHRINCS 2, or both SHRINCS keys. Empty
elements stand in for keys that do not sign. One signature fails, three fail (the script needs exactly two),
and a changed signature fails even next to two valid ones.

To survive a break of either family, every set of *k* keys that meets the threshold must hold both families.
The `2of3` leaf survives a quantum computer, because the Schnorr key alone cannot meet it. It does not survive
a SHRINCS flaw, because its two SHRINCS keys can. A 3 of 4 with two curve keys and two SHRINCS keys survives
both: any three of the four keys include both families.

### 4.4 Adding an algorithm later

- Flags other than `0x01` and `0x02` are reserved. A check with an unknown flag passes consensus with any
  non-empty signature, as Taproot's `OP_SUCCESS` opcodes do. A later soft fork can define, for example, flag
  `0x03` as a new hash-based or lattice scheme. Old nodes accept every block that new nodes accept, so it
  stays a soft fork. No new address type or leaf version is needed.
- That soft fork can set the new check's validation weight. Charging more weight only rejects more spends,
  so it is a soft fork too.
- Policy refuses unknown flags, so nodes do not relay such spends before the meaning is set.
- **Never put an unknown-flag key in a real address.** Until a soft fork defines the flag, anyone can spend
  through that leaf.
- Bitcoin's other upgrade paths stay open: new leaf versions, witness versions 3 to 16 and `OP_SUCCESS`
  opcodes.

### 4.5 Retiring a broken algorithm

- A soft fork can make one flag's checks always fail. Coins whose trees hold another leaf move on through
  that leaf.
- Such a soft fork also freezes every AND leaf that needs the retired flag, hybrid leaves included, unless
  it exempts them. A tree of hybrid leaves alone would then need another way out.
- Coins with only a curve key (P2PK, P2PKH, P2WPKH, P2TR) need a separate migration plan, such as BIP 361's
  proposed sunset. That is a separate and contested decision.

### 4.6 Mix families, not just algorithms

| Family | Examples | Status |
|---|---|---|
| Elliptic curves | ECDSA and Schnorr on secp256k1 | Shor's algorithm breaks them. The NSA advisory lists such curves for replacement. |
| Lattices | ML-DSA (FIPS 204), Falcon | The standard post-quantum signatures. The 30 Nov 2026 quantum result lowers long-term confidence, though its authors call it not practical for ML-DSA's parameters. |
| Hash-based | SHRINCS, SLH-DSA (FIPS 205) | They rest only on hash functions, which Bitcoin already trusts. |

The hybrid leaf pairs a curve with a hash-based scheme. No known attack breaks both families.

### 4.7 What agility costs

| P2MR spend, 1 input and 1 output, leaf at depth 1 | vbytes | Check time |
|---|---:|---:|
| Schnorr leaf (0xc0) | 129 | 27.9 µs |
| SHRINCS, stateful | 254 | 16.3 µs |
| Hybrid Schnorr + SHRINCS, stateful | 279 | 43.9 µs |
| SHRINCS, stateless | 1,562 | 90.9 µs |
| Hybrid Schnorr + SHRINCS, stateless | 1,587 | 123.6 µs |

The hybrid leaf costs 25 vbytes (10%) more than SHRINCS alone.

## 5. Addresses: before and after

The same Schnorr key and the same script tree (section 4.2), encoded each way. These come from the devnet
test's fixed keys. **Their private keys are public: never pay to them.**

| | Type | Example (mainnet form) | Length | What the address holds |
|---|---|---|---:|---|
| Today | P2PKH, legacy | `1Fq2U22fALcWrDXRmSPXLCYR39gmvki4h7` | 34 | A 20-byte hash of the public key |
| Today | P2WPKH, SegWit v0 | `bc1q52n0xeq6gkmzlzu5rzpwpfw40y9d3n4ydfpdf9` | 42 | A 20-byte hash of the public key |
| Today | P2TR, Taproot key path | `bc1pk09y7vw4qfskrnrfxd3y4efvcv07uew58fgvt05mmc8wuwpxvass9eqts3` | 62 | A 32-byte public key (the tweaked key) |
| Today | P2TR, same key and same script tree | `bc1pw3p6nlc74rud09ps5ctvqgadzjzy4rrz23s32j0t9uned2u4qyyq5ttuax` | 62 | A 32-byte public key that also commits to the tree |
| After | P2MR, same script tree | `bc1zdakutugdtg2zukcc8nzqzdtnr7axnpwjx8lp7kkszz36yqzft74qr8vk7l` | 62 | The 32-byte Merkle root of the scripts, and no public key |

On regtest the P2MR address is `bcrt1zdakutugdtg2zukcc8nzqzdtnr7axnpwjx8lp7kkszz36yqzft74qeksl32`, and its
output script is `5220` followed by the root `6f6dc5f1...495faa`.

What changes and what stays:

- **It looks almost the same.** A P2MR address uses bech32m ([BIP 350][bip350]), the same encoding and
  length as Taproot. Only the character after `bc1` changes: `q` is witness version 0, `p` version 1 and
  `z` version 2.
- **It holds something different.** A Taproot address *is* a public key, so a quantum attacker can work on
  it while the coins sit there. A P2MR address is only a hash of the scripts.
- **Today's software can already pay to it.** Bech32m wallets can send to any witness version. Stock v32.1
  decodes `bcrt1z` addresses and relays payments to them. In the devnet test, the stock node pays to the
  P2MR address.
- **Spending needs the upgrade.** Only upgraded nodes enforce the new rules, and only upgraded wallets can
  sign with SHRINCS.
- **A spend shows one leaf.** It reveals one leaf script and a 65-byte control block (four leaves, depth 2).
  The other leaves, and their keys, stay hidden, unless their scripts can be rebuilt from keys the spent
  leaf shows (section 11.1).

## 6. Why this beats the other options

| Option | Safe at rest | Safe when spent | Security rests on | Signature + public key, bytes | Agility |
|---|---|---|---|---:|---|
| Today: P2WPKH (ECDSA) | Until the first spend | No | secp256k1 | about 72 + 33 | One algorithm |
| Today: P2TR (Schnorr) | No | No | secp256k1 | 64 + 32 (the key is the address) | One algorithm |
| BIP 360 alone: P2MR with Schnorr leaves | Yes | No | secp256k1 | 64 + 32 | One algorithm |
| P2MR with ML-DSA-44 (lattice) | Yes | Yes | Structured lattices | 2,420 + 1,312 = 3,732 | One algorithm |
| P2MR with SLH-DSA-SHA2-128s (hash) | Yes | Yes | Hash functions | 7,856 + 32 = 7,888 | One algorithm |
| **This fork: SHRINCS, stateful** | Yes | Yes | SHA-256 only | 548 + 48 = 596 | Flags, AND, OR, *k* of *n*, new flags |
| **This fork: hybrid Schnorr + SHRINCS** | Yes | Yes, unless both break | secp256k1 and SHA-256 | 96 + 596 = 692 | The same |
| **This fork: SHRINCS, stateless fallback** | Yes | Yes | SHA-256 only | 5,777 + 48 = 5,825 | The same |

ML-DSA-44 and SLH-DSA sizes: FIPS 204 and FIPS 205, as listed in the [libbitcoinpqc][libbitcoinpqc]
README. SHRINCS sizes: this code.

Why it wins:

- **The smallest post-quantum option here.** A stateful SHRINCS signature and key take 596 bytes: 6 times
  less than ML-DSA-44 and 13 times less than SLH-DSA-SHA2-128s.
- **No new assumption.** It rests only on SHA-256, unlike lattice schemes.
- **Faster to check than today's signatures.** A stateful SHRINCS check takes 16.3 µs, a Taproot key-path
  check 27.4 µs.
- **Agility built in.** No other option lets one coin combine algorithms, or add new ones later without a
  new address type.
- **Old behaviour unchanged, on the same chain.** See sections 7 and 8.

The trade-offs:

- A stateful SHRINCS spend weighs 2.3 times as much as a Taproot key-path spend (1,016 against 444 weight
  units). A block fits 44% as many.
- Wallets must track their SHRINCS state. A reused state lets anyone forge (section 11.3). The stateless
  fallback is about 10 times larger than a stateful signature.
- Wallets must keep a SHRINCS signature in every leaf. A curve-only leaf undoes the protection (section 11.1).
- The 0xc2 design, the weights and the context string are this prototype's choices, not a finished BIP.

## 7. Same chain: a soft fork, not a new blockchain

**Today's Bitcoin can be adjusted. No new coin, network or blockchain is needed.**

- Bitcoin reserved room for this. Every node today treats a witness version 2 output as "anyone can
  spend", and only policy stops such spends from relaying. Bitcoin Core's own `test/functional/p2p_segwit.py`
  says: "Future segwit versions are non-standard to spend, but valid in blocks." Taproot does the same for
  unknown leaf versions such as 0xc2.
- The new rules only reject spends that old nodes accept. So every block that upgraded nodes accept is valid
  for old nodes too, and old nodes keep following the same chain. SegWit (2017) and Taproot (2021) were soft
  forks too.

| Path | Old nodes | Existing coins | Needed here? |
|---|---|---|---|
| Soft fork (this prototype) | Keep working on the same chain | Stay where they are. Owners move them to P2MR when they choose. | Yes, and it is enough |
| Hard fork | Reject new blocks, so the chain splits unless everyone upgrades | Stay, but on two chains if it splits | No |
| New blockchain | Not involved | Must be swapped or airdropped: a new coin | No |

The tests check the soft-fork property directly:

- `p2mr_pq_tests` checks this rule at 16 places, some in loops over several spends. Each check runs its
  spend under all 256 combinations of eight flags: `TAPROOT`, `P2MR`, `TAPSCRIPT_PQ` and five discourage
  flags. Adding a flag never turns a failure into a success.
- The `p2mr_script_path` fuzz target checks the same on random spends.
- `feature_p2mr_pq.py` mines a P2MR spend with a garbage witness before activation, and shows that a bad
  signature makes a block invalid after it. Then it restarts the node without the new rules, and the node
  loads the same chain.
- `feature_p2mr_pq_devnet.py` runs stock v32.1 next to three upgraded nodes (section 8.4).

Activation on mainnet would need what Taproot needed: a BIP, review, and adoption by miners and nodes.

## 8. Proof

### 8.1 Results of the full test run

The run on 4 Dec 2026 took 3 minutes. Before any step, it checked that the files on the test machine
match the tested tree (`5005e2cb`). Its `src` folder is tree `6926e471`, which `git rev-parse <commit>:src`
shows. The commit after the tested one changes only this README, to add these results. Later commits
changed the docs, comments in the stateful signer and one of its error messages, added a test of BIP 360's
spend vectors, added the license text of BIP 360's test vectors, and added the draft wallet standards. The
end of this section gives their own runs.

| Check | Result |
|---|---|
| Build (Release, GCC 16.2.1) | 0 warnings in the one file this run compiled. The full build before it gave 14, all inside one Boost header from the depends tree |
| Unit test suites (`ctest`): all of Bitcoin Core's plus the new ones | 143 of 143 passed |
| New unit suites: `p2mr_pq_tests`, `p2mr_pq_tests_activation`, `shrincs_tests`, `shrincs_signer_tests` | 43 test cases and 58,148 assertions, all passed |
| Control: the signer with two old behaviours put back. A key with no state file got a new state at counter 0, and the counter could rise without a state | The new signer tests failed, 15 checks in 4 cases, as they must. With the real file back, they passed |
| Fuzzing with libFuzzer, AddressSanitizer and UndefinedBehaviorSanitizer, 60 s per target | `tapscript_pq_eval` 822,746 runs, `p2mr_script_path` 975,619, `shrincs_verify` 438,217, `shrincs_mutate` 219,099, with no crash |
| The C++ SHRINCS code against the reference Python code (section 8.3), 60 s | 60,109 cases, 0 disagreements |
| Functional tests | 15 of 15 runs passed (13 tests, two of them over both P2P transports) |
| The devnet (section 8.4), with stock v32.1 as node 3 | passed |
| Total | 160 passed, 0 failed |

The later commit changed comments and one error message in the stateful signer, and the docs. It changed no
behaviour. Its own run, on 4 Dec 2026, took 5 minutes. It checked that the files on the test machine match
that commit's tree (`83559d0a`), whose `src` folder is tree `c974d97b`. The same lints passed. The build
passed, with 14 warnings, all inside the same Boost header. `shrincs_signer_tests` is the only test that
reaches the changed code: its 16 test cases and 783 assertions passed.

The next commit added BIP 360's spend test vectors, a test case that reads them (section 8.3) and docs. Its
own run, on 4 Dec 2026, took 24 seconds. It checked that the files on the test machine match that commit's
tree (`f2953bf7`), whose `src` folder is tree `dc5dda16`. It also checked that the vector file is BIP 360's
own (git blob `abaf346a`). The same lints passed. The build compiled the three changed files with no
warning. `p2mr_pq_tests`, `p2mr_pq_tests_activation` and `shrincs_signer_tests` passed: 35 test cases and
45,465 assertions. The new case alone passed its 565 assertions. The commit after it changes only this
README, to add these results.

The next commit added the license text of BIP 360's three test vector files (`src/test/data/bip360_LICENSE`)
and docs. The build and the tests do not read that file. The lints check it. Its own run, on 4 Dec 2026, took
8 seconds. It checked that the files on the test machine match that commit's tree (`b3fb864e`), whose `src`
folder is tree `efbc797a`. The same lints passed. The commit after it changes only this README, to add these
results.

The next commits added the three draft wallet standards of section 2.6, with their tests. Their first two
runs, on 4 Dec 2026, failed, and the commit after each run fixes what it found. The first run found four
faults. The tests read a tree's leaves in the wrong order. A unit test compared a finished PSBT input in
memory with a copy read back from its bytes. In the fuzz build, AddressSanitizer stopped two targets inside
`std::stable_sort`. Two tests broke the locale lint. The second run found two faults, both in tests. The
functional test expected a size estimate that Bitcoin Core does not give once a P2MR or Taproot input is
signed. A fuzz check counted key characters that libFuzzer had typed into the descriptor as a quoted key.

The third run, on 4 Dec 2026, took 87 seconds. It checked that the files on the test machine match the
tested tree (`7b2bc59c`), whose `src` folder is tree `5335bf4d`. The lints passed, and the vector script
wrote the three committed vector files again, byte for byte. The build gave 0 warnings. All 146 unit test
suites passed, among them the three new ones: 15 test cases and 4,938 assertions. 10 functional tests,
chosen for the changed descriptor, PSBT and signing code, passed in 11 runs. Eight fuzz targets ran 61
seconds each with no crash: `mocked_mr_descriptor_parse` 448,088 runs, `descriptor_parse` 672,923,
`mocked_descriptor_parse` 886,591, `psbt` 214,832, `shrincs_extkey` 265,224, `pq_leaf_match` 823,510,
`script_sign` 165,767 and `key_io` 1,235,244. It ran no devnet and no differential test, because the drafts
change no checking code. The commit after it changes only this README, to add these results.

### 8.2 Existing behaviour is unchanged

- **The existing tests pass.** All 143 unit suites pass, including `script_tests`, `transaction_tests`,
  `sighash_tests`, `txvalidationcache_tests` and `miniscript_tests`. So do these existing functional
  tests: `feature_block`, `feature_taproot`, `p2p_segwit`, `feature_cltv`, `feature_dersig`,
  `feature_csv_activation`, `mempool_accept`, `mempool_accept_wtxid`, `mempool_dust`, `rpc_blockchain`,
  `rpc_decodescript` and `p2p_invalid_tx`.
- **The new rules are off unless asked for.** They are set to "never" on every network. Without
  `-testactivationheight`, even regtest never applies them, and `getdeploymentinfo` does not list them.
- **The speed is the same, within 1.6%.** `bench_bitcoin` for v32.1 and for this branch, on the same box,
  in alternating rounds, comparing medians:

| Benchmark | v32.1 | This branch | Change |
|---|---:|---:|---:|
| VerifyScriptP2TR_KeyPath | 27.48 µs | 27.39 µs | −0.3% |
| VerifyScriptP2TR_ScriptPath | 49.36 µs | 49.31 µs | −0.1% |
| VerifyScriptP2WPKH | 27.21 µs | 27.18 µs | −0.1% |
| SignTransactionSchnorr | 82.34 µs | 82.15 µs | −0.2% |
| SHA256_32b_SHANI | 54.3 ns | 54.1 ns | −0.4% |
| CheckBlockTest | 713.7 µs | 725.0 µs | +1.6% |
| DeserializeBlockTest | 1.424 ms | 1.418 ms | −0.4% |
| ConnectBlockAllEcdsa | 51.66 ms | 52.20 ms | +1.0% |
| ConnectBlockAllSchnorr | 51.60 ms | 51.80 ms | +0.4% |
| ConnectBlockMixedEcdsaSchnorr | 51.88 ms | 51.68 ms | −0.4% |
| VerifyNestedIfScript | 30.15 µs | 30.44 µs | +1.0% |

Medians of 5 alternating rounds, at least 5 s per benchmark, on 3 Dec 2026. The branch's `bench_bitcoin` was
built that day. Since then, the code these benchmarks run has not changed: later changes touched only start-up
argument checks, a comment, the stateful signer, and a new benchmark of the slowest blocks with its build entry.
Other users' jobs shared the box: its load was between 1.3 and 4 after 9 of
the 10 runs, and 18 after the branch's last run.

The largest change, CheckBlockTest at +1.6%, is in code that this branch does not change, so it shows how
much these runs vary. `VerifyNestedIfScript`, a legacy script of nested `OP_IF`s, was 1.4% and 1.8% slower
in two earlier runs. Those runs used an earlier version of this code, whose new 0xc2 check read a flag from memory for
every opcode. The final code reads that flag once per script, and the benchmark now shows +1.0%. That the change
caused the drop is not proven: the difference is close to the variation between runs.

### 8.3 The new rules work

| Test | What it proves |
|---|---|
| `shrincs_tests` | The C++ SHRINCS code matches the reference test vectors. Every single-bit change to a signature fails. Sizes and the signing context are bound. |
| `shrincs_signer_tests` | The stateful signer never signs with one state counter value twice: not after a crash between saving the state and signing, not when a save fails, not with two signers on one state file in one process or two, not from four threads at once, and not from a corrupt or foreign state file. Only `Generate()` makes a state file, at counter 0. A restored key signs only statelessly (section 11.3). |
| `contrib/p2mr-pq/shrincs-diff` | The C++ SHRINCS code and the reference Python code give the same keys, the same signatures and the same accept or reject, for fresh, mutated and random signatures |
| `p2mr_pq_tests` | P2MR spend rules, 0xc2 rules, hybrid and threshold leaves, validation weights, large-element limits, policy, the signature cache, and the `p2mr` and `pqsig` heights refused off regtest. BIP 360's own construction test vectors: the root, leaf hashes, control blocks, output script and address of each of their 13 script trees. BIP 360's own spend test vectors: 3 signed transactions spend 12 P2MR inputs. Each transaction's hashes, each input's tree, leaf hash and control block, and the signature hash of each of the 9 signed inputs match the vectors, and consensus accepts every input. Consensus refuses each of the 10 invalid spends, for the reason that BIP 360 names. |
| `p2mr_pq_tests_activation` | Block script flags follow the activation heights |
| `shrincs_verify`, `shrincs_mutate` (fuzz) | No input crashes the verifier, and no changed valid signature verifies |
| `tapscript_pq_eval`, `p2mr_script_path` (fuzz) | No large element is ever copied. Without signature checks and large elements, 0xc2 runs exactly like 0xc0. Rule flags only restrict. |
| `feature_p2mr_pq.py` | Activation on regtest. Signatures from the reference Python code verify in the node: stateful, stateless and hybrid. Changed signatures fail in the mempool and in blocks. A one-leaf tree and an undefined flag are spent without a real signature, and a reused SHRINCS state is forged (section 11). |
| `feature_p2mr_pq_devnet.py` | The four-node devnet below, including the weakest-leaf attack path (section 11.1) |

### 8.4 The devnet: three upgraded nodes and stock v32.1

`test/functional/feature_p2mr_pq_devnet.py` starts four real nodes on one machine, connected peer to peer in
a line (3 – 2 – 1 – 0):

| Node | Software | Rules |
|---|---|---|
| 0, 1, 2 | This branch | P2MR and leaf version 0xc2 enforced from block 110 |
| 3 | Stock Bitcoin Core v32.1 | Today's rules |

What it does, in order:

1. **Addresses.** It prints one key and one tree as every address type (section 5). All four nodes decode
   the `bcrt1z` address the same way: witness version 2, with the Merkle root as its program.
2. **Payments.** The stock node pays to the P2MR address six times. Every node relays and confirms the
   payments.
3. **Spends.** After activation, node 0 sends five spends through four leaves of that one address: hybrid,
   SHRINCS stateful, SHRINCS stateless, 2 of 3, and Schnorr in leaf version 0xc0. Each spend reveals only
   its own leaf. The upgraded nodes relay the spends. The stock node refuses them in its mempool, because
   they are non-standard for it, but it accepts the block that node 2 mines. All four nodes reach the same
   tip. The Schnorr spend uses a control block rebuilt from the 2 of 3 spend alone, the path a quantum
   attacker would take (section 11.1).
4. **A soft-fork split.** The stock node mines a block with an invalid SHRINCS signature. The upgraded nodes
   reject it. Node 1 then mines two valid blocks, and the stock node switches to that longer chain. The coins
   the invalid block tried to take stay unspent on all four nodes.

To run it, put a stock v32.1 `bitcoind` in a previous-releases folder:

```
mkdir -p releases/v32.1/bin
cp /path/to/stock-v32.1/bitcoind releases/v32.1/bin/
PREVIOUS_RELEASES_DIR=$PWD/releases build/test/functional/feature_p2mr_pq_devnet.py
```

Without that folder, node 3 runs this branch without activation heights, which applies v32.1's rules to
these outputs.

### 8.5 Run it yourself

```
cmake -B build && cmake --build build -j"$(nproc)"
build/bin/test_bitcoin --run_test=p2mr_pq_tests,p2mr_pq_tests_activation,shrincs_tests,shrincs_signer_tests
build/test/functional/test_runner.py feature_p2mr_pq.py feature_p2mr_pq_devnet.py
build/bin/bench_bitcoin -filter='Shrincs.*|VerifyScriptP2MR.*|WorstBlock.*'
python3 contrib/p2mr-pq/shrincs-diff/shrincs_diff.py --seconds 60
```

Fuzzing needs a libFuzzer build (see [doc/fuzzing.md](doc/fuzzing.md)), then for example
`FUZZ=tapscript_pq_eval build_fuzz/bin/fuzz`.

## 9. Performance and block space

`bench_bitcoin` on an Intel Xeon Platinum 8488C with SHA-NI, 4 pinned cores, on 3 Dec 2026:

| Benchmark | Time |
|---|---:|
| SHRINCS verify, stateful, first signature (548 bytes) | 15.8 µs |
| SHRINCS verify, stateful, balanced depth 10 (693 bytes) | 16.4 µs |
| SHRINCS verify, stateful, depth 255 (4,619 bytes) | 31.2 µs |
| SHRINCS verify, stateless (5,777 bytes) | 97.9 µs |
| VerifyScript, P2TR key path (today) | 27.4 µs |
| VerifyScript, P2MR 0xc0 Schnorr | 27.9 µs |
| VerifyScript, P2MR 0xc2 SHRINCS stateful | 16.3 µs |
| VerifyScript, P2MR 0xc2 SHRINCS stateless | 90.9 µs |
| VerifyScript, P2MR 0xc2 hybrid stateful | 43.9 µs |
| VerifyScript, P2MR 0xc2 hybrid stateless | 123.6 µs |
| SHRINCS sign, stateful | 276 µs |
| SHRINCS sign, stateless | 104 ms |

How many fit in a block of 4,000,000 weight units, for spends with one input and one output:

| Spend | Weight | vbytes | Per block | Per second | Compared with Taproot |
|---|---:|---:|---:|---:|---:|
| P2WPKH (today) | 486 | 122 | 8,230 | 13.7 | 91% |
| P2TR key path (today) | 444 | 111 | 9,009 | 15.0 | 100% |
| P2MR, Schnorr leaf | 513 | 129 | 7,797 | 13.0 | 87% |
| P2MR, SHRINCS stateful | 1,016 | 254 | 3,937 | 6.6 | 44% |
| P2MR, hybrid stateful | 1,116 | 279 | 3,584 | 6.0 | 40% |
| P2MR, SHRINCS stateless | 6,245 | 1,562 | 640 | 1.1 | 7% |
| P2MR, hybrid stateless | 6,345 | 1,587 | 630 | 1.05 | 7% |

Per block is 4,000,000 divided by the weight. Per second divides that by 600, the average block interval.
Real blocks mix transaction types, so these are upper bounds.

- **CPU is not the problem.** By the benchmarks, the signature checks of a block full of stateful SHRINCS
  spends take about 64 ms on one core (3,937 × 16.3 µs). A block full of Taproot key-path spends takes about
  247 ms (9,009 × 27.4 µs).
- **Block space is the cost.** A block fits 44% as many stateful SHRINCS spends as Taproot spends, and 7% as
  many stateless ones.
- **Stateful-first wallets keep it small.** A wallet that uses each address once signs each key once: state
  0, a 548-byte signature. It needs stateless signatures only after a seed restore, or after more signatures
  than its stateful tree holds.

**The slowest blocks an attacker can build.** `src/bench/p2mr_pq_worst_block.cpp` fills a block with the
signature checks that take the most time per byte, and times it:

| Block | Signature checks | Every script, one core | `ConnectBlock`, 3 threads |
|---|---:|---:|---:|
| Schnorr, one 64-byte signature checked again and again (possible today, in leaf 0xc0 too) | 79,869 | 2.24 s | 1.33 s |
| SHRINCS stateful, a 548-byte signature for every check | 7,196 | 0.117 s | 0.052 s |
| SHRINCS stateless, a 5,777-byte signature for every check | 690 | 0.068 s | 0.031 s |

A Schnorr signature is small, so one script can check it again and again: each check costs only 50 bytes. A
SHRINCS signature is over 520 bytes, which no script may copy, so every check needs its own signature. That
is why a block holds about 11 times fewer SHRINCS checks, and why it takes about a nineteenth of the time.
On the one x86 chip measured, the Schnorr check was the slowest per unit of validation weight. So on that
chip, no mix of checks in leaf 0xc2 made a slower block than today's rules allow. The numbers are medians on 4
pinned vCPUs of a shared box, on 3 Dec 2026. [doc/p2mr-pq.md](doc/p2mr-pq.md) has the details.

**Nodes without SHA instructions.** The numbers above use SHA-NI, and SHRINCS spends almost all of its time
in SHA-256. With Bitcoin Core's SSE4 or plain C SHA-256 instead, on the same chip, the SHRINCS blocks took
about 3 times as long: 0.35 s for the stateful one. That is still under a sixth of the 2.2 s of the slowest
Schnorr block. No ARM chip was measured.

Timing this showed a slowdown in v32.1 when it is built with GCC 16. On x86 chips with AVX2 and no SHA-NI,
v32.1 uses an 8-way AVX2 SHA-256 function. Built with GCC 16.2.1, that function returns without
`vzeroupper`. In the benchmark, which forced that choice on this chip, later SSE code then ran 1.6 to 2.7
times slower. The x86_64 Linux `bitcoind` of the official v32.1 release, built with GCC 14, is not affected.
Its Windows and macOS builds were not checked. A one-word change removed the slowdown with GCC 16.2.1, the
only compiler measured. [doc/p2mr-pq.md](doc/p2mr-pq.md) has the measurements. How much it slows a real node
is not measured.

## 10. Can Bitcoin be made substantially faster?

**Not substantially, without trading away security.** The big safe speed-ups are already in v32.1. The next
ones are upstream proposals that are not merged yet.

| Kind of speed | Today | What limits it |
|---|---|---|
| Confirmation time | A block every 10 minutes on average | A consensus rule. Shorter blocks mean more orphaned blocks, which favours big miners. Changing it is a hard fork. |
| Throughput | 4,000,000 weight units per block, about 15 simple Taproot payments a second | A consensus rule. Bigger blocks raise the cost of running a node. Raising it is a hard fork. |
| Instant payments | Lightning, on top of Bitcoin | Lightning channels use curve keys, so they need their own post-quantum upgrade. |
| New-node sync and block checks | Software only, with no consensus change | Reading the coin database from disk, and signature checks |

Already in Bitcoin Core v32.1:

- **assumevalid** skips signature checks for blocks buried under a known-good block, at height 966,143.
- **assumeUTXO** lets a new node start from a coin-set snapshot, up to height 965,000, and checks history in
  the background.
- **Parallel input fetching** ([#35295][pr35295], merged 8 Jul 2026) reads coins on worker threads while a
  block is checked. Its authors report "IBD speedups range from 1.18× to over 3× faster" (their figure, not
  checked).
- Parallel script checks on up to 15 threads, a signature cache, and SHA-256 with SHA-NI and AVX2.

Options to go faster:

| Option | Gain | Cost or risk | Consensus change | Status (checked 3 Dec 2026) |
|---|---|---|---|---|
| Shorter or bigger blocks | Faster or more transactions | Hurts security and decentralisation | Hard fork | Not recommended |
| Lightning | Instant payments with few on-chain signatures | Needs its own post-quantum upgrade | None | Live today |
| SwiftSync | Much faster first sync: blocks are checked in parallel, with a hints file | A new hints file format, still in research | None | BIPs 455–457 open ([bips #2152][bips2152]). Implementation [#34004][pr34004] closed 31 May 2026. No speed figure in the BIP text. Measured here: 1.44 times faster with two fixes, on blocks 0 to 250,009 (below). |
| Batch Schnorr verification | Its authors report "batch verifying Schnorr signatures is 20% faster" (not checked) | New crypto code in a consensus path | None | [secp256k1 #1134][secp1134] open since Aug 2022; [#29491][pr29491] experimental and open |
| Stateful-first post-quantum wallets | About 6 times more post-quantum spends per block than stateless (3,937 against 640) | Wallets must never reuse a signing state | None: wallet behaviour | This design already favours it |

**The recommendation.** Keep the 10-minute block and the block weight. Make post-quantum wallets
stateful-first, as this design does. For node speed, SwiftSync has the biggest upside. The nine commits of
#34004 are ported onto v32.1 in the branch `swiftsync`. Up to the height of its hints file, that code never
looks up a spent coin and writes no undo data. It also skips the script, amount and sigops checks there, so
it checks less than assumevalid does, and it needs `-prune`. The code lives in the `swiftsync` branch, not
in this one.

**SwiftSync against v32.1 (measured 3 Dec 2026).** Each run synced a new pruned node from a local peer, from
block 0 to mainnet block 250,009:

- The machine: 6 pinned vCPUs of a 16-vCPU box (Intel Xeon Platinum 8488C, 61 GiB of memory). The syncing
  node and the peer shared those 6 vCPUs. Other jobs shared the box, whose load went from 1.3 up to 12.5.
- The peer: an unpruned v32.1 node at height 250,009. It gave the reference coin set, and the SwiftSync
  build's `generatetxohints` RPC made the hints file from it.
- Every run used `-prune=550`, `-dbcache=450` and `-assumevalid` set to block 250,009.
- Three builds, three rounds each, in a different order each round. All nine runs ended with the reference
  coin set (`gettxoutsetinfo`, `hash_serialized_3`).

| Build | Time to block 250,009 (median) | The three runs | CPU time (median) | Data written |
|---|---|---|---|---|
| v32.1 | 258 s | 265, 248 and 258 s | 400 s | 16.2 GB |
| SwiftSync | 220 s, 1.17 times faster | 202, 236 and 220 s | 434 s | 12.4 GB |
| SwiftSync, v32.1's input prefetcher off | 169 s, 1.52 times faster | 165, 173 and 169 s | 204 s | 12.4 GB |

What the runs showed:

- **v32.1's input prefetcher works against SwiftSync.** The prefetcher ([#35295][pr35295]) reads the coins a
  block spends before the block is checked. SwiftSync never reads them, so that work is wasted, and the
  prefetcher's check that every input it fetched was used fails. Each SwiftSync run with the prefetcher on
  logged "input prevout prefetch queue was not fully consumed" 4,113 times before the log limiter cut it
  off. A debug build stops at that failed `Assume`. With the prefetcher off (`-prevoutfetchthreads=0`),
  SwiftSync was 1.52 times faster than v32.1 and used half its CPU time.
- **A SwiftSync node fails its next start.** At start-up, Bitcoin Core undoes its last 6 blocks with their
  undo data as a check (`-checklevel=3`, the default). SwiftSync wrote no undo data, so all six SwiftSync
  runs stopped with "Corrupted block database detected". With `-checklevel=2` they started, with the right
  coin set. For the same reason, the node cannot undo those blocks in a reorg, so a hints file must stop well
  below the chain tip.
- **About 10 s of the gap is not SwiftSync's own saving.** From block 247,532 on, v32.1 checks signatures
  again, because those blocks are less than two weeks of work below the best header. SwiftSync skips those
  checks below its hints height. From block 247,532 to 250,009, v32.1 took 14 to 15 s and SwiftSync 3.4 to
  4.8 s.
- **One machine, one stretch of the chain.** Blocks 0 to 250,009 are small. Later blocks are larger and
  spend more inputs, and this benchmark does not cover them.

**After the fixes (4 Dec 2026).** The branch `swiftsync` now also has these changes:

- Below the hints height, the node no longer starts the input prefetcher for a block.
- The start-up check stops at the first block without undo data, and the node starts. It stops there
  only when SwiftSync built this coins database and the block is at or below the hints height. The node
  records that height in the coins database before SwiftSync writes its first coin. Without that record,
  the check works as in v32.1, so lost undo data anywhere else is still reported as corruption.
- A hints file that does not match a block makes the node stop with an error. Before, a block with more
  outputs than its hints threw an exception that the network code caught. The node then stayed on that
  block: in our test it neither stopped nor moved on within 60 s. The port's own test for a bad hints file
  could not reach that step on v32.1, for an unrelated reason in that test.
- Until the hints height, the node checks no block template (`generateblock`, `getblocktemplate`
  proposals). Before, such a check could change SwiftSync's running total, and so make the node stop at
  the hints height. This was found by reading the code and not reproduced.

The same benchmark ran again on 6 pinned vCPUs of the same box, with three rounds. Other jobs took the box's
load from 1.9 to 26.7.

| Build | Time to block 250,009 (median) | The three runs | CPU time (median) | Data written |
|---|---|---|---|---|
| v32.1 | 258 s | 258, 263 and 253 s | 385 s | 16.2 GB |
| SwiftSync with the fixes | 179 s, 1.44 times faster | 163, 254 and 179 s | 215 s | 12.4 GB |
| The same, prefetcher off | 169 s, 1.52 times faster | 169, 178 and 167 s | 208 s | 12.4 GB |

- No run logged the prefetch warning. On 3 Dec, each SwiftSync run with the prefetcher on logged it 4,113
  times.
- All nine nodes restarted with the default `-checklevel=3` and had the reference coin set. On the six
  SwiftSync nodes, the check stopped at block 250,009, which has no undo data.
- This sync ends at the hints height, so the fixed build never starts the prefetcher, and its two rows do
  the same work. Their runs overlap, apart from the 254 s run. During that run other jobs raised the box's
  load from 17 to 27.
- These runs had the first two changes, the second in an earlier form that looked at the block's parent
  and at block 1. The later ones add a count of each block's outputs, checks that run only for block
  templates and at start-up, and the record of the hints height. They were not timed. Nor were the two
  changes below that refuse a snapshot and erase a stale record. They run only in `loadtxoutset` and at the
  genesis block.
- **A stop during SwiftSync.** A review found by reading the code that a node stopped below the hints
  height could not finish its sync. Its coins on disk hold only the outputs that are still unspent at the
  hints height, and after a restart SwiftSync is off. A probe on the earlier code showed it: a node stopped
  at block 220, with a hints file for block 300, rejected the next valid block with
  `bad-txns-inputs-missingorspent` and stayed at block 220. Now such a node refuses to start: "SwiftSync
  stopped at height 220, before its hints height 300, so the coins database is incomplete. Please restart
  with -reindex". A restart with `-reindex` runs SwiftSync again from genesis. `feature_swiftsync.py`
  tests the refusal, with and without `-utxohints`, and the reindex after it. `-reindex` reads the block
  files from `blk00000.dat` up to the first missing one. So once automatic pruning (`-prune=550` or more,
  as in the benchmark) has deleted the first block file, `-reindex` downloads the whole chain again. Bitcoin
  Core's messages about indexes on a pruned node say the same. The start-up error also names
  `-reindex-chainstate`, but prune mode refuses that option.
- **A snapshot during SwiftSync.** A review found by reading the code that `loadtxoutset` during a
  SwiftSync run made the node call a good snapshot invalid and stop. The snapshot becomes the node's main
  chainstate, and SwiftSync's chainstate checks it in the background. Below the hints height, SwiftSync
  stores only the outputs that are still unspent at the hints height. So when one of the snapshot's outputs
  is spent before the hints height, the two coin sets differ. A probe on the earlier code showed it: a node
  at block 220, with a hints file for block 350, loaded regtest's snapshot of block 299. When its SwiftSync
  chainstate reached block 299, it logged "failed to validate the -assumeutxo snapshot state", and the node
  stopped. Now the node refuses `loadtxoutset` until it reaches the hints height: "Cannot load a snapshot
  while SwiftSync is running". `feature_swiftsync_assumeutxo.py` tests the refusal. It then completes
  SwiftSync and checks that the node holds the same coins as a full node.
- **Do not call `loadtxoutset` during a SwiftSync run anyway.** The refusal starts when the node connects
  the genesis block with its hints file. A node can load a snapshot before that only if it already has the
  headers up to the snapshot's block, for example from `-loadblock` with a file that lacks the genesis
  block. That node would stop as above, and then refuse to start until `-reindex`. A review found this by
  reading the code. It was not run.
- **A crash before the first coins are written.** The node records the hints height before SwiftSync
  writes its first coin. A node that crashed in between kept that record. If it then started without
  `-utxohints`, it synced normally, but a later restart below the old hints height was refused. Now a sync
  without SwiftSync that starts at the genesis block erases the record. `feature_swiftsync.py` tests it.

**SwiftSync's trust model.** The hints file is untrusted input. A wrong file makes the node stop with an
error, at the first block that its hints do not fit or at the hints height. It cannot give the node a wrong coin set, except by a chance of about 1 in 2^64:
the check adds up 64-bit SipHash values under a random key that each node picks for itself
(`SaltedOutpointHasher`). Below the hints height, the port trusts the chain for amounts and scripts, which
is more trust than assumevalid asks for.

## 11. Security review: can this be exploited?

**The answer.** This review found no bug in the new consensus code that lets anyone steal coins, crash a
node or split the chain. The dangers sit in how wallets use these tools. Five wallet mistakes make the
protection useless, and tests show four of them at work. SHRINCS itself is young, so its strength is the
sixth point.

| # | Danger | What goes wrong | Result | Proof |
|---|---|---|---|---|
| 11.1 | A curve-only leaf in a P2MR tree | A quantum computer spends through it once its script and path are known | Coins lost | The devnet rebuilds such a leaf's path from another spend |
| 11.2 | A 0xc2 leaf in Taproot | The Taproot output is a public key, so a quantum computer uses the key path | No protection | [BIP 341][bip341] |
| 11.3 | A reused SHRINCS state | Signatures from one state let anyone forge another | Coins lost | `feature_p2mr_pq.py` forges a theft that the node mines |
| 11.4 | A one-leaf P2MR tree | BIP 360 makes depth zero anyone-can-spend | Coins lost | `feature_p2mr_pq.py` spends one with no signature |
| 11.5 | An undefined algorithm flag | Any non-empty signature passes | Coins lost | `feature_p2mr_pq.py` mines a spend with a 1-byte signature |
| 11.6 | SHRINCS's own strength | A young design at the 128-bit level, resting on SHA-256 | Low risk today | The spec's own figures |

### 11.1 An address is only as safe as its weakest leaf

- With several leaves (OR), the spender picks the leaf. So does an attacker.
- A leaf that needs only curve signatures falls to a quantum computer. The attacker needs that leaf's
  script and the hashes of its Merkle path. Shor's algorithm then turns the public key into the private key.
- An attacker can learn the script and the path in three ways:
  - a spend through another leaf that shows the same key, while the address still holds coins;
  - a descriptor or extended public key held by a watch-only wallet, a coordinator or a backup;
  - the owner's own spend in the mempool, which the attacker then races.
- **The proof.** In the devnet tree, the `2of3` spend shows the Schnorr key. Its control block holds the
  hash of the `schnorr` leaf and of the tree's other half. `feature_p2mr_pq_devnet.py` rebuilds the
  `schnorr` leaf's script and control block from that one spend, and checks them against the real tree.
  Then it spends another coin of the same address through them. Only the Schnorr private key was secret.
- The same rule holds inside a leaf. In a *k*-of-*n* leaf, curve keys alone must never reach *k*.

### 11.2 A 0xc2 leaf in Taproot gives no quantum protection

- The 0xc2 draft allows its leaves in Taproot script paths, so this prototype does too.
- A Taproot output is a tweaked public key ([BIP 341][bip341]). A quantum computer computes its private key
  and spends through the key path. It needs neither the internal key nor the script tree, so an unspendable
  internal key does not help.
- A SHRINCS leaf in Taproot protects coins only if a later soft fork turns Taproot key-path spends off. No
  such soft fork is part of this prototype.
- **Rule:** keep post-quantum coins in P2MR.

### 11.3 A reused SHRINCS state lets anyone forge

- A stateful SHRINCS signature is a one-time signature. It shows each of its 32 hash chains at a position
  that the signed message picks. Anyone can hash a chain forward from there, but never back.
- With one signature per state, a forger must match all 128 bits of the digest. Two messages signed with
  one state show every chain from the lower of their two positions. A forger then needs only a digest whose
  digits all sit at or above those positions.
- The work a forgery needs, counted exactly over 400 random sets of signatures, with the rule that the
  digits always sum to 240:

  | Signatures made with one state | Median grinds to forge | 10% to 90% of cases |
  |---:|---:|---:|
  | 1 | 2^128 | 2^128 |
  | 2 | 2^38.4 | 2^33.5 to 2^44.4 |
  | 3 | 2^24.5 | 2^21.1 to 2^28.8 |
  | 4 | 2^18.3 | 2^15.6 to 2^21.4 |

  One grind is one SHA-256 compression. At the 54 ns per compression measured on the test box, 2^38.4
  grinds take about 5 hours on one core, and about a minute on 300 cores (estimate, not run).
- **The proof.** `feature_p2mr_pq.py` signs a payment and three fee bumps with one state, as a buggy
  wallet would. From those four public signatures alone, it forges a fifth that pays someone else. The node
  accepts the forgery as a replacement and mines it. The test logs how many grinds the forgery took
  (`FORGERY` in its log).
- Common ways a wallet reuses a state:
  - restoring a seed backup or an old copy of its files;
  - signing with one key on two devices;
  - a fee bump that signs a changed transaction with the same state;
  - two inputs of one key signed with the same state.
- **Rules**, from the spec's "On Managing State": store the next state before you release a signature.
  Never back the state up or restore it. Never sign two transactions at once. After any restore, sign
  stateless only. Keep the state where it cannot be rolled back or changed, such as a secure element or a
  TPM. In a hybrid leaf, a state mistake costs nothing while Schnorr holds, because the
  attacker still needs the Schnorr signature.
- **A signer that keeps these rules but the last.** `shrincs::StatefulSigner` (`src/common/shrincs_signer.h`)
  gives every signature a new state, so a fee bump or a second input of the same key gets its own. It saves
  the next state before it signs. It allows one signer per state file, in one process or across processes.
  Only a key it made itself signs statefully: `Generate()` makes the key from fresh randomness and saves its
  state before it returns the key. Nothing gives an existing key a new state, so a restored key signs only
  statelessly. It also signs only statelessly when its state file is corrupt or made for another key, or
  when a save fails. `shrincs_signer_tests` tries to make it reuse a state in each of those ways. It cannot
  notice an old copy of its state file put back in place, for example from a backup, a disk or virtual
  machine snapshot, or a cloud sync folder, or a copy used on a second device. Nor can it notice two names
  for one state file: a hard link, a bind mount, or, in one process, two spellings that differ only in
  letter case on a file system that ignores case (the default on macOS and Windows). And it keeps its state
  in a plain file, which the spec calls unprotected storage. So a wallet must never back up, restore or copy
  the state file.

### 11.4 A one-leaf P2MR tree is anyone-can-spend

- [BIP 360][bip360] (version 0.12.0, 18 Jun 2026) says "script trees of depth 0 - those with a single leaf
  script - are considered anyone-can-spend in P2MR". The node follows it. The text is unchanged in version
  0.12.1, whose changelog lists only examples and test vectors.
- Anyone who has seen the leaf script can spend the coins, with no signature and no quantum computer.
  Policy refuses to relay such spends, so the owner can only hand the spend to a miner, who can keep it.
- **The proof.** In `feature_p2mr_pq.py` the one leaf names a SHRINCS key. Its spend holds only the script
  and a 1-byte control block, with no signature, and block 160 confirms it.
- **Rule:** every P2MR tree needs at least two leaves. A wallet that wants one hybrid leaf adds a second,
  unspendable leaf, which adds 32 bytes to each spend.

### 11.5 An undefined algorithm flag is anyone-can-spend

- A check with a flag other than `0x01` and `0x02` passes with any non-empty signature. That keeps room for
  future algorithms (section 4.4). Policy refuses such spends, but a miner can include them.
- **The proof.** `feature_p2mr_pq.py` mines a spend of a flag-`0x03` key with a 1-byte signature.
- **Rule:** wallets use only defined flags. The 0xc2 draft says the same.

### 11.6 How strong SHRINCS is

- **A young design.** Its stateless half runs the SLH-DSA algorithms of FIPS 205 with a smaller,
  non-standard parameter set: 2^40 signatures per key instead of 2^64. Its stateful half, WOTS+C in a
  flexible XMSS tree, is newer still. Neither has had the years of public review that standard SLH-DSA had.
  The hybrid leaf covers this risk while Schnorr holds. Once large quantum computers exist, a SHRINCS flaw
  would expose coins that rely on SHRINCS alone.
- **The 128-bit level.** SHRINCS targets NIST category 1, in the spec's words "128 bits of classical and 64
  bits of quantum security". The 64 bits come from Grover's search, whose 2^64 steps must run one after
  another. NIST rates this level like AES-128, and SLH-DSA-128 uses it too. More margin would need much
  larger signatures.
- **SHA-256 is shared.** SHRINCS, the P2MR tree, the signature hash and BIP 340 all rely on SHA-256. Mixing
  signature families cannot cover a SHA-256 break, which would also break mining.
- **The stateless budget.** 2^40 signatures per key is about a trillion. No real key comes near it.

### 11.7 A safe layout for a post-quantum address

1. Every leaf needs a SHRINCS signature. A hybrid leaf for daily spends, plus a second hybrid leaf with
   backup keys, covers both families.
2. No curve-only leaf, and no *k*-of-*n* leaf that curve keys alone can meet.
3. At least two leaves (section 11.4).
4. P2MR, not Taproot (section 11.2).
5. Stateful signatures follow the state rules (section 11.3).
6. Only defined algorithm flags (section 11.5).
7. No payments to 0xc2 leaves until the `pqsig` rules are active. Until then, a 0xc2 leaf counts as an
   unknown leaf version, which anyone can spend, even inside an active P2MR output (`ExecuteTapLeaf` in
   `src/script/interpreter.cpp`).

### 11.8 Smaller points

- **Data in the witness.** Policy accepts 0xc2 stack items of up to 6,000 bytes even when the script only
  drops them. That is one more way to put data in the witness, at the same weight cost as today's ways. It
  cannot take coins.
- **A swapped Schnorr half.** Someone who holds the Schnorr private key could swap the Schnorr signature in
  a hybrid spend for another valid one. The transaction id stays the same, so the payment does not change.
  The spec explains why this does not matter for Bitcoin.
- **Privacy.** A stateful signature shows how many signatures its key made before.
- **Old nodes.** A node that does not upgrade accepts any P2MR spend. Anyone who receives P2MR payments
  needs an upgraded node, as with Taproot in 2021.

### 11.9 What the review checked in the code

| Area | What was checked | Where | Result |
|---|---|---|---|
| SHRINCS verifier | The exact length is checked first, then each field. The leaf index must fit the leaf depth. | `Verify` and `FxmssPubkeyFromSig` in `src/crypto/shrincs.cpp` | No read outside the signature. A bad length fails before any hashing. |
| Signature and hashtype | A SHRINCS signature has its exact size, or one more byte for a hashtype that must not be 0x00. The hashtype goes into the signature hash. | `CheckTapscriptPQSignature` in `src/script/interpreter.cpp` | Each signature parses one way only, so nobody else can change its hashtype byte or its length. |
| Domain separation | The flag is BIP 342's `key_version`. The leaf version is in the leaf hash. SHRINCS signs under the context `bitcoin-tx`. The cache salt is `'Q'`. | `SignatureHashSchnorr`, `src/script/sigcache.cpp` | A signature cannot pass for another algorithm, leaf or purpose. |
| Large witness items | Only `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, `OP_CHECKSIGADD`, `OP_DROP`, `OP_2DROP`, `OP_NIP` and `OP_SIZE` may touch an item over 520 bytes. | `TapscriptPQOperandsAllowed` | A script cannot copy, hash or compare such an item. |
| CPU per block | This code's worst cases are 514 compressions for a stateful check and 2,797 for a stateless one, for a 32-byte message and a context of up to 255 bytes (the spec's 509 and 2,792 assume an empty context). The constants round them up to 520 and 2,800, and the weights 210 and 1,100 cover those at 50 weight per 128 compressions. Each SHRINCS check needs its own item of at least 548 bytes. | The `static_assert`s next to `EvalChecksigTapscriptPQ`, and `src/bench/p2mr_pq_worst_block.cpp` | Measured (section 9): the slowest block of SHRINCS checks takes 0.117 s on one core. Today's slowest block of Schnorr checks takes 2.24 s. |
| Control block | Its size is 1 + 32*m* with *m* up to 128, its low bit is set, and the root must match. | The P2MR branch of `VerifyWitnessProgram` | As BIP 360 says |
| Soft fork | The spends of 16 checks, some looping over several spends, each under all 256 combinations of eight flags: `TAPROOT`, `P2MR`, `TAPSCRIPT_PQ` and five discourage flags | `p2mr_pq_tests` | Adding a flag never accepts a spend that was rejected. |
| Regtest only | `-testactivationheight=p2mr@…` and `pqsig@…` on every network | `p2mr_pq_tests` | Testnet3, testnet4 and signet refuse both names, and mainnet refuses `-testactivationheight` altogether, so the new rules can only run on regtest. |
| Reference match | Test vectors from the reference code at `ab78e53e`, the same commit as the spec read for this review | `shrincs_tests` | They match. |
| BIP 360 match | BIP 360's own construction and spend test vectors, from bitcoin/bips at `78255e0e` | `p2mr_pq_tests` | They match. Each invalid spend fails for the reason that BIP 360 names. For an empty witness, this code gives the same error as for a witness of one element. Error codes are not consensus. |
| Fuzzing | Four targets, 60 s each in the full test run: 0.2 to 1.0 million runs per target (section 8.1) | `src/test/fuzz/` | No crash |

### 11.10 Not checked yet

- The repository's author has reviewed the code. No outside Bitcoin developer or cryptographer has
  reviewed it. An AI coding agent wrote it. A separate AI review agent ran a security audit of its first
  version (full mode, quick profile) on 3 Dec 2026. It
  found no way to steal coins, crash a node or split the chain. Its three low findings are fixed: two
  wording errors, and test networks that accepted the `p2mr` and `pqsig` heights. On 4 Dec 2026 it reviewed
  the change that added the stateful signer, and audited it the same way after the merge. Its two low
  findings are fixed: a stale results section in this README, and a new state file for a key that had
  already signed started its counter at 0. Now only a key the signer makes itself signs statefully, as the
  spec requires. The audit found nothing new.
- The differential test against the reference code runs for 60 s in each merge run. A long run on 4 Dec
  2026 compared 7,104,836 cases in 55 minutes on 12 cores and found no disagreement. Its 7,101,288 verify
  cases were 236,461 valid signatures, stateful and stateless, each with its mutations, and 472,922 random
  signatures. It also compared 3,512 leaf selections, 13 key generations and 23 signatures. The SHRINCS
  code has not changed since. The reference is one implementation: no other one, such as libshrincs, was
  compared.
- The slowest blocks were timed on one machine only. Without SHA instructions, they were timed on the same
  x86 chip with Bitcoin Core's slower SHA-256 code. No ARM chip was measured.
- The SHRINCS code is not constant-time and does not wipe its own copies of secrets. No outside reviewer
  has checked the stateful signer, and no wallet uses it.
- SHRINCS's security proofs are the spec's. This review did not redo them.

## 12. Limits and open questions

- **Regtest only, not reviewed by experts.** Bitcoin Core's developers have not reviewed this code. An AI
  coding agent wrote it, the repository's author reviewed it, and a separate AI review agent audited its
  first version (section 11.10).
- **A stateful signer, but no wallet.** `src/common/shrincs_signer.h` keeps a key's state by the spec's
  rules, except that its storage is a plain file (section 11.3). No outside reviewer has checked it, no wallet
  uses it, and the SHRINCS code under it is not constant-time. A wallet must never restore its state from a
  backup: an old state reuses one-time keys, and the spec forbids it. Only the secret key is backed up.
- **Draft wallet standards, no wallet.** The `mr()` descriptors, PSBT fields and SHRINCS derivation of
  section 2.6 are drafts written for this prototype, not BIPs. The node's descriptor and PSBT RPCs use them,
  and those RPCs sign SHRINCS statelessly only. No wallet RPC creates, tracks or spends P2MR outputs.
  `analyzepsbt` reads a P2MR input as it reads a Taproot input. While signatures are missing, it names the
  updater as the next role, not the signer. Once all signatures are in, it gives no size estimate.
- **Prototype choices.** The 0xc2 design, the weights (210 and 1,100), the context string `bitcoin-tx` and
  `key_version` = algorithm flag are this prototype's choices. CHECKSIGMUX sets `key_version` to the flag
  too. See "Deviations from the drafts" in [doc/p2mr-pq.md](doc/p2mr-pq.md).
- **A changing draft and a shared leaf version.** The 0xc2 draft is now CHECKSIGMUX, which differs from this
  prototype and still has open issues, and BIP 441 also uses leaf version 0xc2 (section 2.2).
- **Exposed and lost coins.** A soft fork cannot protect coins whose keys are already public, or coins whose
  keys are lost. BIP 361 proposes a sunset for old signatures, which is a separate decision.
- **Other layers.** Lightning and other protocols need their own post-quantum upgrades.
- **Fees.** Post-quantum spends are larger, so a payment costs more block space unless wallets stay
  stateful-first.
- **Mainnet.** Activation would need a BIP process and broad agreement.

## 13. Where everything is

| Path | What |
|---|---|
| [doc/p2mr-pq.md](doc/p2mr-pq.md) | The full rules, weights, sizes, benchmarks and deviations from the drafts |
| `src/crypto/shrincs.h`, `src/crypto/shrincs.cpp` | SHRINCS: verify, key generation and signing |
| `src/common/shrincs_signer.h`, `src/common/shrincs_signer.cpp` | A SHRINCS signer that keeps its state counter in a file, by the spec's state rules except the storage rule |
| `src/script/interpreter.cpp`, `src/script/interpreter.h` | The P2MR and leaf version 0xc2 rules |
| `src/script/sigcache.cpp` | The signature cache entry for SHRINCS (salt `'Q'`) |
| `src/policy/policy.cpp`, `src/policy/policy.h` | Policy: when the new spends are standard |
| `src/consensus/params.h`, `src/kernel/chainparams.cpp`, `src/deploymentinfo.cpp`, `src/validation.cpp` | The `p2mr` and `pqsig` deployments and their script flags |
| `src/test/p2mr_pq_tests.cpp`, `src/test/shrincs_tests.cpp`, `src/test/shrincs_signer_tests.cpp` | Unit tests |
| `src/test/fuzz/shrincs.cpp`, `src/test/fuzz/tapscript_pq.cpp` | Fuzz targets |
| `test/functional/feature_p2mr_pq.py`, `test/functional/feature_p2mr_pq_devnet.py` | Functional tests and the devnet |
| `test/functional/test_framework/shrincs.py` | The reference SHRINCS code, unchanged below its header, from commit `ab78e53e` |
| `src/bench/shrincs.cpp`, `src/bench/p2mr_pq_worst_block.cpp` | Benchmarks, and the slowest blocks of signature checks |
| `contrib/p2mr-pq/gen_shrincs_vectors.py` | Makes `src/test/data/shrincs_vectors.json` from the reference code |
| `src/test/data/bip360_p2mr_construction.json`, `src/test/data/bip360_p2mr_pqc_construction.json`, `src/test/data/bip360_p2mr_spending.json`, `src/test/data/bip360_LICENSE` | BIP 360's construction and spend test vectors, byte for byte from `bip-0360/ref-impl/common/tests/data` in bitcoin/bips at commit `78255e0e`. They are under BIP 360's BSD-3-Clause license, whose text is in `bip360_LICENSE`. The two construction files are the same there as at `7f62087e`, where this project first took them |
| `contrib/p2mr-pq/shrincs-diff/` | The differential test of the C++ SHRINCS code against the reference code |
| [doc/p2mr-wallet/](doc/p2mr-wallet/) | The three draft wallet standards of section 2.6 |
| `src/script/shrincs_derivation.h`, `src/script/shrincs_derivation.cpp` | SHRINCS key derivation from a seed, and the `sprv`/`tspr` strings |
| `src/script/descriptor.cpp`, `src/script/sign.cpp`, `src/psbt.h`, `src/psbt.cpp` | `mr()` descriptors, P2MR signing and the PSBT fields |
| `src/test/shrincs_derivation_tests.cpp`, `src/test/p2mr_descriptor_tests.cpp`, `src/test/p2mr_psbt_tests.cpp` | Unit tests of the wallet drafts |
| `test/functional/rpc_p2mr_wallet.py` | Functional test of the wallet drafts through the node's RPCs |
| `src/test/fuzz/shrincs_derivation.cpp`, and new targets in `src/test/fuzz/descriptor_parse.cpp` and `src/test/fuzz/tapscript_pq.cpp` | Fuzz targets of the wallet drafts: `shrincs_extkey`, `mocked_mr_descriptor_parse`, `pq_leaf_match` |
| `test/functional/test_framework/p2mr_wallet.py`, `contrib/p2mr-wallet/gen_vectors.py` | A separate Python implementation of the drafts, and the script that makes `src/test/data/shrincs_derivation.json`, `p2mr_descriptors.json` and `p2mr_psbt.json` from it |

Every change sits on Bitcoin Core v32.1, commit `f0de87f040621468b956f01f526a43a010310501`, and
`git diff f0de87f040` shows them all. The branch `swiftsync` holds the SwiftSync port of section 10, also on
v32.1.

Licenses: this project's own code is under the MIT license in [COPYING](COPYING), as Bitcoin Core is. The
three BIP 360 test vector files are under BSD-3-Clause, with the license text in
[src/test/data/bip360_LICENSE](src/test/data/bip360_LICENSE). The reference SHRINCS code in
`test/functional/test_framework/shrincs.py` is "CC0-1.0 or MIT", and is used here under MIT.

## 14. Sources

- BIP 360, Pay-to-Merkle-Root: [bip-0360][bip360]. BIP 361, post-quantum migration: [bip-0361][bip361].
- BIP 340, 341, 342 and 350: [Schnorr][bip340], [Taproot][bip341], [Tapscript][bip342], [bech32m][bip350].
- SHRINCS: [Delving Bitcoin thread][shrincs-delving] and [reference code][shrincs-repo].
- CHECKSIGMUX: [shrincs-bip pull request #76][checksigmux], merged as commit `5fda7f96`. Great Script
  Restoration: [BIP 441][bip441].
- NSA [press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/),
  [advisory PP-26-4956](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
  and the [joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities).
- Anthropic's [lattices README](https://github.com/anthropics/formal-math/tree/main/lattices) and
  [VentureBeat's report](https://venturebeat.com/security/nsa-cites-ai-discoveries-in-encryption-warning-as-a-cryptographer-says-the-threat-may-not-require-quantum-computers).
- Readings: [Filippo Valsorda](https://words.filippo.io/nsa-advisory/) and
  [Adam Back via BeInCrypto](https://beincrypto.com/adam-back-nsa-advisory-bitcoin-quantum/).
- Signature sizes: [libbitcoinpqc][libbitcoinpqc].
- Speed: [#35295][pr35295], [#34004][pr34004], [bips #2152][bips2152], [secp256k1 #1134][secp1134],
  [#29491][pr29491].

[bip340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
[bip341]: https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
[bip342]: https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki
[bip350]: https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki
[bip360]: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
[bip361]: https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki
[bip441]: https://github.com/bitcoin/bips/blob/master/bip-0441.mediawiki
[shrincs-delving]: https://delvingbitcoin.org/t/2158
[shrincs-repo]: https://github.com/SHRINCS/shrincs-bip
[checksigmux]: https://github.com/SHRINCS/shrincs-bip/pull/76
[libbitcoinpqc]: https://github.com/cryptoquick/libbitcoinpqc
[pr35295]: https://github.com/bitcoin/bitcoin/pull/35295
[pr34004]: https://github.com/bitcoin/bitcoin/pull/34004
[pr29491]: https://github.com/bitcoin/bitcoin/pull/29491
[bips2152]: https://github.com/bitcoin/bips/pull/2152
[secp1134]: https://github.com/bitcoin-core/secp256k1/pull/1134

---

Bitcoin Core integration/staging tree
=====================================

https://bitcoincore.org

For an immediately usable, binary version of the Bitcoin Core software, see
https://bitcoincore.org/en/download/.

What is Bitcoin Core?
---------------------

Bitcoin Core connects to the Bitcoin peer-to-peer network to download and fully
validate blocks and transactions. It also includes a wallet and graphical user
interface, which can be optionally built.

Further information about Bitcoin Core is available in the [doc folder](/doc).

License
-------

Bitcoin Core is released under the terms of the MIT license. See [COPYING](COPYING) for more
information or see https://opensource.org/license/MIT.

Development Process
-------------------

The `master` branch is regularly built (see `doc/build-*.md` for instructions) and tested, but it is not guaranteed to be
completely stable. [Tags](https://github.com/bitcoin/bitcoin/tags) are created
regularly from release branches to indicate new official, stable release versions of Bitcoin Core.

The https://github.com/bitcoin-core/gui repository is used exclusively for the
development of the GUI. Its master branch is identical in all monotree
repositories. Release branches and tags do not exist, so please do not fork
that repository unless it is for development reasons.

The contribution workflow is described in [CONTRIBUTING.md](CONTRIBUTING.md)
and useful hints for developers can be found in [doc/developer-notes.md](doc/developer-notes.md).

Testing
-------

Testing and code review is the bottleneck for development; we get more pull
requests than we can review and test on short notice. Please be patient and help out by testing
other people's pull requests, and remember this is a security-critical project where any mistake might cost people
lots of money.

### Automated Testing

Developers are strongly encouraged to write [unit tests](src/test/README.md) for new code, and to
submit new unit tests for old code. Unit tests can be compiled and run
(assuming they weren't disabled during the generation of the build system) with: `ctest`. Further details on running
and extending unit tests can be found in [/src/test/README.md](/src/test/README.md).

There are also [regression and integration tests](/test), written
in Python.
These tests can be run (if the [test dependencies](/test) are installed) with: `build/test/functional/test_runner.py`
(assuming `build` is your build directory).

The CI (Continuous Integration) systems make sure that every pull request is tested on Windows, Linux, and macOS.
The CI must pass on all commits before merge to avoid unrelated CI failures on new pull requests.

### Manual Quality Assurance (QA) Testing

Changes should be tested by somebody other than the developer who wrote the
code. This is especially important for large or high-risk changes. It is useful
to add a test plan to the pull request description if testing the changes is
not straightforward.

Translations
------------

Changes to translations as well as new translations can be submitted to
[Bitcoin Core's Transifex page](https://explore.transifex.com/bitcoin/bitcoin/).

Translations are periodically pulled from Transifex and merged into the git repository. See the
[translation process](doc/translation_process.md) for details on how this works.

**Important**: We do not accept translation changes as GitHub pull requests because the next
pull from Transifex would automatically overwrite them again.

# P2MR and post-quantum tapscript: a regtest prototype

This branch adds two draft soft forks to Bitcoin Core v32.1:

1. **P2MR** ([BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki)): witness version 2
   outputs that commit to a script tree root, with no key path.
2. **Tapscript leaf version 0xc2**: `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` take a public key
   with an algorithm flag. Flag `0x01` is SHRINCS, a hash-based post-quantum signature. Flag `0x02` is BIP 340
   Schnorr. One leaf can require both, so a spend stays safe while either scheme holds.

It is a prototype for research. The rules are never active on main, testnet, testnet4 or signet. Do not use
the SHRINCS signer in `src/crypto/shrincs.h` for real funds: it keeps no signing state.

## Why this is a soft fork on the same chain

No new chain, coin or network is needed.

- Today every node treats a witness version 2 output as anyone-can-spend. `VerifyWitnessProgram()` returns
  success for unknown witness versions, and only policy refuses them
  (`SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM`). Bitcoin Core's own `p2p_segwit.py` says: "Future
  segwit versions are non-standard to spend, but valid in blocks."
- In the same way, Taproot treats an unknown leaf version such as 0xc2 as success
  (`SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION` is policy only).
- So the new rules only reject spends that old nodes accept. Blocks that upgraded nodes accept are also valid
  to old nodes, and old nodes keep following the same chain.

The tests check this property directly:

- `p2mr_pq_tests` checks this at 16 places, some in loops over several spends. Each check runs its spend under
  all 256 subsets of eight flags: `TAPROOT`, `P2MR`, `TAPSCRIPT_PQ` and five discourage flags (P2MR depth
  zero, upgradable pubkey type, taproot version and witness program, and OP_SUCCESS). Adding a flag never
  turns a failure into a success.
- The `p2mr_script_path` fuzz target checks the same rule on random spends.
- `feature_p2mr_pq.py` mines a block whose P2MR spend has a garbage witness before activation. After
  activation it shows that a bad signature makes a block invalid. Last, it restarts the node without the
  activation heights: the node loads the same chain, because the old rules accept every block the new rules
  accepted.

What a soft fork cannot do: protect coins whose public key is already public (P2PK outputs, reused
addresses, Taproot key paths). Their owners must move them to P2MR outputs before a quantum computer can
break secp256k1. Coins whose keys are lost can never move.

## Activation

Two buried deployments, `p2mr` and `pqsig`, default to height `std::numeric_limits<int>::max()` (never) on
every network. Regtest sets them with:

```
-testactivationheight=p2mr@<height>
-testactivationheight=pqsig@<height>
```

Testnet3, testnet4 and signet refuse these two names at startup (`HandleDeploymentArgs` in
`src/chainparams.cpp`), although they take the base deployments' test heights. Mainnet refuses
`-testactivationheight` altogether (`src/init.cpp`). So the new rules can only run on regtest.

`getdeploymentinfo` lists them only when a height is set. `GetBlockScriptFlags()` adds
`SCRIPT_VERIFY_P2MR` and `SCRIPT_VERIFY_TAPSCRIPT_PQ` from those heights. They are not added to
`MANDATORY_SCRIPT_VERIFY_FLAGS`, as Taproot was not before it was buried.

## Consensus rules

### P2MR (witness v2, 32-byte program)

Without `SCRIPT_VERIFY_P2MR` the spend succeeds, as for any unknown witness version. With it, in order:

1. Fewer than 2 witness elements fail (`SCRIPT_ERR_P2MR_STACK_SIZE`).
2. With 2 or more elements, a last element that starts with `0x50` is the annex and is removed. A spend of
   exactly 2 elements whose last one is an annex fails the same way.
3. The control block must be `1 + 32m` bytes with `0 <= m <= 128` (`SCRIPT_ERR_P2MR_WRONG_CONTROL_SIZE`), and
   the low bit of its first byte must be 1 (`SCRIPT_ERR_P2MR_CONTROL_LOW_BIT`).
4. The leaf version is `control[0] & 0xfe`. The TapLeaf hash and the TapBranch hashes up the path must give
   the witness program (`SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH`).
5. A depth-zero leaf (`m = 0`) succeeds without running the script, as BIP 360 says. Policy refuses it
   (`SCRIPT_ERR_DISCOURAGE_P2MR_DEPTH_ZERO`).
6. Otherwise the leaf runs as in Taproot: 0xc0 as BIP 342 tapscript, 0xc2 as below, other versions succeed.

P2MR reuses BIP 341's precomputed hashes, so `PrecomputedTransactionData` treats P2MR prevouts as Taproot
ones.

### Leaf version 0xc2

Without `SCRIPT_VERIFY_TAPSCRIPT_PQ` a 0xc2 leaf succeeds unexecuted, in P2TR and P2MR. With it, the leaf
runs as BIP 342 tapscript with these changes:

- **Keys.** The first key byte is the algorithm flag. An empty key fails. A known flag with the wrong key size
  fails (`SCRIPT_ERR_TAPSCRIPT_PQ_PUBKEY_SIZE`), even with an empty signature. SHRINCS keys are 48 bytes and
  BIP 340 keys 32 bytes, without the flag.
- **Unknown flags** are an upgrade hook: a non-empty signature succeeds. Policy refuses them
  (`SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE`).
- **Signature hash.** BIP 342's message, with `key_version` set to the algorithm flag. A signature for one
  flag can therefore never verify under the other.
- **BIP 340 signatures** are 64 bytes, or 65 with a hashtype byte, as in BIP 342.
- **SHRINCS signatures** have the exact size their first byte implies, plus an optional hashtype byte
  (`SCRIPT_ERR_TAPSCRIPT_PQ_SIG_SIZE`). An explicit hashtype of `0x00` fails. The signed message is the
  32-byte signature hash under the SHRINCS context string `bitcoin-tx`. A failed check is
  `SCRIPT_ERR_TAPSCRIPT_PQ_SIG`.
- **Stack elements.** Initial witness elements may be up to 6000 bytes, which fits a stateless SHRINCS
  signature (5777 bytes) plus a hashtype byte. Script pushes stay at 520 bytes.
- **Large operands.** An element over 520 bytes may only be consumed or measured. `OP_CHECKSIG`,
  `OP_CHECKSIGVERIFY`, `OP_CHECKSIGADD`, `OP_DROP`, `OP_2DROP`, `OP_NIP` and `OP_SIZE` accept it. Every
  other opcode fails (`SCRIPT_ERR_TAPSCRIPT_PQ_LARGE_OPERAND`) if one of the elements it reads is large. So a
  script cannot copy, hash or compare a large element, which keeps memory and hashing costs at today's level.
- **Validation weight.** BIP 342's budget (witness size + 50) also applies. A non-empty BIP 340 or unknown-flag
  check costs 50. A SHRINCS check costs 210 (stateful) or 1100 (stateless), charged before the signature is
  verified.

### Why 210 and 1100

BIP 342 charges 50 weight per Schnorr check. This prototype charges SHRINCS its worst-case number of SHA-256
compressions at 50 weight per 128 compressions, rounded up. Compile-time asserts in `interpreter.cpp` check
both bounds. They also check that each weight is at most the smallest signature of that kind, so a signature
always pays for its own check.

| Check | Worst-case compressions | Rounded up to | Weight | Weight / 50 |
|---|---:|---:|---:|---:|
| BIP 340 | (one EC verify) | | 50 | 1 |
| SHRINCS stateful | 514 | 520 | 210 | 4.2 |
| SHRINCS stateless | 2797 | 2800 | 1100 | 22 |

The worst cases are this code's counts for a 32-byte message and a context of up to 255 bytes, with the
breakdown in `src/crypto/shrincs.h`. The spec's 509 and 2792 assume an empty context. The weights come from
the rounded constants `SF_VERIFY_MAX_COMPRESSIONS` and `SL_VERIFY_MAX_COMPRESSIONS`.

The benchmarks below show this is conservative. In the script benchmarks a stateless SHRINCS spend takes
about 3.2 times as long as a Schnorr spend (90.9 µs against 28.0 µs), but pays 22 times the weight. A
stateful one takes 0.6 times as long and pays 4.2 times the weight.

## Policy

- A P2MR spend is non-standard until `p2mr` is active for the next block (`bad-txns-nonstandard-inputs`).
- A 0xc2 spend, in P2TR or P2MR, is non-standard until `pqsig` is active (`bad-witness-nonstandard`).
- P2MR depth-zero leaves are non-standard (`SCRIPT_VERIFY_DISCOURAGE_P2MR_DEPTH_ZERO`). Anyone who has seen the
  leaf script can spend such an output.
- Annexes stay non-standard, in P2MR as in P2TR.
- 0xc0 leaves keep Taproot's 80-byte limit on witness elements. 0xc2 leaves allow 6000 bytes.
- Sending to a P2MR output has always been standard.

## Signature cache

SHRINCS results share the signature cache with a separate salt (`'Q'`). An entry covers the signature hash,
the 48-byte key without its flag and the signature, so a SHRINCS entry can never match a Schnorr entry.

## Sizes

Weights of a one-input, one-output spend, leaf at depth 1, paying to a P2TR output:

| Spend | Weight | vsize |
|---|---:|---:|
| P2WPKH (ECDSA), today | 486 | 122 |
| P2TR key path (Schnorr), today | 444 | 111 |
| P2TR script path, one Schnorr key, today | 545 | 137 |
| P2MR 0xc0, one Schnorr key | 513 | 129 |
| P2MR 0xc2, SHRINCS stateful (548-byte signature) | 1016 | 254 |
| P2MR 0xc2, SHRINCS stateless (5777-byte signature) | 6245 | 1562 |
| P2MR 0xc2, hybrid Schnorr + SHRINCS stateful | 1116 | 279 |
| P2MR 0xc2, hybrid Schnorr + SHRINCS stateless | 6345 | 1587 |

A stateful SHRINCS key with an unbalanced tree of depth `d` signs its first `d + 1` messages with signatures
of `1 + 16 + ceil(min(depth, 64) / 8) + 2 + 512 + 16 * depth` bytes, 548 bytes for the first. After that it
signs statelessly (5777 bytes). A wallet must never sign two messages with one state: that reveals one-time
key material.

## Performance

`bench_bitcoin` on an Intel Xeon Platinum 8488C with SHA-NI, 4 pinned cores:

| Benchmark | Time |
|---|---:|
| SHRINCS verify, stateful depth 1 (548 B) | 15.8 µs |
| SHRINCS verify, stateful balanced depth 10 (693 B) | 16.4 µs |
| SHRINCS verify, stateful depth 255 (4619 B) | 31.2 µs |
| SHRINCS verify, stateless (5777 B) | 97.9 µs |
| VerifyScript, P2TR key path (today) | 27.4 µs |
| VerifyScript, P2MR 0xc0 Schnorr | 27.9 µs |
| VerifyScript, P2MR 0xc2 Schnorr | 28.0 µs |
| VerifyScript, P2MR 0xc2 SHRINCS stateful | 16.3 µs |
| VerifyScript, P2MR 0xc2 SHRINCS stateless | 90.9 µs |
| VerifyScript, P2MR 0xc2 hybrid stateful | 43.9 µs |
| VerifyScript, P2MR 0xc2 hybrid stateless | 123.6 µs |
| SHRINCS sign, stateful | 276 µs |
| SHRINCS sign, stateless | 104 ms |

A stateful SHRINCS check is faster than a Schnorr check. The cost of post-quantum signatures is block space,
not CPU.

### Worst-case blocks

`src/bench/p2mr_pq_worst_block.cpp` builds the blocks that pack the most signature-check time into 4,000,000
weight units. Each block holds one transaction that spends eight P2MR outputs, each through one 0xc2 leaf:

- **Schnorr.** One 64-byte signature that the script copies for every check, as BIP 342 allows. Each check
  spends 50 validation weight, so it brings 50 bytes of script. This is today's worst case: leaf version
  0xc0 allows the same number of checks.
- **SHRINCS stateful.** A script cannot copy an element over 520 bytes, so every check needs its own
  signature. The smallest stateful signature (548 bytes) takes the most time per byte.
- **SHRINCS stateless.** The same, with 5,777-byte signatures.

| Block | Weight | Signature checks | Every script, one core | `ConnectBlock` |
|---|---:|---:|---:|---:|
| Schnorr | 3,996,772 | 79,869 | 2.24 s | 1.33 s |
| SHRINCS stateful | 3,996,670 | 7,196 | 0.117 s | 0.052 s |
| SHRINCS stateless | 3,993,834 | 690 | 0.068 s | 0.031 s |

Medians from `bench_bitcoin -filter='WorstBlock.*'` on 4 pinned vCPUs (Intel Xeon Platinum 8488C) of a 16-vCPU
box that other jobs shared. `ConnectBlock` runs with the test setup's two script-check threads and the calling
thread. Neither path stores results in the signature cache, so every check runs in full.

A block full of SHRINCS checks takes about a nineteenth of the time of today's worst block. Per unit of
validation weight, a Schnorr check takes the most time: 28.0 µs for 50 units, against 16.2 µs for 210 (SHRINCS
stateful) and 99.2 µs for 1,100 (SHRINCS stateless). Leaf 0xc2 keeps BIP 342's budget of 50 plus the witness
size, so on the chip measured, no mix of checks in it made a slower block than leaf 0xc0 already allows.

### Without SHA instructions

The table above used SHA-NI, and SHRINCS spends almost all of its time in SHA-256. Many nodes have no SHA
instructions: ARM chips without crypto extensions run Bitcoin Core's plain C SHA-256, and x86 chips without
SHA-NI run its SSE4 code. `WorstBlockScriptsPlainSha256_*` and `WorstBlockScriptsNoShaNi_*` check the same
blocks with that code. Only the checks switch: the block is built with the fastest code. libsecp256k1 always
hashes with its own plain C code, so in the Schnorr block only the signature hash switches.

One run on 4 Dec 2026, on 4 pinned vCPUs of the same box while it was quiet (load under 1), built with GCC
16.2.1:

| Block, every script on one core | SHA-NI | SSE4 | Plain C |
|---|---:|---:|---:|
| Schnorr | 2.19 s | 2.24 s | 2.24 s |
| SHRINCS stateful | 0.115 s | 0.349 s | 0.352 s |
| SHRINCS stateless | 0.068 s | 0.207 s | 0.210 s |

- Without SHA-NI the SHRINCS blocks took about 3 times as long. On this chip the plain C code was as fast
  as the SSE4 code.
- The slowest SHRINCS block still took under a sixth of the time of the Schnorr block. Per unit of
  validation weight, a SHRINCS check without SHA-NI took at most 0.23 µs (stateful) and 0.28 µs
  (stateless), against 0.56 µs for a Schnorr check.
- The SHA-NI column matches the table above. No ARM chip was measured.

**A slowdown in v32.1's SHA-256 code when built with GCC 16.** The first version of this benchmark also
selected the 8-way AVX2 code, as Bitcoin Core does on an x86 chip with AVX2 and no SHA-NI. The checks never use that code: it only
hashes Merkle trees. But `SHA256AutoDetect`'s self test runs it, and after that every benchmark in the same
process that uses SSE instructions ran slower:

| Run, each in its own process | SSE4 checks, stateful block | Then the SHA-NI checks |
|---|---:|---:|
| SSE4 code only | 0.348 s, 6.1 instructions per cycle | 0.116 s, 3.4 per cycle |
| SSE4 and 8-way AVX2 code | 0.552 s, 3.9 per cycle | 0.311 s, 1.3 per cycle |
| The same, then one `vzeroupper` | 0.348 s, 6.1 per cycle | 0.115 s, 3.4 per cycle |

- The cause: `sha256d64_avx2::Transform_8way` in `src/crypto/sha256_avx2.cpp` ends with a tail call to
  `Write8`, which takes a `__m256i`. Neither function runs `vzeroupper` on that path, so the call returns
  with the upper halves of the YMM registers in use. In the GCC 16.2.1 `-O2` build, the last instruction of
  the normal path is `jmp Write8`.
- The official v32.1 release's x86_64 Linux `bitcoind` is not affected. Built by Guix with GCC 14, it has
  `Write8` inlined, and the function ends with `vzeroupper` and `ret` (checked on 4 Dec 2026 by
  disassembling the release tarball's `bitcoind`, which matched `SHA256SUMS`). The Windows and macOS builds
  were not checked. So it depends on whether the compiler inlines `Write8`.
- The fix: with `Write8` marked `ALWAYS_INLINE`, like `Round` in the same file, the GCC 16.2.1 build also
  ends with `vzeroupper` and `ret`, and both slow numbers return to 0.348 s and 0.115 s. Bitcoin Core's
  `master` has the same code (checked on 4 Dec 2026).
- Not measured: how much this slows a node built with GCC 16 on a chip with AVX2 and no SHA-NI. That code
  runs at start-up and for every Merkle root. The cost depends on the chip, and on how soon other code in
  the node runs `vzeroupper`.
- This benchmark now selects the SSE4 code only (`USE_SSE4`). The checks run the same 1-way SSE4 code.

## Security notes for wallets

The consensus code above has no known way to steal, crash a node or split the chain. These uses of it lose
coins. README.md section 11 has the details and the numbers.

| Mistake | Why it loses coins | Test that shows it |
|---|---|---|
| A curve-only leaf next to SHRINCS leaves | OR is only as strong as its weakest leaf. Once a spend or a descriptor shows that leaf's key and path, a quantum computer spends through it. | `feature_p2mr_pq_devnet.py` rebuilds the `schnorr` leaf's control block from the `2of3` spend alone and spends through it |
| A 0xc2 leaf in a P2TR output | The output key is a public key, so the key path stays open to a quantum computer | None: [BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki) |
| Two messages signed with one SHRINCS state | The signatures show every WOTS+C chain from its lower position. Forging then takes about 2^38 grinds (median) after one reuse, against 2^128 without. | `feature_p2mr_pq.py` forges a replacement from four signatures on one state, and the node mines it |
| A one-leaf (depth-zero) P2MR tree | BIP 360 spends it without running the script | `feature_p2mr_pq.py` spends a one-leaf tree whose leaf names a SHRINCS key, with no signature |
| A key with an undefined algorithm flag | Any non-empty signature passes consensus | `feature_p2mr_pq.py` mines a flag-`0x03` spend with a 1-byte signature |

Also, before `pqsig` is active, a 0xc2 leaf is an unknown leaf version even inside an active P2MR output, so
anyone can spend it. Wallets must wait for both deployments.

### Keeping SHRINCS state

`shrincs::StatefulSigner` (`src/common/shrincs_signer.h`) keeps one key's state counter in a file, following
"On Managing State" in the SHRINCS draft, except for its storage rule:

- It saves the next counter value, and waits for the disk to confirm it, before it signs. A crash can skip
  values, but never reuse one.
- Before the last value the key's tree allows, it records that the tree is used up. Then it signs
  statelessly.
- One signer per state file: a lock against other processes, and a registry against other signers in the
  same process. Calls to `Sign()` run one at a time.
- Only a key that `Generate()` made signs statefully. It makes the key from fresh randomness, and saves
  counter 0 before it returns the key. Nothing gives an existing key a new state file, so a key restored
  from a backup signs only statelessly, as the draft requires: "If correct state is not available for any
  reason, such as when restoring from a static backup, then a SHRINCS implementation MUST refuse to sign
  with the stateful path". `RaiseCounter()` moves the counter up, and fails when there is no state.
- A missing, unreadable, corrupt or foreign state file, or a failed write, makes it sign only statelessly.
  `Retire()` makes that permanent.
- The counter never goes down.

It cannot tell when an older copy of its state file is put back, for example from a backup, a disk or
virtual machine snapshot, or a cloud sync folder, or when a copy is used on a second device. Never back up,
restore or copy the state file: back up the secret key only. `Open()` on a missing state file signs only
statelessly, and never creates one. It also cannot catch two names for one state file, such as a hard link
or a bind mount, which get two locks. On a file system that ignores letter case (the default on macOS and
Windows), two spellings of one name, such as "State" and "state", can give two signers in one process.

The rule it does not keep is the storage rule. The draft asks for "durable, persistent, rollback-resistant
storage which is protected against unauthorized modification", such as a secure element or a TPM. It says
state "must not live in unprotected storage (e.g. shared memory, a user-accessible folder, etc)". This
signer keeps its state in a plain file, so it shows the draft's other rules only. `src/test/shrincs_signer_tests.cpp` tries to make the signer reuse a counter value in
each of these ways, including a crash between the save and the signature, four threads signing at once, and
a second process trying to take the lock.
No wallet uses the signer yet, and the SHRINCS code under it is not constant-time.

## Deviations from the drafts

- **Large operands.** The leaf version 0xc2 draft weighs three ways to bound the cost of big stack
  elements: (1) restrict which opcodes may read them, (2) cache their hashes, (3) pass pointers instead of
  copies. The draft picks (2) and (3). This prototype uses (1): it needs no new state, and its cost bound is
  easy to check.
- **Validation weights.** The draft leaves its signature-operation budget open. 210 and 1100 are this
  prototype's numbers.
- **SHRINCS context and `key_version`.** The context string `bitcoin-tx` and `key_version` = algorithm flag
  are this prototype's choices. CHECKSIGMUX (below) sets `key_version` to the flag too.
- **Signer depth.** `KeyGen()` and `Sign()` refuse balanced trees deeper than 20
  (`SIGNER_MAX_BALANCED_DEPTH`), because a depth-*d* balanced tree costs 2^*d* one-time key generations to
  build. The draft allows 64. `Verify()` accepts every depth the draft allows.
- **Against CHECKSIGMUX.** [shrincs-bip pull request #76](https://github.com/SHRINCS/shrincs-bip/pull/76)
  rewrote the 0xc2 draft as "CHECKSIG Multiplexer". Its authors merged it on 5 Dec 2026 (UTC) as commit
  `5fda7f96`. Its 0xc2 text there is the one compared here at the pull request's commit `2c699150`
  (4 Dec 2026), apart from two lines: an email address and the acknowledgments. It differs from this
  prototype in the points below. In each one, this prototype accepts the same spends or fewer:
  - A known flag with a key of the wrong size fails here even with an empty signature. CHECKSIGMUX checks
    for an empty signature first, and pushes an empty vector.
  - A non-empty signature on a reserved flag costs 50 here, as an unknown key type does in BIP 342.
    CHECKSIGMUX charges nothing.
  - Script pushes stay at 520 bytes here. CHECKSIGMUX allows 6000 bytes for pushes as well, which
    shrincs-bip issue #109 questions.
  - Large operands follow the restriction above. CHECKSIGMUX lets every opcode read them, and shrincs-bip
    issue #110 proposes blocking the opcodes that duplicate or move them.
  - Here each check is charged before its signature is verified. CHECKSIGMUX charges after. Both accept
    the same spends.
  - Here one deployment, `pqsig`, turns on both flags. In CHECKSIGMUX each scheme has its own BIP and its
    own activation.
  - CHECKSIGMUX does not define SHRINCS (flag `0x01`) yet, so there it is a reserved flag.
- **What already matches CHECKSIGMUX.** The flag byte on each key, an empty key failing, `key_version` =
  flag, reserved flags passing a non-empty signature, enforcement in P2TR and P2MR, and witness elements of
  up to 6000 bytes. Its BIP 340 flag (`0x02`) matches too: 64- or 65-byte signatures, an explicit hashtype
  of `0x00` fails, and a check costs 50.
- **Leaf version.** [BIP 441](https://github.com/bitcoin/bips/blob/master/bip-0441.mediawiki) (Great Script
  Restoration) also defines leaf version 0xc2. A move to another leaf version changes one constant in the
  node, `TAPROOT_LEAF_TAPSCRIPT_PQ` in `src/script/interpreter.h`, and `LEAF_VERSION_TAPSCRIPT_PQ` in the
  test framework. The test vectors that encode it would have to be made again.

## Tests

| Kind | Where | What |
|---|---|---|
| Unit | `src/test/shrincs_tests.cpp` | C++ SHRINCS against the reference vectors, every bit flip, sizes, context binding |
| Unit | `src/test/p2mr_pq_tests.cpp` | P2MR rules, 0xc2 rules, hybrid (AND) and threshold (2 of 2, 2 of 3) leaves across algorithms, weights, large operands, policy, signature cache, activation, the `p2mr` and `pqsig` heights refused off regtest, and BIP 360's construction and spend test vectors (`src/test/data/bip360_*.json`, copied byte for byte from bitcoin/bips commit `78255e0e`): each tree, control block and signature hash, consensus accepting each valid spend, and the reason each invalid spend fails |
| Unit | `src/test/shrincs_signer_tests.cpp` | The stateful signer: each counter value once, then stateless; the next value saved before signing; a crash after the save skips a value; a failed save signs statelessly; one signer per state file, in one process and across two; each new key from fresh randomness, with its state saved first; a restored key signs only statelessly; corrupt and foreign state files; the counter never goes down, and cannot be raised without a state; retiring is permanent; four threads signing at once |
| Differential | `contrib/p2mr-pq/shrincs-diff/` | The C++ SHRINCS code against the reference code on the same inputs: leaf selection, keys and signatures byte for byte, and accept or reject for fresh, mutated and random signatures ([README](../contrib/p2mr-pq/shrincs-diff/README.md)) |
| Fuzz | `src/test/fuzz/shrincs.cpp` | `shrincs_verify` (any input), `shrincs_mutate` (mutated valid signatures never verify) |
| Fuzz | `src/test/fuzz/tapscript_pq.cpp` | `tapscript_pq_eval` (no large element is ever copied; without signature checks and large elements, 0xc2 runs exactly like 0xc0), `p2mr_script_path` (flags only restrict) |
| Functional | `test/functional/feature_p2mr_pq.py` | Activation on regtest, signatures from the reference Python SHRINCS code, and three of the wallet mistakes above: a depth-zero leaf, an undefined flag and a forgery after state reuse |
| Functional | `test/functional/feature_p2mr_pq_devnet.py` | Four nodes, node 3 stock v32.1 when `PREVIOUS_RELEASES_DIR` holds `v32.1/bin/bitcoind`: every address type for one key, payments to P2MR from the old node, spends through four leaves of one address (the Schnorr one through a control block rebuilt from the 2-of-3 spend), and an invalid block from the old node that the network reorganises away |
| Bench | `src/bench/shrincs.cpp` | The first table under Performance |
| Bench | `src/bench/p2mr_pq_worst_block.cpp` | Worst-case blocks |

`test/functional/test_framework/shrincs.py` is the reference implementation, unchanged, from
https://github.com/SHRINCS/shrincs-bip at commit `ab78e53e09736576adc53a76a0e6aa0efbc8b6b7`. It needs
Python 3.11 or newer. `contrib/p2mr-pq/gen_shrincs_vectors.py` makes `src/test/data/shrincs_vectors.json`
from it.

Run them from a build directory:

```
build/bin/test_bitcoin --run_test=p2mr_pq_tests,p2mr_pq_tests_activation,shrincs_tests,shrincs_signer_tests
build/test/functional/test_runner.py feature_p2mr_pq.py feature_p2mr_pq_devnet.py
build/bin/bench_bitcoin -filter='Shrincs.*|VerifyScriptP2MR.*|WorstBlock.*'
FUZZ=tapscript_pq_eval build_fuzz/bin/fuzz   # a libFuzzer build, see doc/fuzzing.md
```

The differential test runs from the repository root and needs no build:
`python3 contrib/p2mr-pq/shrincs-diff/shrincs_diff.py --seconds 60`. A 55-minute run on 12 cores on
4 Dec 2026 found no disagreement in 7,104,836 cases (its README has the numbers).

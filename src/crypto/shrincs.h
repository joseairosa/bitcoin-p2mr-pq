// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_SHRINCS_H
#define BITCOIN_CRYPTO_SHRINCS_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

/**
 * SHRINCS: a compact hash-based post-quantum signature scheme (draft BIP by conduition,
 * Heilman, Kudinov, Kurbatov, Nick and remix7531), instantiated with SHA256 at NIST
 * category 1.
 *
 * This is a C++ port of the reference implementation impl/shrincs.py in
 * https://github.com/SHRINCS/shrincs-bip at commit ab78e53e09736576adc53a76a0e6aa0efbc8b6b7.
 * The unit tests check it against vectors made with that reference.
 *
 * Verify() is used by consensus code. KeyGen() and Sign() exist for tests, benchmarks
 * and the regtest demo only: they keep no signing state, they are not constant time,
 * and they do not wipe secrets. Do not use them to protect real funds.
 */
namespace shrincs {

/** Byte length of every tweakable hash output (the security parameter n). */
inline constexpr size_t HASH_SIZE{16};
/** pk_seed || sl_root || sf_root */
inline constexpr size_t PUBKEY_SIZE{48};
/** sk_seed || sk_prf || pk_seed || sl_root || sf_structure || sf_root */
inline constexpr size_t SECKEY_SIZE{82};
/** sk_seed || sk_prf || pk_seed */
inline constexpr size_t SEED_SIZE{48};
inline constexpr size_t MAX_CTX_SIZE{255};

/** Height of the FXMSS tree; also the indicator byte of a stateless signature. */
inline constexpr uint8_t FXMSS_HEIGHT{255};
inline constexpr uint8_t STATELESS_INDICATOR{FXMSS_HEIGHT};
inline constexpr unsigned BXMSS_MAX_DEPTH{64};
inline constexpr unsigned FXMSS_INDEX_BITS{64};

inline constexpr uint8_t FXMSS_SHAPE_UNBALANCED{0};
inline constexpr uint8_t FXMSS_SHAPE_BALANCED{1};

inline constexpr size_t WOTS_C_CHAIN_COUNT{32};
inline constexpr size_t WOTS_C_CHAINS_SIZE{WOTS_C_CHAIN_COUNT * HASH_SIZE};          // 512
inline constexpr size_t WOTS_TW_CHAIN_COUNT{35};
inline constexpr size_t SPHX_SIGNATURE_SIZE{5776};
inline constexpr size_t SL_SIGNATURE_SIZE{1 + SPHX_SIGNATURE_SIZE};                  // 5777
inline constexpr size_t SF_SIGNATURE_SIZE_MIN{1 + 16 + 1 + 2 + WOTS_C_CHAINS_SIZE + 16};             // 548
inline constexpr size_t SF_SIGNATURE_SIZE_MAX{1 + 16 + 8 + 2 + WOTS_C_CHAINS_SIZE + 16 * FXMSS_HEIGHT}; // 4619
static_assert(SF_SIGNATURE_SIZE_MIN == 548 && SF_SIGNATURE_SIZE_MAX == 4619 && SL_SIGNATURE_SIZE == 5777);
static_assert(SF_SIGNATURE_SIZE_MAX < SL_SIGNATURE_SIZE);

/** Upper bounds on the SHA256 compressions one Verify() call runs for a 32-byte message
 *  and any context (at most 255 bytes); doc/p2mr-pq.md shows the count. Consensus uses
 *  them to price a signature check.
 *  Stateless: 1 (pk_seed midstate) + 8 (H_msg) + 140 (FORS paths) + 3 (T_k)
 *             + 5 x (510 WOTS-TW chain steps + 10 (T_sl) + 9 XMSS path) = 2797.
 *  Stateful at depth d: 1 + 8 (H_msg) + 1 (grind) + 240 (chain steps) + 9 (T_sf) + d <= 514.
 *  The spec's 509 and 2792 assume an empty context. The constants round 514 and 2797 up. */
inline constexpr unsigned SL_VERIFY_MAX_COMPRESSIONS{2800};
inline constexpr unsigned SF_VERIFY_MAX_COMPRESSIONS{520};

/** The exact signature length that the indicator byte (the first byte) implies:
 *  SL_SIGNATURE_SIZE for 255, and the FXMSS length for a leaf at height 0..254. */
size_t SignatureSizeForIndicator(uint8_t indicator);

/** shrincs_verify(): true iff signature is a valid stateful or stateless SHRINCS signature
 *  on (message, ctx) under the 48-byte pubkey. Any other pubkey length, a context longer
 *  than 255 bytes, or any signature length other than the one its indicator byte implies
 *  makes it return false. */
bool Verify(std::span<const uint8_t> message, std::span<const uint8_t> signature,
            std::span<const uint8_t> ctx, std::span<const uint8_t> pubkey);

/** Test, benchmark and demo signer (see the warning at the top of this file). */
struct KeyPair {
    std::array<uint8_t, SECKEY_SIZE> seckey;
    std::array<uint8_t, PUBKEY_SIZE> pubkey;
};

/** Largest balanced (BXMSS) depth KeyGen() and Sign() accept. The scheme allows 64, but
 *  a depth-d balanced tree costs 2^d one-time key generations to build. */
inline constexpr unsigned SIGNER_MAX_BALANCED_DEPTH{20};

/** shrincs_keygen(): nullopt for an unknown shape or an unaffordable balanced depth. */
std::optional<KeyPair> KeyGen(std::span<const uint8_t, SEED_SIZE> seed, uint8_t shape, uint8_t depth);

/** The leaf a stateful signature with state counter state_ctr uses, as (index, height),
 *  or nullopt when the counter selects no leaf (then Sign() signs statelessly). */
std::optional<std::pair<uint64_t, uint8_t>> SelectStatefulLeaf(uint8_t shape, uint8_t depth, std::optional<uint64_t> state_ctr);

/** shrincs_sign(): a stateful signature when state_ctr selects a leaf, else a stateless
 *  one. opt_rand (16 bytes) hedges the stateless path; nullopt makes it deterministic.
 *  Returns an empty vector when the secret key or arguments are invalid.
 *  The caller must never sign two different (message, ctx) pairs with one counter value. */
std::vector<uint8_t> Sign(std::span<const uint8_t> message, std::span<const uint8_t> ctx,
                          std::span<const uint8_t, SECKEY_SIZE> seckey, std::optional<uint64_t> state_ctr,
                          std::optional<std::array<uint8_t, HASH_SIZE>> opt_rand = std::nullopt);

/** The 48-byte public key stored inside a secret key. */
std::array<uint8_t, PUBKEY_SIZE> PubKeyFromSecKey(std::span<const uint8_t, SECKEY_SIZE> seckey);

} // namespace shrincs

#endif // BITCOIN_CRYPTO_SHRINCS_H

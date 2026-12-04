// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_SHRINCS_DERIVATION_H
#define BITCOIN_SCRIPT_SHRINCS_DERIVATION_H

#include <crypto/shrincs.h>
#include <key.h>
#include <uint256.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

/**
 * Hash-only hierarchical derivation of SHRINCS keys from a seed, as specified in
 * doc/p2mr-wallet/shrincs-derivation.md. Prototype for regtest; not a reviewed standard.
 *
 * A node is a 32-byte node key and a 32-byte chain code. Only hardened children exist, and
 * there is no extended public key, so no secp256k1 key or public value leads to a SHRINCS key.
 */
namespace shrincs_hd {

inline constexpr uint32_t HARDENED{0x80000000};
inline constexpr size_t MIN_SEED_SIZE{16};
inline constexpr size_t MAX_SEED_SIZE{64};
inline constexpr size_t NODE_KEY_SIZE{32};
inline constexpr size_t CHAIN_CODE_SIZE{32};
/** The serialized node after its 4 version bytes: depth, parent fingerprint, child number,
 *  chain code, a zero byte and the node key. */
inline constexpr size_t EXTKEY_PAYLOAD_SIZE{1 + 4 + 4 + CHAIN_CODE_SIZE + 1 + NODE_KEY_SIZE};
static_assert(EXTKEY_PAYLOAD_SIZE == 74);
/** Extended private key versions: strings start with "sprv" on mainnet and "tspr" on every
 *  test network. */
inline constexpr std::array<uint8_t, 4> VERSION_MAINNET{0x04, 0x20, 0xB9, 0x02};
inline constexpr std::array<uint8_t, 4> VERSION_TESTNET{0x04, 0x36, 0x93, 0x9E};
/** Version 0.1 of the derivation draft fixes the SHRINCS structure of every key. */
inline constexpr uint8_t KEY_SHAPE{shrincs::FXMSS_SHAPE_UNBALANCED};
inline constexpr uint8_t KEY_DEPTH{31};
/** A node at this depth has no children: the depth byte would overflow. */
inline constexpr uint8_t MAX_DEPTH{255};

using Fingerprint = std::array<uint8_t, 4>;
using PubKey = std::array<uint8_t, shrincs::PUBKEY_SIZE>;

/** A SHRINCS key pair with its secret key in secure memory. */
struct KeyPair {
    CPrivKey seckey; //!< shrincs::SECKEY_SIZE bytes
    PubKey pubkey;
};

/** A node of the derivation tree, with the BIP 32 style data its serialization carries. */
class ExtKey
{
    uint8_t m_depth{0};
    Fingerprint m_parent_fingerprint{};
    uint32_t m_child_number{0};
    std::array<uint8_t, CHAIN_CODE_SIZE> m_chain_code{};
    CPrivKey m_node_key; //!< NODE_KEY_SIZE bytes once valid

    //! HMAC-SHA512 with the given ASCII key string over the node key.
    std::array<uint8_t, 64> TaggedNodeHash(std::span<const uint8_t> tag) const;

public:
    /** The master node of a seed of MIN_SEED_SIZE to MAX_SEED_SIZE bytes, else nullopt. */
    static std::optional<ExtKey> FromSeed(std::span<const uint8_t> seed);

    /** Parse the 74 bytes after the version. nullopt when the data breaks a rule of the
     *  draft: pad byte not zero, a master node with a parent, or an unhardened child number. */
    static std::optional<ExtKey> Decode(std::span<const uint8_t, EXTKEY_PAYLOAD_SIZE> data);

    /** Write the 74 bytes after the version. */
    void Encode(std::span<uint8_t, EXTKEY_PAYLOAD_SIZE> out) const;

    bool IsValid() const { return m_node_key.size() == NODE_KEY_SIZE; }

    uint8_t Depth() const { return m_depth; }
    const Fingerprint& ParentFingerprint() const { return m_parent_fingerprint; }
    uint32_t ChildNumber() const { return m_child_number; }

    /** HMAC-SHA512("Bitcoin SHRINCS fingerprint", node key)[0:4]. */
    Fingerprint GetFingerprint() const;

    /** HMAC-SHA512("Bitcoin SHRINCS fingerprint", node key)[0:32], to look the node up in a
     *  signing provider. Its first 4 bytes are the fingerprint. */
    uint256 GetID() const;

    /** The hardened child at index (HARDENED <= index). nullopt for an unhardened index or a
     *  node at MAX_DEPTH. */
    std::optional<ExtKey> Derive(uint32_t index) const;

    /** HMAC-SHA512("Bitcoin SHRINCS keygen", node key)[0:48], the shrincs_keygen() seed. */
    CPrivKey KeygenSeed() const;

    /** The SHRINCS key pair of this node (UXMSS of depth 31). Costs about 309,000 SHA-256
     *  compressions. */
    KeyPair GetKeyPair() const;

    friend bool operator==(const ExtKey& a, const ExtKey& b)
    {
        return a.m_depth == b.m_depth && a.m_parent_fingerprint == b.m_parent_fingerprint &&
               a.m_child_number == b.m_child_number && a.m_chain_code == b.m_chain_code &&
               a.m_node_key == b.m_node_key;
    }
};

} // namespace shrincs_hd

#endif // BITCOIN_SCRIPT_SHRINCS_DERIVATION_H

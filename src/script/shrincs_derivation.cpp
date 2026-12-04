// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/shrincs_derivation.h>

#include <crypto/common.h>
#include <crypto/hmac_sha512.h>
#include <support/cleanse.h>
#include <util/check.h>

#include <algorithm>
#include <string_view>

namespace shrincs_hd {
namespace {

constexpr std::string_view SEED_TAG{"Bitcoin SHRINCS seed"};
constexpr std::string_view FINGERPRINT_TAG{"Bitcoin SHRINCS fingerprint"};
constexpr std::string_view KEYGEN_TAG{"Bitcoin SHRINCS keygen"};

std::span<const uint8_t> AsBytes(std::string_view str)
{
    return {reinterpret_cast<const uint8_t*>(str.data()), str.size()};
}

/** HMAC-SHA512(key, data) into secure memory. */
CPrivKey SecureHMAC(std::span<const uint8_t> key, std::span<const uint8_t> data)
{
    CPrivKey out(CHMAC_SHA512::OUTPUT_SIZE);
    CHMAC_SHA512{key.data(), key.size()}.Write(data.data(), data.size()).Finalize(out.data());
    return out;
}

} // namespace

std::array<uint8_t, 64> ExtKey::TaggedNodeHash(std::span<const uint8_t> tag) const
{
    Assert(IsValid());
    std::array<uint8_t, 64> out;
    CHMAC_SHA512{tag.data(), tag.size()}.Write(m_node_key.data(), m_node_key.size()).Finalize(out.data());
    return out;
}

std::optional<ExtKey> ExtKey::FromSeed(std::span<const uint8_t> seed)
{
    if (seed.size() < MIN_SEED_SIZE || seed.size() > MAX_SEED_SIZE) return std::nullopt;
    const CPrivKey i{SecureHMAC(AsBytes(SEED_TAG), seed)};
    ExtKey ret;
    ret.m_node_key.assign(i.begin(), i.begin() + NODE_KEY_SIZE);
    std::copy(i.begin() + NODE_KEY_SIZE, i.end(), ret.m_chain_code.begin());
    return ret;
}

std::optional<ExtKey> ExtKey::Decode(std::span<const uint8_t, EXTKEY_PAYLOAD_SIZE> data)
{
    ExtKey ret;
    ret.m_depth = data[0];
    std::copy(data.begin() + 1, data.begin() + 5, ret.m_parent_fingerprint.begin());
    ret.m_child_number = ReadBE32(data.data() + 5);
    if (data[9 + CHAIN_CODE_SIZE] != 0) return std::nullopt;
    if (ret.m_depth == 0 && (ret.m_parent_fingerprint != Fingerprint{} || ret.m_child_number != 0)) return std::nullopt;
    if (ret.m_depth > 0 && ret.m_child_number < HARDENED) return std::nullopt;
    std::copy(data.begin() + 9, data.begin() + 9 + CHAIN_CODE_SIZE, ret.m_chain_code.begin());
    ret.m_node_key.assign(data.begin() + 10 + CHAIN_CODE_SIZE, data.end());
    Assert(ret.IsValid());
    return ret;
}

void ExtKey::Encode(std::span<uint8_t, EXTKEY_PAYLOAD_SIZE> out) const
{
    Assert(IsValid());
    out[0] = m_depth;
    std::copy(m_parent_fingerprint.begin(), m_parent_fingerprint.end(), out.begin() + 1);
    WriteBE32(out.data() + 5, m_child_number);
    std::copy(m_chain_code.begin(), m_chain_code.end(), out.begin() + 9);
    out[9 + CHAIN_CODE_SIZE] = 0;
    std::copy(m_node_key.begin(), m_node_key.end(), out.begin() + 10 + CHAIN_CODE_SIZE);
}

Fingerprint ExtKey::GetFingerprint() const
{
    const auto hash{TaggedNodeHash(AsBytes(FINGERPRINT_TAG))};
    Fingerprint ret;
    std::copy_n(hash.begin(), ret.size(), ret.begin());
    return ret;
}

uint256 ExtKey::GetID() const
{
    const auto hash{TaggedNodeHash(AsBytes(FINGERPRINT_TAG))};
    return uint256{std::span{hash}.first<32>()};
}

std::optional<ExtKey> ExtKey::Derive(uint32_t index) const
{
    Assert(IsValid());
    if (index < HARDENED || m_depth == MAX_DEPTH) return std::nullopt;
    CPrivKey data(1 + NODE_KEY_SIZE + 4);
    data[0] = 0;
    std::copy(m_node_key.begin(), m_node_key.end(), data.begin() + 1);
    WriteBE32(data.data() + 1 + NODE_KEY_SIZE, index);
    const CPrivKey i{SecureHMAC(m_chain_code, data)};
    ExtKey child;
    child.m_depth = m_depth + 1;
    child.m_parent_fingerprint = GetFingerprint();
    child.m_child_number = index;
    child.m_node_key.assign(i.begin(), i.begin() + NODE_KEY_SIZE);
    std::copy(i.begin() + NODE_KEY_SIZE, i.end(), child.m_chain_code.begin());
    return child;
}

CPrivKey ExtKey::KeygenSeed() const
{
    Assert(IsValid());
    CPrivKey ret{SecureHMAC(AsBytes(KEYGEN_TAG), m_node_key)};
    ret.resize(shrincs::SEED_SIZE);
    return ret;
}

KeyPair ExtKey::GetKeyPair() const
{
    const CPrivKey seed{KeygenSeed()};
    std::optional<shrincs::KeyPair> pair{shrincs::KeyGen(std::span<const uint8_t, shrincs::SEED_SIZE>{seed.data(), shrincs::SEED_SIZE}, KEY_SHAPE, KEY_DEPTH)};
    // UXMSS of depth 31 is a structure KeyGen() always accepts.
    Assert(pair.has_value());
    KeyPair ret;
    ret.seckey.assign(pair->seckey.begin(), pair->seckey.end());
    ret.pubkey = pair->pubkey;
    memory_cleanse(pair->seckey.data(), pair->seckey.size());
    return ret;
}

} // namespace shrincs_hd

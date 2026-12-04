// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <base58.h>
#include <chainparams.h>
#include <key_io.h>
#include <script/shrincs_derivation.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/check.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

using shrincs_hd::ExtKey;

namespace {
using Payload = std::array<uint8_t, shrincs_hd::EXTKEY_PAYLOAD_SIZE>;

/** Whether the 74 bytes of a node follow every rule of doc/p2mr-wallet/shrincs-derivation.md,
 *  read apart from ExtKey::Decode(): depth (1 byte), parent fingerprint (4), child number (4, most
 *  significant first), chain code (32), pad byte (1), node key (32). */
bool FollowsRules(const Payload& p)
{
    const bool no_parent{std::all_of(p.begin() + 1, p.begin() + 5, [](uint8_t b) { return b == 0; })};
    const uint32_t child{uint32_t{p[5]} << 24 | uint32_t{p[6]} << 16 | uint32_t{p[7]} << 8 | uint32_t{p[8]}};
    if (p[41] != 0) return false;
    if (p[0] == 0) return no_parent && child == 0;
    return child >= shrincs_hd::HARDENED;
}

void initialize_shrincs_extkey()
{
    // Extended keys are written with the version of the selected network: "tspr" here.
    SelectParams(ChainType::REGTEST);
}
} // namespace

/** SHRINCS derivation nodes and their extended key strings. No target here makes a key pair: that
 *  costs about 309,000 SHA-256 compressions, and the unit tests check it against the vectors. */
FUZZ_TARGET(shrincs_extkey, .init = initialize_shrincs_extkey)
{
    FuzzedDataProvider provider{buffer.data(), buffer.size()};

    // Decode() accepts exactly the 74 bytes that follow the rules.
    Payload payload{};
    const std::vector<uint8_t> bytes{provider.ConsumeBytes<uint8_t>(payload.size())};
    std::copy(bytes.begin(), bytes.end(), payload.begin());
    const std::optional<ExtKey> node{ExtKey::Decode(payload)};
    Assert(node.has_value() == FollowsRules(payload));

    // A Base58Check string of a version and the payload, maybe a byte short or long, decodes
    // exactly when it has this network's version, 78 bytes and a node that decodes.
    std::vector<unsigned char> data;
    switch (provider.ConsumeIntegralInRange<int>(0, 2)) {
    case 0: data.assign(shrincs_hd::VERSION_TESTNET.begin(), shrincs_hd::VERSION_TESTNET.end()); break;
    case 1: data.assign(shrincs_hd::VERSION_MAINNET.begin(), shrincs_hd::VERSION_MAINNET.end()); break;
    default:
        data = provider.ConsumeBytes<unsigned char>(4);
        data.resize(4);
        break;
    }
    data.insert(data.end(), payload.begin(), payload.end());
    switch (provider.ConsumeIntegralInRange<int>(0, 2)) {
    case 0: break;
    case 1: data.pop_back(); break;
    default: data.push_back(provider.ConsumeIntegral<uint8_t>()); break;
    }
    const std::string str{EncodeBase58Check(data)};
    const bool full_size{data.size() == 4 + shrincs_hd::EXTKEY_PAYLOAD_SIZE};
    const bool test_version{std::equal(shrincs_hd::VERSION_TESTNET.begin(), shrincs_hd::VERSION_TESTNET.end(), data.begin())};
    const bool main_version{std::equal(shrincs_hd::VERSION_MAINNET.begin(), shrincs_hd::VERSION_MAINNET.end(), data.begin())};
    Assert(IsShrincsExtKeyString(str) == (full_size && (test_version || main_version)));
    const std::optional<ExtKey> from_str{DecodeShrincsExtKey(str)};
    Assert(from_str.has_value() == (full_size && test_version && node.has_value()));
    if (from_str) {
        Assert(*from_str == *node);
        Assert(str.starts_with("tspr"));
        Assert(EncodeShrincsExtKey(*from_str) == str);
    }

    if (node) {
        // Encode() writes the payload back byte for byte.
        Assert(node->IsValid());
        Assert(node->Depth() == payload[0]);
        Payload written{};
        node->Encode(written);
        Assert(written == payload);
        const shrincs_hd::Fingerprint fingerprint{node->GetFingerprint()};
        const uint256 id{node->GetID()};
        Assert(std::equal(fingerprint.begin(), fingerprint.end(), id.begin()));
        Assert(node->KeygenSeed().size() == 48);

        // Children: hardened steps only, and none past depth 255.
        const uint32_t index{provider.ConsumeIntegral<uint32_t>()};
        const std::optional<ExtKey> child{node->Derive(index)};
        Assert(child.has_value() == (index >= shrincs_hd::HARDENED && node->Depth() < shrincs_hd::MAX_DEPTH));
        if (child) {
            Assert(child->IsValid());
            Assert(child->Depth() == node->Depth() + 1);
            Assert(child->ParentFingerprint() == fingerprint);
            Assert(child->ChildNumber() == index);
            Assert(node->Derive(index) == child);
            const uint32_t other{index == 0xffffffff ? index - 1 : index + 1};
            Assert(!(*Assert(node->Derive(other)) == *child));
            Payload child_payload{};
            child->Encode(child_payload);
            Assert(ExtKey::Decode(child_payload) == child);
            const std::string child_str{EncodeShrincsExtKey(*child)};
            Assert(child_str.starts_with("tspr"));
            Assert(DecodeShrincsExtKey(child_str) == child);
        }
    }

    // A master node exists exactly for seeds of 16 to 64 bytes.
    const std::vector<uint8_t> seed{provider.ConsumeBytes<uint8_t>(provider.ConsumeIntegralInRange<size_t>(0, 80))};
    const std::optional<ExtKey> master{ExtKey::FromSeed(seed)};
    Assert(master.has_value() == (seed.size() >= shrincs_hd::MIN_SEED_SIZE && seed.size() <= shrincs_hd::MAX_SEED_SIZE));
    if (master) {
        Assert(master->IsValid());
        Assert(master->Depth() == 0 && master->ChildNumber() == 0);
        Assert(master->ParentFingerprint() == shrincs_hd::Fingerprint{});
    }

    // Any other string: decoding never fails badly, and a key that decodes writes back to itself.
    const std::string any{provider.ConsumeRemainingBytesAsString()};
    if (const std::optional<ExtKey> key{DecodeShrincsExtKey(any)}) {
        Assert(IsShrincsExtKeyString(any));
        Assert(DecodeShrincsExtKey(EncodeShrincsExtKey(*key)) == key);
    }
}

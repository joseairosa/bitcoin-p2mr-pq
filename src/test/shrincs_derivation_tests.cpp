// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Tests for SHRINCS key derivation (doc/p2mr-wallet/shrincs-derivation.md). The expected values
// come from test/data/shrincs_derivation.json, which a separate Python implementation of the draft
// made (contrib/p2mr-wallet/gen_vectors.py), and from the draft's rules, written out here.

#include <chainparams.h>
#include <crypto/common.h>
#include <crypto/shrincs.h>
#include <key_io.h>
#include <script/shrincs_derivation.h>
#include <test/data/shrincs_derivation.json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/bip32.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace {

constexpr uint32_t H{0x80000000};
//! The serialized node after its version: depth, parent fingerprint, child number, chain code,
//! a zero pad byte and the node key (the draft's "Serialization" section).
constexpr size_t PAYLOAD_SIZE{1 + 4 + 4 + 32 + 1 + 32};
constexpr size_t CHAIN_CODE_POS{9};
constexpr size_t PAD_POS{41};
constexpr size_t NODE_KEY_POS{42};
static_assert(PAYLOAD_SIZE == shrincs_hd::EXTKEY_PAYLOAD_SIZE);

using Payload = std::array<uint8_t, PAYLOAD_SIZE>;

Payload Encode(const shrincs_hd::ExtKey& node)
{
    Payload out;
    node.Encode(out);
    return out;
}

//! The node at path ("m/360h/1h", as the vectors write it) below master.
std::optional<shrincs_hd::ExtKey> DeriveAlong(const shrincs_hd::ExtKey& master, const std::string& path)
{
    std::vector<uint32_t> steps;
    if (!ParseHDKeypath(path, steps)) return std::nullopt;
    std::optional<shrincs_hd::ExtKey> node{master};
    for (const uint32_t step : steps) {
        node = node->Derive(step);
        if (!node) return std::nullopt;
    }
    return node;
}

const std::vector<uint8_t> SHRINCS_CTX{'b', 'i', 't', 'c', 'o', 'i', 'n', '-', 't', 'x'};

} // namespace

BOOST_FIXTURE_TEST_SUITE(shrincs_derivation_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(vectors)
{
    UniValue file;
    BOOST_REQUIRE(file.read(json_tests::shrincs_derivation));

    // Version 0.1 of the draft fixes every key to an unbalanced tree of depth 31.
    BOOST_CHECK_EQUAL(file["structure"].get_str(), "001f");
    BOOST_CHECK_EQUAL(int{shrincs_hd::KEY_SHAPE}, int{shrincs::FXMSS_SHAPE_UNBALANCED});
    BOOST_CHECK_EQUAL(HexStr(std::vector<uint8_t>{shrincs_hd::KEY_SHAPE, shrincs_hd::KEY_DEPTH}), file["structure"].get_str());

    int nodes_checked{0};
    int keys_checked{0};
    for (const UniValue& vec : file["valid"].getValues()) {
        const std::string comment{vec["comment"].get_str()};
        const std::vector<unsigned char> seed{ParseHex(vec["seed"].get_str())};
        const std::optional<shrincs_hd::ExtKey> master{shrincs_hd::ExtKey::FromSeed(seed)};
        BOOST_REQUIRE_MESSAGE(master, comment);

        for (const UniValue& n : vec["nodes"].getValues()) {
            const std::string path{n["path"].get_str()};
            const std::optional<shrincs_hd::ExtKey> node{DeriveAlong(*master, path)};
            BOOST_REQUIRE_MESSAGE(node, comment << " " << path);
            BOOST_TEST_CONTEXT(comment << " " << path)
            {
                BOOST_CHECK_EQUAL(int{node->Depth()}, n["depth"].getInt<int>());
                BOOST_CHECK_EQUAL(node->ChildNumber(), n["child_number"].getInt<uint32_t>());
                BOOST_CHECK_EQUAL(HexStr(node->ParentFingerprint()), n["parent_fingerprint"].get_str());
                BOOST_CHECK_EQUAL(HexStr(node->GetFingerprint()), n["fingerprint"].get_str());
                // The lookup id starts with the fingerprint.
                BOOST_CHECK_EQUAL(HexStr(node->GetID()).substr(0, 8), n["fingerprint"].get_str());
                BOOST_CHECK_EQUAL(HexStr(node->KeygenSeed()), n["keygen_seed"].get_str());

                const Payload payload{Encode(*node)};
                BOOST_CHECK_EQUAL(int{payload[0]}, n["depth"].getInt<int>());
                BOOST_CHECK_EQUAL(HexStr(std::span{payload}.subspan(1, 4)), n["parent_fingerprint"].get_str());
                BOOST_CHECK_EQUAL(ReadBE32(payload.data() + 5), n["child_number"].getInt<uint32_t>());
                BOOST_CHECK_EQUAL(HexStr(std::span{payload}.subspan(CHAIN_CODE_POS, 32)), n["c"].get_str());
                BOOST_CHECK_EQUAL(int{payload[PAD_POS]}, 0);
                BOOST_CHECK_EQUAL(HexStr(std::span{payload}.subspan(NODE_KEY_POS, 32)), n["k"].get_str());
                BOOST_CHECK(shrincs_hd::ExtKey::Decode(payload) == node);

                // "sprv" on mainnet, "tspr" on every test network; each network refuses the other's string.
                const std::string sprv{n["sprv"].get_str()};
                const std::string tspr{n["tspr"].get_str()};
                BOOST_CHECK(sprv.starts_with("sprv"));
                BOOST_CHECK(tspr.starts_with("tspr"));
                BOOST_CHECK(IsShrincsExtKeyString(sprv));
                BOOST_CHECK(IsShrincsExtKeyString(tspr));
                SelectParams(ChainType::MAIN);
                BOOST_CHECK_EQUAL(EncodeShrincsExtKey(*node), sprv);
                BOOST_CHECK(DecodeShrincsExtKey(sprv) == node);
                BOOST_CHECK(!DecodeShrincsExtKey(tspr));
                for (const ChainType chain : {ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST}) {
                    SelectParams(chain);
                    BOOST_CHECK_EQUAL(EncodeShrincsExtKey(*node), tspr);
                    BOOST_CHECK(DecodeShrincsExtKey(tspr) == node);
                    BOOST_CHECK(!DecodeShrincsExtKey(sprv));
                }
                SelectParams(ChainType::MAIN);
            }
            ++nodes_checked;
        }

        for (const UniValue& k : vec["keys"].getValues()) {
            const std::string path{k["path"].get_str()};
            const std::optional<shrincs_hd::ExtKey> node{DeriveAlong(*master, path)};
            BOOST_REQUIRE_MESSAGE(node, comment << " key " << path);
            BOOST_TEST_CONTEXT(comment << " key " << path)
            {
                BOOST_CHECK_EQUAL(HexStr(node->KeygenSeed()), k["keygen_seed"].get_str());
                const shrincs_hd::KeyPair pair{node->GetKeyPair()};
                BOOST_CHECK_EQUAL(HexStr(pair.pubkey), k["pubkey"].get_str());
                BOOST_REQUIRE_EQUAL(pair.seckey.size(), shrincs::SECKEY_SIZE);
                BOOST_CHECK_EQUAL(HexStr(pair.seckey), k["seckey"].get_str());
                const std::span<const uint8_t, shrincs::SECKEY_SIZE> seckey{pair.seckey.data(), shrincs::SECKEY_SIZE};
                BOOST_CHECK(shrincs::PubKeyFromSecKey(seckey) == pair.pubkey);
                if (keys_checked == 0) {
                    // The derived key signs in both modes: stateless (what a restored wallet must
                    // do) and stateful (counter 0, which a depth-31 tree has).
                    const uint256 message{uint256::ONE};
                    const std::vector<uint8_t> stateless{shrincs::Sign(message, SHRINCS_CTX, seckey, std::nullopt)};
                    BOOST_REQUIRE_EQUAL(stateless.size(), shrincs::SL_SIGNATURE_SIZE);
                    BOOST_CHECK_EQUAL(int{stateless[0]}, 255);
                    BOOST_CHECK(shrincs::Verify(message, stateless, SHRINCS_CTX, pair.pubkey));
                    const std::vector<uint8_t> stateful{shrincs::Sign(message, SHRINCS_CTX, seckey, uint64_t{0})};
                    BOOST_REQUIRE(!stateful.empty());
                    BOOST_CHECK_NE(int{stateful[0]}, 255);
                    BOOST_CHECK_EQUAL(stateful.size(), shrincs::SignatureSizeForIndicator(stateful[0]));
                    BOOST_CHECK_LT(stateful.size(), shrincs::SL_SIGNATURE_SIZE);
                    BOOST_CHECK(shrincs::Verify(message, stateful, SHRINCS_CTX, pair.pubkey));
                }
            }
            ++keys_checked;
        }
    }
    BOOST_CHECK_EQUAL(nodes_checked, 33);
    BOOST_CHECK_EQUAL(keys_checked, 8);

    for (const UniValue& len : file["invalid_seed_lengths"].getValues()) {
        BOOST_CHECK_MESSAGE(!shrincs_hd::ExtKey::FromSeed(std::vector<uint8_t>(len.getInt<size_t>(), 0x5a)), "seed of " << len.getInt<size_t>() << " bytes");
    }
    // The bounds themselves are valid.
    BOOST_CHECK(shrincs_hd::ExtKey::FromSeed(std::vector<uint8_t>(16, 0x5a)));
    BOOST_CHECK(shrincs_hd::ExtKey::FromSeed(std::vector<uint8_t>(64, 0x5a)));

    int invalid_checked{0};
    for (const UniValue& e : file["invalid_ext"].getValues()) {
        const std::optional<ChainType> chain{ChainTypeFromString(e["chain"].get_str())};
        BOOST_REQUIRE(chain);
        SelectParams(*chain);
        BOOST_CHECK_MESSAGE(!DecodeShrincsExtKey(e["ext"].get_str()), e["comment"].get_str());
        ++invalid_checked;
    }
    BOOST_CHECK_EQUAL(invalid_checked, 11);
    SelectParams(ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(derive_rules)
{
    const shrincs_hd::ExtKey master{*shrincs_hd::ExtKey::FromSeed(std::vector<uint8_t>(32, 0x11))};
    BOOST_CHECK_EQUAL(int{master.Depth()}, 0);
    BOOST_CHECK_EQUAL(master.ChildNumber(), 0U);
    BOOST_CHECK(master.ParentFingerprint() == shrincs_hd::Fingerprint{});

    // Only hardened children exist.
    for (const uint32_t index : {0U, 1U, 1000U, H - 1}) {
        BOOST_CHECK_MESSAGE(!master.Derive(index), "index " << index);
    }
    for (const uint32_t index : {H, H + 1, 0xffffffffU}) {
        const std::optional<shrincs_hd::ExtKey> child{master.Derive(index)};
        BOOST_REQUIRE(child);
        BOOST_CHECK_EQUAL(int{child->Depth()}, 1);
        BOOST_CHECK_EQUAL(child->ChildNumber(), index);
        BOOST_CHECK(child->ParentFingerprint() == master.GetFingerprint());
    }
    BOOST_CHECK(*master.Derive(H) == *master.Derive(H));
    BOOST_CHECK(!(*master.Derive(H) == *master.Derive(H + 1)));
    BOOST_CHECK(!(master.Derive(H)->KeygenSeed() == master.Derive(H + 1)->KeygenSeed()));

    // A node at depth 255 has no children: its depth byte would overflow.
    shrincs_hd::ExtKey node{master};
    for (uint32_t depth = 1; depth <= 255; ++depth) {
        const std::optional<shrincs_hd::ExtKey> child{node.Derive(H + depth)};
        BOOST_REQUIRE_MESSAGE(child, "depth " << depth);
        node = *child;
    }
    BOOST_CHECK_EQUAL(int{node.Depth()}, 255);
    BOOST_CHECK(!node.Derive(H));
    SelectParams(ChainType::REGTEST);
    BOOST_CHECK(DecodeShrincsExtKey(EncodeShrincsExtKey(node)) == node);
    SelectParams(ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(decode_rules)
{
    const shrincs_hd::ExtKey master{*shrincs_hd::ExtKey::FromSeed(std::vector<uint8_t>(32, 0x22))};
    const shrincs_hd::ExtKey child{*master.Derive(H + 7)};
    BOOST_CHECK(shrincs_hd::ExtKey::Decode(Encode(master)) == master);
    BOOST_CHECK(shrincs_hd::ExtKey::Decode(Encode(child)) == child);

    Payload bad{Encode(child)};
    bad[PAD_POS] = 0x01;
    BOOST_CHECK(!shrincs_hd::ExtKey::Decode(bad));

    bad = Encode(child);
    WriteBE32(bad.data() + 5, H - 1);
    BOOST_CHECK(!shrincs_hd::ExtKey::Decode(bad));

    bad = Encode(master);
    bad[1] = 0x01;
    BOOST_CHECK(!shrincs_hd::ExtKey::Decode(bad));

    bad = Encode(master);
    WriteBE32(bad.data() + 5, H);
    BOOST_CHECK(!shrincs_hd::ExtKey::Decode(bad));

    // A child's parent fingerprint is not checked against anything: any value decodes.
    bad = Encode(child);
    bad[1] = bad[2] = bad[3] = bad[4] = 0;
    const std::optional<shrincs_hd::ExtKey> orphan{shrincs_hd::ExtKey::Decode(bad)};
    BOOST_REQUIRE(orphan);
    BOOST_CHECK(orphan->GetFingerprint() == child.GetFingerprint());
    BOOST_CHECK(orphan->ParentFingerprint() == shrincs_hd::Fingerprint{});

    // Strings: another length or a broken checksum is refused, and no secp256k1 xprv decodes.
    SelectParams(ChainType::REGTEST);
    const std::string good{EncodeShrincsExtKey(child)};
    BOOST_CHECK(DecodeShrincsExtKey(good) == child);
    std::string broken{good};
    broken.back() = broken.back() == '1' ? '2' : '1';
    BOOST_CHECK(!DecodeShrincsExtKey(broken));
    BOOST_CHECK(!DecodeShrincsExtKey(good.substr(0, good.size() - 1)));
    BOOST_CHECK(!DecodeShrincsExtKey(good + "1"));
    BOOST_CHECK(!DecodeShrincsExtKey(""));
    SelectParams(ChainType::MAIN);
}

BOOST_AUTO_TEST_SUITE_END()

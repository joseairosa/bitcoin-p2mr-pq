// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/sha256.h>
#include <crypto/shrincs.h>
#include <test/data/shrincs_vectors.json.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

// The vectors in data/shrincs_vectors.json come from the SHRINCS reference implementation
// (SHRINCS/shrincs-bip impl/shrincs.py at ab78e53e), via contrib/p2mr-pq/gen_shrincs_vectors.py.
// That script also checks them against the official test vectors of the same commit.

namespace {

UniValue ReadVectors()
{
    UniValue v;
    if (!v.read(json_tests::shrincs_vectors) || !v.isObject()) throw std::runtime_error("shrincs_vectors.json: parse error");
    return v;
}

std::vector<uint8_t> HexField(const UniValue& v, const std::string& key) { return ParseHex(v[key].get_str()); }

template <size_t N>
std::array<uint8_t, N> ToArray(const std::vector<uint8_t>& v)
{
    if (v.size() != N) throw std::runtime_error("wrong length in test vector");
    std::array<uint8_t, N> a;
    std::copy(v.begin(), v.end(), a.begin());
    return a;
}

std::optional<uint64_t> StateCounter(const UniValue& v)
{
    if (v["state_ctr"].isNull()) return std::nullopt;
    return v["state_ctr"].getInt<uint64_t>();
}

std::optional<std::array<uint8_t, shrincs::HASH_SIZE>> OptRand(const UniValue& v)
{
    const auto bytes{HexField(v, "opt_rand")};
    if (bytes.empty()) return std::nullopt;
    return ToArray<shrincs::HASH_SIZE>(bytes);
}

const UniValue& FindValid(const UniValue& vectors, const std::string& name)
{
    const UniValue& valid{vectors["valid"]};
    for (size_t i = 0; i < valid.size(); ++i) {
        if (valid[i]["name"].get_str() == name) return valid[i];
    }
    throw std::runtime_error("no valid vector named " + name);
}

std::array<uint8_t, shrincs::SEED_SIZE> TestSeed(const std::string& label)
{
    std::array<uint8_t, CSHA256::OUTPUT_SIZE * 2> digest;
    CSHA256().Write(UCharCast(label.data()), label.size()).Write(UCharCast("1"), 1).Finalize(digest.data());
    CSHA256().Write(UCharCast(label.data()), label.size()).Write(UCharCast("2"), 1).Finalize(digest.data() + CSHA256::OUTPUT_SIZE);
    std::array<uint8_t, shrincs::SEED_SIZE> seed;
    std::copy_n(digest.begin(), seed.size(), seed.begin());
    return seed;
}

std::vector<uint8_t> FlipBit(std::vector<uint8_t> v, size_t bit)
{
    v.at(bit / 8) ^= uint8_t(1u << (bit % 8));
    return v;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(shrincs_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(keygen_matches_reference)
{
    const UniValue vectors{ReadVectors()};
    const UniValue& keygen{vectors["keygen"]};
    BOOST_REQUIRE_EQUAL(keygen.size(), 8U);
    for (size_t i = 0; i < keygen.size(); ++i) {
        const UniValue& v{keygen[i]};
        const std::string label{v["label"].get_str()};
        const auto seed{ToArray<shrincs::SEED_SIZE>(HexField(v, "seed"))};
        const auto structure{HexField(v, "structure")};
        BOOST_REQUIRE_EQUAL(structure.size(), 2U);
        const auto keypair{shrincs::KeyGen(seed, structure[0], structure[1])};
        BOOST_REQUIRE_MESSAGE(keypair.has_value(), label);
        BOOST_CHECK_MESSAGE(HexStr(keypair->seckey) == v["seckey"].get_str(), label);
        BOOST_CHECK_MESSAGE(HexStr(keypair->pubkey) == v["pubkey"].get_str(), label);
        BOOST_CHECK_MESSAGE(shrincs::PubKeyFromSecKey(keypair->seckey) == keypair->pubkey, label);
    }
}

BOOST_AUTO_TEST_CASE(sign_and_verify_match_reference)
{
    const UniValue vectors{ReadVectors()};
    const UniValue& valid{vectors["valid"]};
    BOOST_REQUIRE_EQUAL(valid.size(), 20U);
    for (size_t i = 0; i < valid.size(); ++i) {
        const UniValue& v{valid[i]};
        const std::string name{v["name"].get_str()};
        const auto seckey{ToArray<shrincs::SECKEY_SIZE>(HexField(v, "seckey"))};
        const auto pubkey{HexField(v, "pubkey")};
        const auto message{HexField(v, "message")};
        const auto ctx{HexField(v, "ctx")};
        const auto expected{HexField(v, "signature")};
        BOOST_CHECK_MESSAGE(HexStr(shrincs::PubKeyFromSecKey(seckey)) == HexStr(pubkey), name);

        // Signing is deterministic for a given (state_ctr, opt_rand), so it must give the reference's bytes.
        const auto sig{shrincs::Sign(message, ctx, seckey, StateCounter(v), OptRand(v))};
        BOOST_CHECK_MESSAGE(HexStr(sig) == HexStr(expected), name);

        BOOST_CHECK_MESSAGE(shrincs::Verify(message, expected, ctx, pubkey), name);
        BOOST_REQUIRE_MESSAGE(!expected.empty(), name);
        BOOST_CHECK_MESSAGE(expected.size() == shrincs::SignatureSizeForIndicator(expected[0]), name);
    }
}

BOOST_AUTO_TEST_CASE(reference_rejections)
{
    // Each of these was rejected by the reference verifier when the vectors were made.
    const UniValue vectors{ReadVectors()};
    const UniValue& invalid{vectors["invalid"]};
    BOOST_REQUIRE_EQUAL(invalid.size(), 37U);
    for (size_t i = 0; i < invalid.size(); ++i) {
        const UniValue& v{invalid[i]};
        BOOST_CHECK_MESSAGE(!shrincs::Verify(HexField(v, "message"), HexField(v, "signature"), HexField(v, "ctx"), HexField(v, "pubkey")),
                            v["name"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(signature_size_rule)
{
    BOOST_CHECK_EQUAL(shrincs::SignatureSizeForIndicator(shrincs::STATELESS_INDICATOR), 5777U);
    BOOST_CHECK_EQUAL(shrincs::SignatureSizeForIndicator(254), shrincs::SF_SIGNATURE_SIZE_MIN);
    BOOST_CHECK_EQUAL(shrincs::SignatureSizeForIndicator(0), shrincs::SF_SIGNATURE_SIZE_MAX);
    for (unsigned height = 0; height < 255; ++height) {
        // indicator (1) || R (16) || index (ceil(min(depth, 64) / 8)) || counter (2) || 32 chains || auth path
        const unsigned depth{255 - height};
        const size_t index_size{(std::min(depth, 64u) + 7) / 8};
        const size_t expected{1 + 16 + index_size + 2 + 32 * 16 + 16 * depth};
        BOOST_CHECK_EQUAL(shrincs::SignatureSizeForIndicator(uint8_t(height)), expected);
        BOOST_CHECK_LT(expected, shrincs::SL_SIGNATURE_SIZE);
        BOOST_CHECK_GT(expected, 520U); // every SHRINCS signature is a large stack element
    }
}

BOOST_AUTO_TEST_CASE(every_bit_flip_rejected)
{
    const UniValue vectors{ReadVectors()};
    // A depth-1 stateful signature (548 bytes): flip every bit, cut it to every shorter
    // length, and lengthen it.
    {
        const UniValue v{FindValid(vectors, "btc uxmss-31 state 0 (depth 1)")};
        const auto pubkey{HexField(v, "pubkey")}, message{HexField(v, "message")}, ctx{HexField(v, "ctx")}, sig{HexField(v, "signature")};
        BOOST_REQUIRE_EQUAL(sig.size(), shrincs::SF_SIGNATURE_SIZE_MIN);
        BOOST_REQUIRE(shrincs::Verify(message, sig, ctx, pubkey));
        for (size_t bit = 0; bit < sig.size() * 8; ++bit) {
            BOOST_CHECK_MESSAGE(!shrincs::Verify(message, FlipBit(sig, bit), ctx, pubkey), "stateful bit " << bit);
        }
        for (size_t len = 0; len < sig.size(); ++len) {
            BOOST_CHECK(!shrincs::Verify(message, std::span{sig}.first(len), ctx, pubkey));
        }
        auto longer{sig};
        longer.push_back(0);
        BOOST_CHECK(!shrincs::Verify(message, longer, ctx, pubkey));
        for (size_t bit = 0; bit < message.size() * 8; ++bit) {
            BOOST_CHECK(!shrincs::Verify(FlipBit(message, bit), sig, ctx, pubkey));
        }
        for (size_t bit = 0; bit < pubkey.size() * 8; ++bit) {
            BOOST_CHECK(!shrincs::Verify(message, sig, ctx, FlipBit(pubkey, bit)));
        }
    }
    // Deep stateful signatures (4619 bytes with an 8-byte index, and 1579 bytes): one bit in every byte.
    for (const char* name : {"btc uxmss-255 state 255 (depth 255, index 0)", "btc uxmss-255 state 64 (depth 65)"}) {
        const UniValue v{FindValid(vectors, name)};
        const auto pubkey{HexField(v, "pubkey")}, message{HexField(v, "message")}, ctx{HexField(v, "ctx")}, sig{HexField(v, "signature")};
        BOOST_REQUIRE(shrincs::Verify(message, sig, ctx, pubkey));
        for (size_t byte = 0; byte < sig.size(); ++byte) {
            BOOST_CHECK_MESSAGE(!shrincs::Verify(message, FlipBit(sig, byte * 8 + byte % 8), ctx, pubkey), name << " byte " << byte);
        }
    }
    // Stateless (5777 bytes): after the indicator byte, the signature is 361 16-byte values
    // (R, the FORS secrets and paths, and the hypertree's chains and paths). Flip one bit in
    // each value, at a different byte and bit each time.
    {
        const UniValue v{FindValid(vectors, "btc stateless deterministic")};
        const auto pubkey{HexField(v, "pubkey")}, message{HexField(v, "message")}, ctx{HexField(v, "ctx")}, sig{HexField(v, "signature")};
        BOOST_REQUIRE_EQUAL(sig.size(), 1 + 361 * shrincs::HASH_SIZE);
        BOOST_REQUIRE(shrincs::Verify(message, sig, ctx, pubkey));
        BOOST_CHECK(!shrincs::Verify(message, FlipBit(sig, 0), ctx, pubkey));
        for (size_t value = 0; value < 361; ++value) {
            const size_t byte{1 + value * shrincs::HASH_SIZE + value % shrincs::HASH_SIZE};
            BOOST_CHECK_MESSAGE(!shrincs::Verify(message, FlipBit(sig, byte * 8 + value % 8), ctx, pubkey), "stateless value " << value);
        }
    }
}

BOOST_AUTO_TEST_CASE(context_and_binding)
{
    const UniValue vectors{ReadVectors()};
    const UniValue& valid{vectors["valid"]};
    for (size_t i = 0; i < valid.size(); ++i) {
        const UniValue& v{valid[i]};
        const std::string name{v["name"].get_str()};
        const auto pubkey{HexField(v, "pubkey")}, message{HexField(v, "message")}, ctx{HexField(v, "ctx")}, sig{HexField(v, "signature")};
        auto longer_ctx{ctx};
        longer_ctx.push_back(0);
        BOOST_CHECK_MESSAGE(!shrincs::Verify(message, sig, longer_ctx, pubkey), name);
        auto longer_message{message};
        longer_message.push_back(0);
        BOOST_CHECK_MESSAGE(!shrincs::Verify(longer_message, sig, ctx, pubkey), name);
        // Each signature binds every part of the public key: pk_seed, sl_root and sf_root.
        for (size_t part = 0; part < 3; ++part) {
            BOOST_CHECK_MESSAGE(!shrincs::Verify(message, sig, ctx, FlipBit(pubkey, part * 128 + 7)), name << " part " << part);
        }
    }
}

BOOST_AUTO_TEST_CASE(argument_checks)
{
    const UniValue vectors{ReadVectors()};
    const UniValue v{FindValid(vectors, "btc uxmss-31 state 0 (depth 1)")};
    const auto pubkey{HexField(v, "pubkey")}, message{HexField(v, "message")}, ctx{HexField(v, "ctx")}, sig{HexField(v, "signature")};
    const auto seckey{ToArray<shrincs::SECKEY_SIZE>(HexField(v, "seckey"))};

    BOOST_CHECK(!shrincs::Verify(message, sig, ctx, std::span{pubkey}.first(47)));
    auto pubkey49{pubkey};
    pubkey49.push_back(0);
    BOOST_CHECK(!shrincs::Verify(message, sig, ctx, pubkey49));
    BOOST_CHECK(!shrincs::Verify(message, std::vector<uint8_t>{}, ctx, pubkey));
    const std::vector<uint8_t> ctx256(256, 0);
    BOOST_CHECK(!shrincs::Verify(message, sig, ctx256, pubkey));
    BOOST_CHECK(shrincs::Sign(message, ctx256, seckey, 0).empty());

    const auto seed{TestSeed("argument checks")};
    BOOST_CHECK(!shrincs::KeyGen(seed, /*shape=*/2, 5));
    BOOST_CHECK(!shrincs::KeyGen(seed, shrincs::FXMSS_SHAPE_BALANCED, shrincs::SIGNER_MAX_BALANCED_DEPTH + 1));
    auto bad_structure{seckey};
    bad_structure[64] = 2;
    BOOST_CHECK(shrincs::Sign(message, ctx, bad_structure, 0).empty());
    bad_structure[64] = shrincs::FXMSS_SHAPE_BALANCED;
    bad_structure[65] = shrincs::BXMSS_MAX_DEPTH + 1;
    BOOST_CHECK(shrincs::Sign(message, ctx, bad_structure, 0).empty());
}

BOOST_AUTO_TEST_CASE(leaf_selection)
{
    using shrincs::SelectStatefulLeaf;
    using Leaf = std::pair<uint64_t, uint8_t>;
    constexpr uint8_t U{shrincs::FXMSS_SHAPE_UNBALANCED}, B{shrincs::FXMSS_SHAPE_BALANCED};
    BOOST_CHECK(!SelectStatefulLeaf(U, 5, std::nullopt));
    BOOST_CHECK(!SelectStatefulLeaf(U, 0, 0)); // a depth-zero tree has no usable leaf
    BOOST_CHECK(SelectStatefulLeaf(U, 5, 0) == Leaf(1, 254));
    BOOST_CHECK(SelectStatefulLeaf(U, 5, 4) == Leaf(1, 250));
    BOOST_CHECK(SelectStatefulLeaf(U, 5, 5) == Leaf(0, 250));
    BOOST_CHECK(!SelectStatefulLeaf(U, 5, 6));
    BOOST_CHECK(SelectStatefulLeaf(U, 255, 255) == Leaf(0, 0));
    BOOST_CHECK(SelectStatefulLeaf(B, 5, 31) == Leaf(31, 250));
    BOOST_CHECK(!SelectStatefulLeaf(B, 5, 32));
    BOOST_CHECK(SelectStatefulLeaf(B, 64, UINT64_MAX) == Leaf(UINT64_MAX, 191));
    BOOST_CHECK(!SelectStatefulLeaf(B, 65, 0));
}

BOOST_AUTO_TEST_CASE(roundtrip_and_key_separation)
{
    const std::vector<uint8_t> message(32, 0x42), ctx{'b', 'i', 't', 'c', 'o', 'i', 'n', '-', 't', 'x'};
    const auto unbalanced{shrincs::KeyGen(TestSeed("roundtrip unbalanced"), shrincs::FXMSS_SHAPE_UNBALANCED, 3)};
    const auto balanced{shrincs::KeyGen(TestSeed("roundtrip balanced"), shrincs::FXMSS_SHAPE_BALANCED, 2)};
    BOOST_REQUIRE(unbalanced && balanced);
    for (const auto* kp : {&*unbalanced, &*balanced}) {
        const auto* other{kp == &*unbalanced ? &*balanced : &*unbalanced};
        // Every stateful leaf, then the first counter past the last leaf, which signs statelessly.
        for (uint64_t state = 0; state <= 4; ++state) {
            const auto sig{shrincs::Sign(message, ctx, kp->seckey, state)};
            BOOST_REQUIRE(!sig.empty());
            BOOST_CHECK_EQUAL(sig[0] == shrincs::STATELESS_INDICATOR, state == 4);
            BOOST_CHECK(shrincs::Verify(message, sig, ctx, kp->pubkey));
            BOOST_CHECK(!shrincs::Verify(message, sig, ctx, other->pubkey));
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()

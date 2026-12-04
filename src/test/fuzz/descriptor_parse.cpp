// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <base58.h>
#include <chainparams.h>
#include <crypto/shrincs.h>
#include <hash.h>
#include <key_io.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/script.h>
#include <script/shrincs_derivation.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <serialize.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util/descriptor.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <array>
#include <cassert>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

//! The converter of mocked descriptors, needs to be initialized when the target is.
MockedDescriptorConverter MOCKED_DESC_CONVERTER;

/** SHRINCS keys for mr() leaves (doc/p2mr-wallet/mr-descriptors.md), written as '$' and two hex
 *  characters in a mocked descriptor. Each public key is a plain 48-byte value: a real SHRINCS key
 *  costs about 309,000 SHA-256 compressions to make, too slow for a fuzz input. For the same
 *  reason no extended private key here parses: each is for another network or broken, so it only
 *  reaches the errors, which must never quote it. */
class MockedShrincsKeys
{
    static constexpr size_t COUNT{256};
    std::array<std::string, COUNT> m_strings;
    std::array<bool, COUNT> m_secret{};

    static shrincs_hd::ExtKey Master(size_t i)
    {
        const uint256 seed{(HashWriter{} << std::string{"mocked SHRINCS seed"} << uint32_t(i)).GetSHA256()};
        return *Assert(shrincs_hd::ExtKey::FromSeed(std::span<const uint8_t>{seed.begin(), seed.end()}));
    }

public:
    //! Run with mainnet selected. Leaves mainnet selected.
    void Init()
    {
        std::array<std::string, COUNT> test_network;
        SelectParams(ChainType::REGTEST);
        for (size_t i{0}; i < COUNT; ++i) test_network[i] = EncodeShrincsExtKey(Master(i));
        SelectParams(ChainType::MAIN);
        for (size_t i{0}; i < COUNT; ++i) {
            const uint256 hash{(HashWriter{} << std::string{"mocked SHRINCS key"} << uint32_t(i)).GetSHA256()};
            std::vector<uint8_t> pubkey(hash.begin(), hash.end());
            pubkey.insert(pubkey.end(), hash.begin(), hash.begin() + (shrincs::PUBKEY_SIZE - pubkey.size()));
            const std::string fingerprint{HexStr(std::span<const uint8_t>{hash.begin(), 4})};
            switch (i % 6) {
            case 0: // a public key
                m_strings[i] = HexStr(pubkey);
                break;
            case 1: // a public key with an origin written with h
                m_strings[i] = "[" + fingerprint + "/360h/1h/0h/0h/" + util::ToString(i) + "h]" + HexStr(pubkey);
                break;
            case 2: // a public key with an origin written with '
                m_strings[i] = "[" + fingerprint + "/360'/1'/0']" + HexStr(pubkey);
                break;
            case 3: // an extended private key of a test network
                m_strings[i] = test_network[i];
                break;
            case 4: { // a mainnet extended private key with a broken checksum
                std::string str{EncodeShrincsExtKey(Master(i))};
                str.back() = str.back() == 'z' ? 'y' : 'z';
                m_strings[i] = std::move(str);
                break;
            }
            case 5: { // a mainnet extended private key whose pad byte is not zero
                std::array<uint8_t, shrincs_hd::EXTKEY_PAYLOAD_SIZE> payload;
                Master(i).Encode(payload);
                payload[41] = 1;
                std::vector<unsigned char> data(shrincs_hd::VERSION_MAINNET.begin(), shrincs_hd::VERSION_MAINNET.end());
                data.insert(data.end(), payload.begin(), payload.end());
                m_strings[i] = EncodeBase58Check(data);
                break;
            }
            }
            m_secret[i] = i % 6 >= 3;
            if (m_secret[i]) {
                assert(m_strings[i].starts_with(i % 6 == 3 ? "tspr" : "sprv"));
                assert(!DecodeShrincsExtKey(m_strings[i]));
            }
        }
    }

    /** Replace each '$' and two hex characters with a key, and collect the extended private keys
     *  put in. nullopt for a '$' without two hex characters after it. */
    std::optional<std::string> Substitute(std::string_view desc, std::vector<std::string>& secrets) const
    {
        std::string ret;
        ret.reserve(desc.size());
        for (size_t i{0}; i < desc.size();) {
            if (desc[i] != '$') {
                ret += desc[i++];
                continue;
            }
            if (i + 3 > desc.size()) return {};
            const auto idx{MOCKED_DESC_CONVERTER.IdxFromHex(desc.substr(i + 1, 2))};
            if (!idx) return {};
            ret += m_strings[*idx];
            if (m_secret[*idx]) secrets.push_back(m_strings[*idx]);
            i += 3;
        }
        return ret;
    }
};

MockedShrincsKeys MOCKED_SHRINCS_KEYS;

/** Test a successfully parsed descriptor. */
static void TestDescriptor(const Descriptor& desc, FlatSigningProvider& sig_provider, std::string& dummy, std::optional<bool>& is_ranged, std::optional<bool>& is_solvable)
{
    // Trivial helpers.
    (void)desc.IsRange();
    (void)desc.IsSingleType();
    (void)desc.GetOutputType();

    if (is_ranged.has_value()) {
        assert(desc.IsRange() == *is_ranged);
    } else {
        is_ranged = desc.IsRange();
    }
    if (is_solvable.has_value()) {
        assert(desc.IsSolvable() == *is_solvable);
    } else {
        is_solvable = desc.IsSolvable();
    }

    // Serialization to string representation.
    (void)desc.ToString();
    (void)desc.ToPrivateString(sig_provider, dummy);
    (void)desc.ToNormalizedString(sig_provider, dummy);

    // Serialization to Script.
    DescriptorCache cache;
    std::vector<CScript> out_scripts;
    (void)desc.Expand(0, sig_provider, out_scripts, sig_provider, &cache);
    (void)desc.ExpandPrivate(0, sig_provider, sig_provider);
    (void)desc.ExpandFromCache(0, cache, out_scripts, sig_provider);

    // If we could serialize to script we must be able to infer using the same provider.
    if (!out_scripts.empty()) {
        assert(InferDescriptor(out_scripts.back(), sig_provider));

        // The ScriptSize() must match the size of the serialized Script. (ScriptSize() is set for all descs but 'combo()'.)
        const bool is_combo{!desc.IsSingleType()};
        assert(is_combo || desc.ScriptSize() == out_scripts.back().size());
    }

    const auto max_sat_maxsig{desc.MaxSatisfactionWeight(true)};
    const auto max_sat_nonmaxsig{desc.MaxSatisfactionWeight(false)};
    // Whether an estimate is available must not depend on the signature-size
    // assumption, and assuming non-max-size signatures must never increase it.
    assert(max_sat_maxsig.has_value() == max_sat_nonmaxsig.has_value());
    assert(max_sat_nonmaxsig <= max_sat_maxsig);
    const auto max_elems{desc.MaxSatisfactionElems()};
    // We must be able to estimate the max satisfaction size for any solvable descriptor (but combo).
    const bool is_nontop_or_nonsolvable{!*is_solvable || !desc.GetOutputType()};
    const bool is_input_size_info_set{max_sat_maxsig && max_sat_nonmaxsig && max_elems};
    assert(is_input_size_info_set || is_nontop_or_nonsolvable);

    auto max_key_expr = desc.GetMaxKeyExpr();
    auto key_count = desc.GetKeyCount();
    assert((max_key_expr == 0 && key_count == 0) || max_key_expr + 1 == key_count);
}

/** More checks for a successfully parsed mr() descriptor (doc/p2mr-wallet/mr-descriptors.md). */
static void TestMRDescriptor(const Descriptor& desc, const FlatSigningProvider& keys)
{
    // Its string form parses back to the same string.
    const std::string str{desc.ToString()};
    FlatSigningProvider keys_again;
    std::string error;
    const auto again{Parse(str, keys_again, error, /*require_checksum=*/true)};
    assert(again.size() == 1 && again[0]->ToString() == str);

    std::vector<CScript> scripts;
    FlatSigningProvider out;
    if (!desc.Expand(0, keys, scripts, out)) return;
    assert(scripts.size() == 1);
    // A P2MR output: OP_2 and the root of the one tree that out now holds. No Taproot data.
    const CScript& script_pubkey{scripts[0]};
    assert(script_pubkey.IsPayToMerkleRoot());
    const std::vector<unsigned char> program(script_pubkey.begin() + 2, script_pubkey.end());
    assert(out.mr_trees.size() == 1 && out.mr_trees.contains(uint256{program}));
    assert(out.tr_trees.empty());

    // The largest dummy witness the signer makes fits the sizes the descriptor reports.
    SignatureData sigdata;
    if (ProduceSignature(out, DUMMY_MAXIMUM_SIGNATURE_CREATOR, script_pubkey, sigdata)) {
        int64_t weight{0};
        for (const auto& elem : sigdata.scriptWitness.stack) {
            weight += GetSizeOfCompactSize(elem.size()) + elem.size();
        }
        const auto max_weight{desc.MaxSatisfactionWeight(/*use_max_sig=*/true)};
        const auto max_elems{desc.MaxSatisfactionElems()};
        assert(max_weight && weight <= *max_weight);
        assert(max_elems && int64_t(sigdata.scriptWitness.stack.size()) <= *max_elems);
    }
}

void initialize_descriptor_parse()
{
    static ECC_Context ecc_context{};
    SelectParams(ChainType::MAIN);
}

void initialize_mocked_descriptor_parse()
{
    initialize_descriptor_parse();
    MOCKED_DESC_CONVERTER.Init();
}

FUZZ_TARGET(mocked_descriptor_parse, .init = initialize_mocked_descriptor_parse)
{
    const std::string mocked_descriptor{buffer.begin(), buffer.end()};
    if (const auto descriptor = MOCKED_DESC_CONVERTER.GetDescriptor(mocked_descriptor)) {
        if (IsTooExpensive(MakeUCharSpan(*descriptor))) return;
        FlatSigningProvider signing_provider;
        std::string error;
        const auto desc = Parse(*descriptor, signing_provider, error);
        std::optional<bool> is_ranged;
        std::optional<bool> is_solvable;
        for (const auto& d : desc) {
            assert(d);
            TestDescriptor(*d, signing_provider, error, is_ranged, is_solvable);
        }
    }
}

void initialize_mocked_mr_descriptor_parse()
{
    initialize_mocked_descriptor_parse();
    MOCKED_SHRINCS_KEYS.Init();
}

/** mr() descriptors: '%' and two hex characters name a secp256k1 key, as in mocked_descriptor_parse,
 *  and '$' and two hex characters a SHRINCS key. */
FUZZ_TARGET(mocked_mr_descriptor_parse, .init = initialize_mocked_mr_descriptor_parse)
{
    const std::string mocked_descriptor{buffer.begin(), buffer.end()};
    const auto with_ec_keys{MOCKED_DESC_CONVERTER.GetDescriptor(mocked_descriptor)};
    if (!with_ec_keys) return;
    // As in mocked_descriptor_parse. SHRINCS keys go in after this check: they cost nothing to
    // parse, and their origins would count as deep derivation paths.
    if (IsTooExpensive(MakeUCharSpan(*with_ec_keys))) return;
    std::vector<std::string> secrets;
    const auto descriptor{MOCKED_SHRINCS_KEYS.Substitute(*with_ec_keys, secrets)};
    if (!descriptor) return;

    FlatSigningProvider signing_provider;
    std::string error;
    const auto desc = Parse(*descriptor, signing_provider, error);
    // No error quotes an extended private key, or 16 of its characters in a row. libFuzzer learns
    // the keys' characters from comparisons such as the ones below, and copies them into other parts
    // of the descriptor, which an error may quote as written. That text is not a key, so a window of
    // a key counts only when the descriptor, with each key put in replaced by '$', does not hold it.
    std::string without_keys{*descriptor};
    for (const std::string& secret : secrets) {
        for (size_t at{without_keys.find(secret)}; at != std::string::npos; at = without_keys.find(secret, at + 1)) {
            without_keys.replace(at, secret.size(), "$");
        }
    }
    for (const std::string& secret : secrets) {
        for (size_t pos{0}; pos + 16 <= secret.size(); ++pos) {
            const std::string_view window{std::string_view{secret}.substr(pos, 16)};
            assert(error.find(window) == std::string::npos || without_keys.find(window) != std::string::npos);
        }
    }
    std::optional<bool> is_ranged;
    std::optional<bool> is_solvable;
    for (const auto& d : desc) {
        assert(d);
        TestDescriptor(*d, signing_provider, error, is_ranged, is_solvable);
        if (d->ToString().starts_with("mr(")) TestMRDescriptor(*d, signing_provider);
    }
}

FUZZ_TARGET(descriptor_parse, .init = initialize_descriptor_parse)
{
    if (IsTooExpensive(buffer)) return;

    const std::string descriptor(buffer.begin(), buffer.end());
    FlatSigningProvider signing_provider;
    std::string error;
    for (const bool require_checksum : {true, false}) {
        const auto desc = Parse(descriptor, signing_provider, error, require_checksum);
        std::optional<bool> is_ranged;
        std::optional<bool> is_solvable;
        for (const auto& d : desc) {
            assert(d);
            TestDescriptor(*d, signing_provider, error, is_ranged, is_solvable);
        }
    }
}

// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Tests for mr() descriptors (doc/p2mr-wallet/mr-descriptors.md) and for signing BIP 360 P2MR
// outputs with them. Expected values come from test/data/p2mr_descriptors.json, which a separate
// Python implementation of the draft made (contrib/p2mr-wallet/gen_vectors.py), from BIP 360's
// construction vectors, and from tr() for the trees that tr() can also describe.

#include <addresstype.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <crypto/shrincs.h>
#include <hash.h>
#include <key.h>
#include <key_io.h>
#include <outputtype.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/shrincs_derivation.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <serialize.h>
#include <test/data/bip360_p2mr_construction.json.h>
#include <test/data/p2mr_descriptors.json.h>
#include <test/util/setup_common.h>
#include <test/util/transaction_utils.h>
#include <uint256.h>
#include <univalue.h>
#include <util/bip32.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace {

using valtype = std::vector<unsigned char>;

constexpr CAmount AMOUNT{100'000};
// The documented contract (doc/p2mr-pq.md, doc/p2mr-wallet/mr-descriptors.md).
constexpr int LEAF_C0{0xc0};
constexpr int LEAF_C2{0xc2};
constexpr size_t SHRINCS_STATELESS_SIG{5777};
//! Script flags once both prototype deployments are active (see GetBlockScriptFlags).
const script_verify_flags CONSENSUS_FLAGS{MANDATORY_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_TAPSCRIPT_PQ};

//! Parse a descriptor that must give exactly one descriptor.
std::unique_ptr<Descriptor> ParseOne(const std::string& text, FlatSigningProvider& keys, bool require_checksum = false)
{
    std::string error;
    auto parsed{Parse(text, keys, error, require_checksum)};
    BOOST_REQUIRE_MESSAGE(parsed.size() == 1, "parse of " << text << " failed: " << error);
    return std::move(parsed.front());
}

//! The parser's error for a descriptor that must not parse.
std::string ParseError(const std::string& text)
{
    FlatSigningProvider keys;
    std::string error;
    const auto parsed{Parse(text, keys, error)};
    BOOST_CHECK_MESSAGE(parsed.empty(), "parsed, but must not: " << text);
    return error;
}

//! Whether text quotes secret, or any 16 characters of it in a row.
bool Quotes(const std::string& text, const std::string& secret)
{
    if (secret.size() < 16) return text.find(secret) != std::string::npos;
    for (size_t i = 0; i + 16 <= secret.size(); ++i) {
        if (text.find(secret.substr(i, 16)) != std::string::npos) return true;
    }
    return false;
}

struct Output {
    CScript script_pubkey;
    FlatSigningProvider provider; //!< what Expand() gives: public data only
};

Output ExpandOne(const Descriptor& desc, const SigningProvider& keys, int pos = 0)
{
    Output ret;
    std::vector<CScript> scripts;
    BOOST_REQUIRE(desc.Expand(pos, keys, scripts, ret.provider));
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    ret.script_pubkey = scripts.front();
    return ret;
}

uint256 P2MRRoot(const CScript& script_pubkey)
{
    BOOST_REQUIRE(script_pubkey.IsPayToMerkleRoot());
    return uint256{std::span<const unsigned char>{script_pubkey.data() + 2, 32}};
}

//! The script tree that Expand() recorded for a P2MR output.
const TaprootBuilder& Tree(const Output& out)
{
    const auto it{out.provider.mr_trees.find(P2MRRoot(out.script_pubkey))};
    BOOST_REQUIRE(it != out.provider.mr_trees.end());
    return it->second;
}

/** The leaves of a finished tree in descriptor order: depth first, left to right, as the vectors
 *  list them. TaprootBuilder::GetTreeTuples() gives them right to left, for Taproot as for P2MR:
 *  Insert() joins each new node to the one before it as Combine(new, old), and Combine() puts the
 *  leaves of its first argument first. */
std::vector<std::tuple<uint8_t, uint8_t, std::vector<unsigned char>>> LeavesInOrder(const TaprootBuilder& builder)
{
    auto tuples{builder.GetTreeTuples()};
    std::reverse(tuples.begin(), tuples.end());
    return tuples;
}

//! Everything a signer needs: the public data of the output and the descriptor's private keys.
FlatSigningProvider SigningData(const Descriptor& desc, const FlatSigningProvider& keys, int pos = 0)
{
    Output out{ExpandOne(desc, keys, pos)};
    FlatSigningProvider privs;
    desc.ExpandPrivate(pos, keys, privs);
    return std::move(out.provider.Merge(std::move(privs)));
}

struct Signed {
    bool complete{false};
    std::vector<valtype> stack;
    SignatureData sigdata;
};

//! Sign the only input of a transaction that spends script_pubkey. When the signer completes the
//! witness, check it with the consensus rules and with policy.
Signed SignSpend(const SigningProvider& provider, const CScript& script_pubkey, int sighash = SIGHASH_DEFAULT,
                 const BaseSignatureCreator* dummy = nullptr)
{
    const CMutableTransaction credit{BuildCreditingTransaction(script_pubkey, AMOUNT)};
    CMutableTransaction spend{BuildSpendingTransaction(CScript{}, CScriptWitness{}, CTransaction{credit})};
    PrecomputedTransactionData txdata;
    txdata.Init(spend, std::vector<CTxOut>{credit.vout[0]}, /*force=*/true);
    const MutableTransactionSignatureCreator creator{spend, 0, AMOUNT, &txdata, {.sighash_type = sighash}};
    Signed ret;
    ret.complete = ProduceSignature(provider, dummy ? *dummy : static_cast<const BaseSignatureCreator&>(creator), script_pubkey, ret.sigdata);
    ret.stack = ret.sigdata.scriptWitness.stack;
    if (ret.complete && !dummy) {
        spend.vin[0].scriptWitness = ret.sigdata.scriptWitness;
        const MutableTransactionSignatureChecker checker{&spend, 0, AMOUNT, txdata, MissingDataBehavior::ASSERT_FAIL};
        for (const script_verify_flags flags : {CONSENSUS_FLAGS, STANDARD_SCRIPT_VERIFY_FLAGS}) {
            ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
            BOOST_CHECK_MESSAGE(VerifyScript(spend.vin[0].scriptSig, script_pubkey, &spend.vin[0].scriptWitness, flags, checker, &err),
                                "witness fails: " << ScriptErrorString(err));
        }
    }
    return ret;
}

//! A witness's weight without its element count, as MaxSatisfactionWeight() counts it.
int64_t WitnessWeight(const std::vector<valtype>& stack)
{
    int64_t weight{0};
    for (const valtype& elem : stack) weight += GetSizeOfCompactSize(elem.size()) + elem.size();
    return weight;
}

// Keys for the tests that do not use the vectors.

CKey EcKey(uint8_t n)
{
    const uint256 secret{(HashWriter{} << std::string{"p2mr descriptor test key"} << n).GetSHA256()};
    CKey key;
    key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    BOOST_REQUIRE(key.IsValid());
    return key;
}

std::string XOnlyHex(const CKey& key) { return HexStr(XOnlyPubKey{key.GetPubKey()}); }

CExtKey EcExtKey(uint8_t n)
{
    const std::vector<std::byte> seed(32, std::byte{n});
    CExtKey ext;
    ext.SetSeed(seed);
    return ext;
}

//! A SHRINCS master node; its tspr string needs a test network.
shrincs_hd::ExtKey ShrincsMaster(uint8_t n)
{
    return *shrincs_hd::ExtKey::FromSeed(std::vector<uint8_t>(32, n));
}

//! The SHRINCS public key at path below master, in hex.
std::string ShrincsPubHex(const shrincs_hd::ExtKey& master, const std::vector<uint32_t>& path)
{
    shrincs_hd::ExtKey node{master};
    for (const uint32_t step : path) node = *node.Derive(step);
    return HexStr(node.GetKeyPair().pubkey);
}

constexpr uint32_t H{0x80000000};

} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_descriptor_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(descriptor_vectors)
{
    UniValue file;
    BOOST_REQUIRE(file.read(json_tests::p2mr_descriptors));

    int valid_checked{0};
    for (const UniValue& vec : file["valid"].getValues()) {
        const std::string comment{vec["comment"].get_str()};
        BOOST_TEST_CONTEXT(comment)
        {
            SelectParams(*Assert(ChainTypeFromString(vec["chain"].get_str())));
            FlatSigningProvider keys;
            const auto desc{ParseOne(vec["desc"].get_str(), keys)};
            const std::string public_str{vec["public"].get_str()};
            BOOST_CHECK_EQUAL(desc->ToString(), public_str);
            BOOST_CHECK(!desc->IsRange());
            BOOST_CHECK(desc->IsSolvable());
            BOOST_CHECK(desc->IsSingleType());
            BOOST_CHECK(desc->GetOutputType() == OutputType::BECH32M);
            BOOST_CHECK_EQUAL(desc->ScriptSize().value_or(-1), 34);

            std::string private_str;
            const bool has_private{desc->ToPrivateString(keys, private_str)};
            if (vec["private"].isNull()) {
                BOOST_CHECK(!has_private);
            } else {
                BOOST_CHECK(has_private);
                BOOST_CHECK_EQUAL(private_str, vec["private"].get_str());
            }

            const Output out{ExpandOne(*desc, keys)};
            BOOST_CHECK_EQUAL(HexStr(out.script_pubkey), vec["script_pubkey"].get_str());
            CTxDestination dest;
            BOOST_REQUIRE(ExtractDestination(out.script_pubkey, dest));
            BOOST_CHECK_EQUAL(EncodeDestination(dest), vec["address"].get_str());
            // Expand() gives public data only.
            BOOST_CHECK(out.provider.keys.empty());
            BOOST_CHECK(out.provider.shrincs_keys.empty());
            BOOST_CHECK(out.provider.shrincs_ext_keys.empty());
            BOOST_CHECK(out.provider.tr_trees.empty());

            // The leaves, depth first, and each leaf's control block.
            const TaprootBuilder& tree{Tree(out)};
            BOOST_CHECK(tree.GetMerkleRoot() == P2MRRoot(out.script_pubkey));
            const auto tuples{LeavesInOrder(tree)};
            const std::vector<UniValue>& leaves{vec["leaves"].getValues()};
            BOOST_REQUIRE_EQUAL(tuples.size(), leaves.size());
            const TaprootSpendData spenddata{tree.GetP2MRSpendData()};
            size_t control_blocks{0};
            for (const auto& [script_and_version, cbs] : spenddata.scripts) control_blocks += cbs.size();
            BOOST_CHECK_EQUAL(control_blocks, leaves.size());
            for (size_t i = 0; i < leaves.size(); ++i) {
                const auto& [depth, leaf_ver, script] = tuples[i];
                BOOST_CHECK_EQUAL(int{depth}, leaves[i]["depth"].getInt<int>());
                BOOST_CHECK_EQUAL(int{leaf_ver}, leaves[i]["leaf_version"].getInt<int>());
                BOOST_CHECK_EQUAL(HexStr(script), leaves[i]["script"].get_str());
                const uint256 leaf_hash{ComputeTapleafHash(leaf_ver, script)};
                BOOST_CHECK_EQUAL(HexStr(leaf_hash), leaves[i]["leaf_hash"].get_str());
                const valtype control{ParseHex(leaves[i]["control_block"].get_str())};
                const auto it{spenddata.scripts.find({script, int{leaf_ver}})};
                BOOST_REQUIRE(it != spenddata.scripts.end());
                BOOST_CHECK(it->second.contains(control));
                BOOST_CHECK(ComputeP2MRMerkleRoot(control, leaf_hash) == P2MRRoot(out.script_pubkey));
            }

            const std::optional<int64_t> weight{desc->MaxSatisfactionWeight(/*use_max_sig=*/true)};
            BOOST_REQUIRE(weight);
            BOOST_CHECK_EQUAL(*weight, vec["max_sat_weight"].getInt<int64_t>());
            BOOST_CHECK(desc->MaxSatisfactionWeight(/*use_max_sig=*/false) == weight);
            const std::optional<int64_t> elems{desc->MaxSatisfactionElems()};
            BOOST_REQUIRE(elems);
            BOOST_CHECK_EQUAL(*elems, vec["max_sat_elems"].getInt<int64_t>());

            for (const UniValue& k : vec["shrincs_keys"].getValues()) {
                const valtype bytes{ParseHex(k["pubkey"].get_str())};
                BOOST_REQUIRE_EQUAL(bytes.size(), shrincs::PUBKEY_SIZE);
                shrincs_hd::PubKey pubkey;
                std::copy(bytes.begin(), bytes.end(), pubkey.begin());
                KeyOriginInfo info;
                BOOST_REQUIRE(out.provider.GetShrincsKeyOrigin(pubkey, info));
                BOOST_CHECK_EQUAL(HexStr(info.fingerprint), k["fingerprint"].get_str());
                BOOST_CHECK_EQUAL(WriteHDKeypath(info.path, /*apostrophe=*/false), k["path"].get_str());
                CPrivKey seckey;
                const bool have_secret{keys.GetShrincsKey(pubkey, seckey)};
                if (k["seckey"].isNull()) {
                    BOOST_CHECK(!have_secret);
                } else {
                    BOOST_REQUIRE(have_secret);
                    BOOST_CHECK_EQUAL(HexStr(seckey), k["seckey"].get_str());
                }
            }

            // The public form parses, with its checksum, to the same output and no secrets.
            FlatSigningProvider public_keys;
            const auto public_desc{ParseOne(public_str, public_keys, /*require_checksum=*/true)};
            BOOST_CHECK_EQUAL(public_desc->ToString(), public_str);
            BOOST_CHECK(public_keys.keys.empty());
            BOOST_CHECK(public_keys.shrincs_keys.empty());
            BOOST_CHECK(public_keys.shrincs_ext_keys.empty());
            BOOST_CHECK(ExpandOne(*public_desc, public_keys).script_pubkey == out.script_pubkey);
            std::string no_private;
            BOOST_CHECK(!public_desc->ToPrivateString(public_keys, no_private));
            BOOST_CHECK_EQUAL(public_desc->MaxSatisfactionWeight(true).value_or(-1), *weight);

            // The private form parses to the same descriptor and is written back unchanged.
            if (!vec["private"].isNull()) {
                FlatSigningProvider private_keys;
                const auto private_desc{ParseOne(vec["private"].get_str(), private_keys, /*require_checksum=*/true)};
                BOOST_CHECK_EQUAL(private_desc->ToString(), public_str);
                std::string again;
                BOOST_CHECK(private_desc->ToPrivateString(private_keys, again));
                BOOST_CHECK_EQUAL(again, vec["private"].get_str());
            }

            // The normalized form uses "h" and public keys only, and gives the same output.
            std::string normalized;
            BOOST_CHECK(desc->ToNormalizedString(keys, normalized));
            BOOST_CHECK(normalized.find('\'') == std::string::npos);
            if (public_str.find('\'') == std::string::npos) BOOST_CHECK_EQUAL(normalized, public_str);
            FlatSigningProvider normalized_keys;
            BOOST_CHECK(ExpandOne(*ParseOne(normalized, normalized_keys, /*require_checksum=*/true), normalized_keys).script_pubkey == out.script_pubkey);

            // A signer with the private keys spends the output through a leaf of the tree, within
            // the descriptor's satisfaction bounds. SHRINCS keys sign statelessly.
            const FlatSigningProvider signing{SigningData(*desc, keys)};
            const Signed result{SignSpend(signing, out.script_pubkey)};
            BOOST_CHECK_EQUAL(result.complete, !vec["private"].isNull());
            if (result.complete) {
                BOOST_REQUIRE_GE(result.stack.size(), 2U);
                BOOST_CHECK_LE(WitnessWeight(result.stack), *weight);
                BOOST_CHECK_LE(int64_t(result.stack.size()), *elems);
                const valtype& script{result.stack[result.stack.size() - 2]};
                const valtype& control{result.stack.back()};
                const auto it{spenddata.scripts.find({script, control.at(0) & TAPROOT_LEAF_MASK})};
                BOOST_REQUIRE(it != spenddata.scripts.end());
                BOOST_CHECK(it->second.contains(control));
                for (size_t i = 0; i + 2 < result.stack.size(); ++i) {
                    const valtype& elem{result.stack[i]};
                    BOOST_CHECK(elem.empty() || elem.size() == 64 || elem.size() == SHRINCS_STATELESS_SIG);
                    if (elem.size() == SHRINCS_STATELESS_SIG) BOOST_CHECK_EQUAL(int{elem[0]}, 255);
                }
            }
            // Without the private keys there is nothing to sign with.
            const Signed unsigned_result{SignSpend(ExpandOne(*public_desc, public_keys).provider, out.script_pubkey)};
            BOOST_CHECK(!unsigned_result.complete);
            // A maximal dummy witness, as fee estimation makes, fits the bounds too.
            const Signed dummy{SignSpend(ExpandOne(*public_desc, public_keys).provider, out.script_pubkey, SIGHASH_DEFAULT, &DUMMY_MAXIMUM_SIGNATURE_CREATOR)};
            BOOST_CHECK(dummy.complete);
            BOOST_CHECK_LE(WitnessWeight(dummy.stack), *weight);
        }
        ++valid_checked;
    }
    BOOST_CHECK_EQUAL(valid_checked, 16);

    int invalid_checked{0};
    for (const UniValue& vec : file["invalid"].getValues()) {
        BOOST_TEST_CONTEXT(vec["comment"].get_str())
        {
            SelectParams(*Assert(ChainTypeFromString(vec["chain"].get_str())));
            const std::string error{ParseError(vec["desc"].get_str())};
            BOOST_CHECK(!error.empty());
            for (const UniValue& secret : vec["secrets"].getValues()) {
                BOOST_CHECK_MESSAGE(!Quotes(error, secret.get_str()), "the error quotes a secret: " << error);
            }
        }
        ++invalid_checked;
    }
    BOOST_CHECK_EQUAL(invalid_checked, 34);
    SelectParams(ChainType::MAIN);
}

namespace {

//! The text of a tree from BIP 360's vectors as mr() leaves, or nullopt when a leaf is not
//! pk() of a valid x-only key in a 0xc0 leaf.
std::optional<std::string> Bip360TreeText(const UniValue& node)
{
    if (node.isObject()) {
        const std::string script{node["script"].get_str()};
        if (node["leafVersion"].getInt<int>() != LEAF_C0 || script.size() != 68 || !script.starts_with("20") || !script.ends_with("ac")) return std::nullopt;
        const valtype key{ParseHex(script.substr(2, 64))};
        if (!XOnlyPubKey{key}.IsFullyValid()) return std::nullopt;
        return "pk(" + script.substr(2, 64) + ")";
    }
    if (node.size() != 2) return std::nullopt;
    const auto left{Bip360TreeText(node[0])};
    const auto right{Bip360TreeText(node[1])};
    if (!left || !right) return std::nullopt;
    return "{" + *left + "," + *right + "}";
}

} // namespace

BOOST_AUTO_TEST_CASE(bip360_vectors_as_mr)
{
    // BIP 360's construction vectors whose leaves are all pk() leaves are mr() descriptors.
    SelectParams(ChainType::MAIN);
    UniValue file;
    BOOST_REQUIRE(file.read(json_tests::bip360_p2mr_construction));
    int checked{0};
    int refused{0};
    for (const UniValue& vec : file["test_vectors"].getValues()) {
        const UniValue& tree{vec["given"]["scriptTree"]};
        if (tree.isNull()) continue;
        const std::optional<std::string> text{Bip360TreeText(tree)};
        if (!text) continue;
        BOOST_TEST_CONTEXT(vec["id"].get_str())
        {
            const std::string desc_text{"mr(" + *text + ")"};
            if (tree.isObject()) {
                // One leaf at depth 0: BIP 360 does not run its script, so mr() refuses it.
                BOOST_CHECK_EQUAL(ParseError(desc_text), "mr(): the tree must have at least two leaves");
                ++refused;
                continue;
            }
            FlatSigningProvider keys;
            const auto desc{ParseOne(desc_text, keys)};
            BOOST_CHECK_EQUAL(desc->ToString().substr(0, desc_text.size()), desc_text);
            const Output out{ExpandOne(*desc, keys)};
            const UniValue& expected{vec["expected"]};
            BOOST_CHECK_EQUAL(HexStr(out.script_pubkey), expected["scriptPubKey"].get_str());
            CTxDestination dest;
            BOOST_REQUIRE(ExtractDestination(out.script_pubkey, dest));
            BOOST_CHECK_EQUAL(EncodeDestination(dest), expected["bip350Address"].get_str());
            BOOST_CHECK_EQUAL(HexStr(P2MRRoot(out.script_pubkey)), vec["intermediary"]["merkleRoot"].get_str());
            const TaprootBuilder& builder{Tree(out)};
            const auto tuples{LeavesInOrder(builder)};
            const UniValue& leaf_hashes{vec["intermediary"]["leafHashes"]};
            const UniValue& controls{expected["scriptPathControlBlocks"]};
            BOOST_REQUIRE_EQUAL(tuples.size(), leaf_hashes.size());
            BOOST_REQUIRE_EQUAL(tuples.size(), controls.size());
            const TaprootSpendData spenddata{builder.GetP2MRSpendData()};
            for (size_t i = 0; i < tuples.size(); ++i) {
                const auto& [depth, leaf_ver, script] = tuples[i];
                BOOST_CHECK_EQUAL(int{leaf_ver}, LEAF_C0);
                BOOST_CHECK_EQUAL(HexStr(ComputeTapleafHash(leaf_ver, script)), leaf_hashes[i].get_str());
                const auto it{spenddata.scripts.find({script, int{leaf_ver}})};
                BOOST_REQUIRE(it != spenddata.scripts.end());
                BOOST_CHECK(it->second.contains(ParseHex(controls[i].get_str())));
            }
            ++checked;
        }
    }
    BOOST_CHECK_EQUAL(checked, 3);
    BOOST_CHECK_EQUAL(refused, 1);
}

BOOST_AUTO_TEST_CASE(same_tree_as_tr)
{
    // A tree of secp256k1 keys only is a tree of 0xc0 leaves, parsed exactly as tr() parses it.
    // The two outputs share their leaves, their Merkle root and their control block paths, and
    // write the tree the same way.
    SelectParams(ChainType::REGTEST);
    std::vector<std::string> k;
    for (uint8_t n = 0; n < 5; ++n) k.push_back(EncodeSecret(EcKey(n)));
    const std::string xprv0{EncodeExtKey(EcExtKey(1))};
    const std::string xpub1{EncodeExtPubKey(EcExtKey(2).Neuter())};
    const std::string internal{XOnlyHex(EcKey(100))};
    const std::vector<std::string> trees{
        "{pk(" + k[0] + "),pk(" + k[1] + ")}",
        "{pk(" + k[0] + "),{multi_a(1," + k[1] + "," + k[2] + "),sortedmulti_a(2," + k[2] + "," + k[0] + "," + k[1] + ")}}",
        "{and_v(v:pk(" + k[0] + "),older(144)),{or_d(pk(" + k[1] + "),and_v(v:pk(" + k[2] + "),after(500000))),pk(" + k[3] + ")}}",
        "{pk(" + xprv0 + "/86h/1h/0h/0/*),pk(" + xpub1 + "/1/*)}",
        "{pk(" + xprv0 + "/86h/1h/0h/<0;1>/*),{pk(" + k[4] + "),multi_a(2," + xpub1 + "/<2;3>/*," + k[0] + ")}}",
        "{pk(" + k[0] + "),{pk(" + k[1] + "),pk(" + k[0] + ")}}",
        "{{pk(" + k[0] + "),pk(" + k[1] + ")},{pk(" + k[2] + "),{pk(" + k[3] + "),pk(" + k[4] + ")}}}",
    };
    for (const std::string& tree : trees) {
        BOOST_TEST_CONTEXT(tree)
        {
            FlatSigningProvider mr_keys, tr_keys;
            std::string mr_error, tr_error;
            const auto mr_descs{Parse("mr(" + tree + ")", mr_keys, mr_error)};
            const auto tr_descs{Parse("tr(" + internal + "," + tree + ")", tr_keys, tr_error)};
            BOOST_REQUIRE_MESSAGE(!mr_descs.empty(), mr_error);
            BOOST_REQUIRE_MESSAGE(!tr_descs.empty(), tr_error);
            BOOST_REQUIRE_EQUAL(mr_descs.size(), tr_descs.size());
            for (size_t d = 0; d < mr_descs.size(); ++d) {
                const Descriptor& mr{*mr_descs[d]};
                const Descriptor& tr{*tr_descs[d]};
                BOOST_CHECK_EQUAL(mr.IsRange(), tr.IsRange());
                // The same tree text: "mr(" TREE ")" and "tr(" KEY "," TREE ")".
                const std::string mr_text{mr.ToString()};
                const std::string tr_text{tr.ToString()};
                const std::string mr_tree{mr_text.substr(3, mr_text.find('#') - 4)};
                const std::string tr_tree{tr_text.substr(4 + internal.size(), tr_text.find('#') - 5 - internal.size())};
                BOOST_CHECK_EQUAL(mr_tree, tr_tree);
                for (const int pos : {0, 7}) {
                    if (pos && !mr.IsRange()) continue;
                    const Output mr_out{ExpandOne(mr, mr_keys, pos)};
                    Output tr_out;
                    std::vector<CScript> tr_scripts;
                    BOOST_REQUIRE(tr.Expand(pos, tr_keys, tr_scripts, tr_out.provider));
                    BOOST_REQUIRE_EQUAL(tr_out.provider.tr_trees.size(), 1U);
                    const TaprootBuilder& tr_builder{tr_out.provider.tr_trees.begin()->second};
                    const TaprootBuilder& mr_builder{Tree(mr_out)};
                    BOOST_CHECK(mr_builder.GetTreeTuples() == tr_builder.GetTreeTuples());
                    const TaprootSpendData tr_spend{tr_builder.GetSpendData()};
                    BOOST_CHECK(tr_spend.merkle_root == P2MRRoot(mr_out.script_pubkey));
                    const TaprootSpendData mr_spend{mr_builder.GetP2MRSpendData()};
                    BOOST_REQUIRE_EQUAL(mr_spend.scripts.size(), tr_spend.scripts.size());
                    for (const auto& [leaf, tr_cbs] : tr_spend.scripts) {
                        BOOST_CHECK_EQUAL(leaf.second, LEAF_C0);
                        const auto it{mr_spend.scripts.find(leaf)};
                        BOOST_REQUIRE(it != mr_spend.scripts.end());
                        // BIP 341: leaf version | parity, internal key, path. BIP 360: leaf version | 1, path.
                        std::set<valtype> tr_paths, mr_paths;
                        for (const valtype& cb : tr_cbs) tr_paths.emplace(cb.begin() + 33, cb.end());
                        for (const valtype& cb : it->second) {
                            BOOST_CHECK_EQUAL(int{cb.at(0)}, LEAF_C0 | 1);
                            mr_paths.emplace(cb.begin() + 1, cb.end());
                        }
                        BOOST_CHECK(tr_paths == mr_paths);
                    }
                    BOOST_CHECK(mr_out.provider.tr_trees.empty());
                    BOOST_CHECK(mr_out.script_pubkey.IsPayToMerkleRoot());
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(parse_errors)
{
    // The C++ parser's own messages. None quotes a SHRINCS key: it may be an extended private key.
    SelectParams(ChainType::REGTEST);
    const shrincs_hd::ExtKey master{ShrincsMaster(0x31)};
    const std::string tspr{EncodeShrincsExtKey(master)};
    const std::string fp{HexStr(master.GetFingerprint())};
    const std::string s0{tspr + "/360h/1h/0h/0h/0h"};
    const std::string s1{tspr + "/360h/1h/0h/0h/1h"};
    const std::string p0{ShrincsPubHex(master, {360 | H, 1 | H, 0 | H, 0 | H, 0 | H})};
    const std::string x0{XOnlyHex(EcKey(0))};
    const std::string x1{XOnlyHex(EcKey(1))};
    const std::string xpub{EncodeExtPubKey(EcExtKey(3).Neuter())};
    const std::string xpub2{EncodeExtPubKey(EcExtKey(4).Neuter())};
    SelectParams(ChainType::MAIN);
    const std::string sprv{EncodeShrincsExtKey(master)};
    SelectParams(ChainType::REGTEST);
    shrincs_hd::ExtKey deep{master};
    for (uint32_t i = 0; i < 250; ++i) deep = *deep.Derive(H + i);
    const std::string deep_tspr{EncodeShrincsExtKey(deep)};
    std::string deep_tree{"mr("};
    for (int i = 0; i < 129; ++i) deep_tree += "{pk(" + x0 + "),";
    deep_tree += "pk(" + x1 + ")" + std::string(129, '}') + ")";

    const std::vector<std::pair<std::string, std::string>> cases{
        {"mr(pk(" + s0 + "))", "mr(): the tree must have at least two leaves"},
        {"mr()", "mr(): the tree must have at least two leaves"},
        {"mr({pk(" + s0 + ")})", "mr(): expected ',' after script expression"},
        {"mr({pk(" + x0 + "),pk(" + x1 + ")},pk(" + x0 + "))", "mr(): expected ')' after script expression"},
        {"mr({pk(" + tspr + "/360h/1),pk(" + s1 + ")})", "pk(): SHRINCS key derivation steps must be hardened"},
        {"mr({pk([" + fp + "/360/1h]" + p0 + "),pk(" + s1 + ")})", "pk(): SHRINCS key origins must use hardened steps only"},
        {"mr({pk(" + tspr + "/360h/*h),pk(" + s1 + ")})", "pk(): SHRINCS keys cannot be ranged"},
        {"mr({pk(" + tspr + "/360h/*),pk(" + s1 + ")})", "pk(): SHRINCS keys cannot be ranged"},
        {"mr({pk(" + tspr + "/360h/<0h;1h>),pk(" + s1 + ")})", "pk(): SHRINCS keys cannot have multipath steps"},
        {"mr({pk(" + p0 + "/0h),pk(" + s1 + ")})", "pk(): SHRINCS public keys cannot have derivation steps"},
        {"mr({pk(" + deep_tspr + "/0h/1h/2h/3h/4h/5h),pk(" + s1 + ")})", "pk(): SHRINCS key derivation cannot go past depth 255"},
        {"mr({multi_a(1," + s0 + "," + s0 + "),pk(" + s1 + ")})", "Multi: a SHRINCS key appears twice in one leaf"},
        {"mr({sortedmulti_a(1," + s0 + "," + p0 + "),pk(" + s1 + ")})", "Multi: a SHRINCS key appears twice in one leaf"},
        {"mr({and_v(v:pk(" + s0 + "),older(10)),pk(" + s1 + ")})", "SHRINCS keys are only allowed in pk(), multi_a() and sortedmulti_a() leaves"},
        {"mr({pkh(" + s0 + "),pk(" + s1 + ")})", "SHRINCS keys are only allowed in pk(), multi_a() and sortedmulti_a() leaves"},
        {"tr(" + x0 + ",pk(" + s0 + "))", "pk(): SHRINCS keys are only allowed in mr() leaves"},
        {"tr(" + s0 + ")", "tr(): SHRINCS keys are only allowed in mr() leaves"},
        {"rawtr(" + s0 + ")", "rawtr(): SHRINCS keys are only allowed in mr() leaves"},
        {"wsh(pk(" + s0 + "))", "pk(): SHRINCS keys are only allowed in mr() leaves"},
        {"wpkh(" + s0 + ")", "wpkh(): SHRINCS keys are only allowed in mr() leaves"},
        {"combo(" + p0 + ")", "combo(): SHRINCS keys are only allowed in mr() leaves"},
        {"pk(" + p0 + ")", "pk(): SHRINCS keys are only allowed in mr() leaves"},
        {"sh(mr({pk(" + s0 + "),pk(" + s1 + ")}))", "Can only have mr at top level"},
        {"wsh(mr({pk(" + s0 + "),pk(" + s1 + ")}))", "Can only have mr at top level"},
        {"mr({pk(musig(" + x0 + "," + x1 + ")),pk(" + s1 + ")})", "pk(): musig() is only allowed in tr() and rawtr()"},
        {"mr({multi(1," + x0 + "),pk(" + s1 + ")})", "Can only have multi/sortedmulti at top level, in sh(), or in wsh()"},
        {"mr({multi_a(0," + s0 + "," + x0 + "),pk(" + s1 + ")})", "Multisig threshold cannot be 0, must be at least 1"},
        {"mr({multi_a(3," + s0 + "," + x0 + "),pk(" + s1 + ")})", "Multisig threshold cannot be larger than the number of keys; threshold is 3 but only 2 keys specified"},
        {"mr({multi_a(x," + s0 + "),pk(" + s1 + ")})", "Multi threshold 'x' is not valid"},
        {"mr({multi_a(1," + s0 + "," + xpub + "/<0;1>/*," + xpub2 + "/<0;1;2>/*),pk(" + s1 + ")})", "Multi: Multipath derivation paths have mismatched lengths"},
        {"mr({pk( " + s0 + "),pk(" + s1 + ")})", "pk(): SHRINCS key is invalid due to whitespace"},
        {"mr({pk(" + s0 + " ),pk(" + s1 + ")})", "pk(): Key path value '0h ' is not a valid uint32"},
        {"mr({pk(" + sprv + "/360h),pk(" + s1 + ")})", "pk(): SHRINCS extended private key is for another network or breaks a rule of the derivation draft"},
        {"mr({pk(tspr1111111111),pk(" + s1 + ")})", "pk(): SHRINCS extended private key is not valid"},
        {"mr({pk([" + fp + "/360h]][" + fp + "]" + p0 + "),pk(" + s1 + ")})", "pk(): Multiple ']' characters found for a single pubkey"},
        {deep_tree, "mr() supports at most 128 nesting levels"},
        {"mr(" + x0 + ")", "'" + x0 + "' is not a valid descriptor function"},
        // Errors that quote part of the descriptor show "<SHRINCS private key>" for each key.
        {"mr({foo(" + s0 + "),pk(" + s1 + ")})", "'foo(<SHRINCS private key>/360h/1h/0h/0h/0h)' is not a valid descriptor function"},
        {tspr, "'<SHRINCS private key>' is not a valid descriptor function"},
        {sprv + "/0h", "'<SHRINCS private key>/0h' is not a valid descriptor function"},
        {"mr({pk(X" + s0 + "),pk(" + s1 + ")})", "pk(): key 'X<SHRINCS private key>' is not valid"},
        {"mr({multi_a(" + tspr + "," + s0 + "),pk(" + s1 + ")})", "Multi threshold '<SHRINCS private key>' is not valid"},
        {"mr({multi_a(" + deep_tspr + "," + x0 + "),pk(" + s1 + ")})", "Multi threshold '<SHRINCS private key>' is not valid"},
        {"mr({pk(" + p0 + "),pk([" + fp + "/" + tspr + "]" + p0 + ")})", "pk(): Key path value '<SHRINCS private key>' is not a valid uint32"},
    };
    for (const auto& [text, expected] : cases) {
        BOOST_TEST_CONTEXT(text.substr(0, 120))
        {
            const std::string error{ParseError(text)};
            BOOST_CHECK_EQUAL(error, expected);
            for (const std::string& secret : {tspr, sprv, deep_tspr}) {
                BOOST_CHECK_MESSAGE(!Quotes(error, secret), "the error quotes a secret: " << error);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(boundaries)
{
    SelectParams(ChainType::REGTEST);
    const shrincs_hd::ExtKey master{ShrincsMaster(0x32)};
    const std::string tspr{EncodeShrincsExtKey(master)};
    const CKey key0{EcKey(0)}, key1{EcKey(1)};

    // Depth 128, the deepest control block (1 + 32 x 128 bytes), signs and spends.
    std::string text{"mr("};
    for (int i = 0; i < 128; ++i) text += "{pk(" + EncodeSecret(key0) + "),";
    text += "pk(" + EncodeSecret(key1) + ")" + std::string(128, '}') + ")";
    {
        FlatSigningProvider keys;
        const auto desc{ParseOne(text, keys)};
        const Output out{ExpandOne(*desc, keys)};
        const auto tuples{LeavesInOrder(Tree(out))};
        BOOST_CHECK_EQUAL(tuples.size(), 129U);
        BOOST_CHECK_EQUAL(int{std::get<0>(tuples.front())}, 1);
        BOOST_CHECK_EQUAL(int{std::get<0>(tuples.back())}, 128);
        // Only key1 signs, so the signer must use the leaf at depth 128.
        FlatSigningProvider signing{ExpandOne(*desc, keys).provider};
        signing.keys.emplace(key1.GetPubKey().GetID(), key1);
        const Signed result{SignSpend(signing, out.script_pubkey)};
        BOOST_REQUIRE(result.complete);
        BOOST_CHECK_EQUAL(result.stack.back().size(), 1U + 32 * 128);
        BOOST_CHECK_EQUAL(desc->MaxSatisfactionWeight(true).value_or(-1), 66 + 1 + 34 + 3 + 1 + 32 * 128);
    }

    // A SHRINCS key at depth 255 is valid; one more step is not (parse_errors).
    shrincs_hd::ExtKey deep{master};
    for (uint32_t i = 0; i < 250; ++i) deep = *deep.Derive(H + i);
    {
        FlatSigningProvider keys;
        const auto desc{ParseOne("mr({pk(" + EncodeShrincsExtKey(deep) + "/0h/1h/2h/3h/4h),pk(" + XOnlyHex(key0) + ")})", keys)};
        BOOST_REQUIRE_EQUAL(keys.shrincs_keys.size(), 1U);
        KeyOriginInfo info;
        const Output out{ExpandOne(*desc, keys)};
        BOOST_REQUIRE(out.provider.GetShrincsKeyOrigin(keys.shrincs_keys.begin()->first, info));
        BOOST_CHECK(std::ranges::equal(info.fingerprint, deep.GetFingerprint()));
        BOOST_CHECK_EQUAL(info.path.size(), 5U);
    }

    // multi_a takes at most 999 keys, as in tr(); a SHRINCS key counts as one of them.
    {
        std::string many{"mr({multi_a(1," + tspr + "/0h"};
        for (int i = 0; i < 999; ++i) many += "," + XOnlyHex(key0);
        many += "),pk(" + XOnlyHex(key1) + ")})";
        BOOST_CHECK_EQUAL(ParseError(many), "Cannot have 1000 keys in multi_a; must have between 1 and 999 keys, inclusive");
    }
}

BOOST_AUTO_TEST_CASE(apostrophe_rule)
{
    // One marker per key expression, as Bitcoin Core writes xprv keys: the last hardened step's.
    SelectParams(ChainType::REGTEST);
    const shrincs_hd::ExtKey master{ShrincsMaster(0x33)};
    const std::string tspr{EncodeShrincsExtKey(master)};
    const std::string fp{HexStr(master.GetFingerprint())};
    const shrincs_hd::ExtKey account{*master.Derive(H + 360)->Derive(H + 1)->Derive(H + 0)};
    const std::string account_tspr{EncodeShrincsExtKey(account)};
    const std::string other{XOnlyHex(EcKey(0))};
    const std::string pub{ShrincsPubHex(account, {H + 0, H + 0})};
    struct Case {
        std::string key;
        std::string public_form;
        std::string private_form;
    };
    const std::vector<Case> cases{
        {tspr + "/360h/1h/0h/0h/0h", "[" + fp + "/360h/1h/0h/0h/0h]" + pub, tspr + "/360h/1h/0h/0h/0h"},
        {tspr + "/360'/1'/0'/0'/0'", "[" + fp + "/360'/1'/0'/0'/0']" + pub, tspr + "/360'/1'/0'/0'/0'"},
        {tspr + "/360'/1h/0'/0h/0'", "[" + fp + "/360'/1'/0'/0'/0']" + pub, tspr + "/360'/1'/0'/0'/0'"},
        {tspr + "/360'/1'/0'/0'/0h", "[" + fp + "/360h/1h/0h/0h/0h]" + pub, tspr + "/360h/1h/0h/0h/0h"},
        {"[" + fp + "/360'/1'/0']" + account_tspr + "/0h/0h", "[" + fp + "/360h/1h/0h/0h/0h]" + pub, "[" + fp + "/360h/1h/0h]" + account_tspr + "/0h/0h"},
        {"[" + fp + "/360h/1h/0h]" + account_tspr + "/0'/0'", "[" + fp + "/360'/1'/0'/0'/0']" + pub, "[" + fp + "/360'/1'/0']" + account_tspr + "/0'/0'"},
        {"[" + fp + "/360'/1'/0'/0'/0']" + pub, "[" + fp + "/360'/1'/0'/0'/0']" + pub, ""},
        {"[" + fp + "/360h/1h/0h/0h/0h]" + pub, "[" + fp + "/360h/1h/0h/0h/0h]" + pub, ""},
    };
    for (const Case& c : cases) {
        BOOST_TEST_CONTEXT(c.key)
        {
            FlatSigningProvider keys;
            const auto desc{ParseOne("mr({pk(" + c.key + "),pk(" + other + ")})", keys)};
            const std::string public_text{desc->ToString()};
            BOOST_CHECK_EQUAL(public_text.substr(0, public_text.find('#')), "mr({pk(" + c.public_form + "),pk(" + other + ")})");
            std::string private_text;
            BOOST_CHECK_EQUAL(desc->ToPrivateString(keys, private_text), !c.private_form.empty());
            if (!c.private_form.empty()) {
                BOOST_CHECK_EQUAL(private_text.substr(0, private_text.find('#')), "mr({pk(" + c.private_form + "),pk(" + other + ")})");
            }
            std::string normalized;
            BOOST_CHECK(desc->ToNormalizedString(keys, normalized));
            BOOST_CHECK(normalized.find('\'') == std::string::npos);
            // The compatible form always uses apostrophes.
            const std::string compat{desc->ToString(/*compat_format=*/true)};
            const std::string compat_body{compat.substr(0, compat.find('#'))};
            BOOST_CHECK(compat_body.find("h/") == std::string::npos && compat_body.find("h]") == std::string::npos);
        }
    }
}

BOOST_AUTO_TEST_CASE(ranged_and_multipath_secp256k1_keys_next_to_shrincs)
{
    // A 0xc2 leaf may mix SHRINCS keys with ranged and multipath secp256k1 keys. The SHRINCS key
    // is the same at every position and in every expanded descriptor.
    SelectParams(ChainType::REGTEST);
    const shrincs_hd::ExtKey master{ShrincsMaster(0x34)};
    const std::string s0{EncodeShrincsExtKey(master) + "/360h/1h/0h/0h/0h"};
    const std::string xprv{EncodeExtKey(EcExtKey(5))};
    const std::string x1{XOnlyHex(EcKey(1))};
    {
        FlatSigningProvider keys;
        const auto desc{ParseOne("mr({multi_a(2," + s0 + "," + xprv + "/86h/1h/0h/0/*),pk(" + x1 + ")})", keys)};
        BOOST_CHECK(desc->IsRange());
        BOOST_CHECK_EQUAL(keys.shrincs_keys.size(), 1U);
        const Output out0{ExpandOne(*desc, keys, 0)};
        const Output out1{ExpandOne(*desc, keys, 1)};
        BOOST_CHECK(out0.script_pubkey != out1.script_pubkey);
        // Both positions name the same SHRINCS key and sign with it.
        for (const int pos : {0, 1}) {
            const auto tuples{LeavesInOrder(Tree(ExpandOne(*desc, keys, pos)))};
            BOOST_REQUIRE_EQUAL(tuples.size(), 2U);
            BOOST_CHECK_EQUAL(int{std::get<1>(tuples[0])}, LEAF_C2);
            const valtype& script{std::get<2>(tuples[0])};
            const valtype flagged{ParseHex("01" + ShrincsPubHex(master, {H + 360, H + 1, H + 0, H + 0, H + 0}))};
            BOOST_CHECK(std::search(script.begin(), script.end(), flagged.begin(), flagged.end()) != script.end());
            const Signed result{SignSpend(SigningData(*desc, keys, pos), ExpandOne(*desc, keys, pos).script_pubkey)};
            BOOST_CHECK(result.complete);
            BOOST_CHECK_EQUAL(result.stack.size(), 4U); // two signatures, the script, the control block
        }
    }
    {
        FlatSigningProvider keys;
        std::string error;
        const auto descs{Parse("mr({multi_a(1," + s0 + "," + xprv + "/86h/1h/0h/<0;1>/*),pk(" + x1 + ")})", keys, error)};
        BOOST_REQUIRE_MESSAGE(descs.size() == 2, error);
        BOOST_CHECK_EQUAL(keys.shrincs_keys.size(), 1U);
        BOOST_CHECK(ExpandOne(*descs[0], keys, 3).script_pubkey != ExpandOne(*descs[1], keys, 3).script_pubkey);
        const std::string text0{descs[0]->ToString()};
        const std::string text1{descs[1]->ToString()};
        BOOST_CHECK(text0.find("/0/*") != std::string::npos);
        BOOST_CHECK(text1.find("/1/*") != std::string::npos);
    }
}

BOOST_AUTO_TEST_CASE(signing)
{
    SelectParams(ChainType::REGTEST);
    const shrincs_hd::ExtKey master{ShrincsMaster(0x35)};
    const std::string tspr{EncodeShrincsExtKey(master)};
    const auto s{[&](int i) { return tspr + "/360h/1h/0h/0h/" + util::ToString(i) + "h"; }};
    const CKey key0{EcKey(10)}, key1{EcKey(11)};

    // 2 of 3 SHRINCS keys: each signer alone is incomplete, and the signatures it makes stay in
    // its signature data for a later combine.
    {
        FlatSigningProvider keys;
        const auto desc{ParseOne("mr({multi_a(2," + s(0) + "," + s(1) + "," + s(2) + "),pk(" + XOnlyHex(key0) + ")})", keys)};
        const Output out{ExpandOne(*desc, keys)};
        const FlatSigningProvider all{SigningData(*desc, keys)};
        BOOST_REQUIRE_EQUAL(all.shrincs_keys.size(), 3U);
        for (const auto& [pubkey, seckey] : all.shrincs_keys) {
            FlatSigningProvider one{out.provider};
            one.shrincs_keys.emplace(pubkey, seckey);
            const Signed result{SignSpend(one, out.script_pubkey)};
            BOOST_CHECK(!result.complete);
            BOOST_CHECK_EQUAL(result.sigdata.pq_script_sigs.size(), 1U);
            // The origins of all three keys are recorded, signed or not.
            BOOST_CHECK_EQUAL(result.sigdata.pq_misc_pubkeys.size(), 3U);
        }
        const Signed result{SignSpend(all, out.script_pubkey)};
        BOOST_REQUIRE(result.complete);
        // Two signatures and one empty element, in reverse key order, then the script and control block.
        BOOST_REQUIRE_EQUAL(result.stack.size(), 5U);
        int sigs{0};
        for (size_t i = 0; i < 3; ++i) sigs += result.stack[i].size() == SHRINCS_STATELESS_SIG;
        BOOST_CHECK_EQUAL(sigs, 2);
        // Deterministic: the same signer makes the same witness again.
        BOOST_CHECK(SignSpend(all, out.script_pubkey).stack == result.stack);
    }

    // The signer takes the leaf with the smallest witness it can complete: the BIP 340 leaf when it
    // has that key, else the SHRINCS leaf.
    {
        FlatSigningProvider keys;
        const auto desc{ParseOne("mr({pk(" + s(3) + "),{pk(" + EncodeSecret(key0) + "),pk(" + XOnlyHex(key1) + ")}})", keys)};
        const Output out{ExpandOne(*desc, keys)};
        const FlatSigningProvider all{SigningData(*desc, keys)};
        const Signed both{SignSpend(all, out.script_pubkey)};
        BOOST_REQUIRE(both.complete);
        BOOST_CHECK_EQUAL(both.stack.size(), 3U);
        BOOST_CHECK_EQUAL(both.stack[0].size(), 64U);
        BOOST_CHECK_EQUAL(int{both.stack.back()[0]}, LEAF_C0 | 1);
        FlatSigningProvider shrincs_only{all};
        shrincs_only.keys.clear();
        const Signed pq{SignSpend(shrincs_only, out.script_pubkey)};
        BOOST_REQUIRE(pq.complete);
        BOOST_CHECK_EQUAL(pq.stack[0].size(), SHRINCS_STATELESS_SIG);
        BOOST_CHECK_EQUAL(int{pq.stack.back()[0]}, LEAF_C2 | 1);
    }

    // Hybrid AND: a BIP 340 signature with key version 2 and a SHRINCS signature, both needed.
    {
        FlatSigningProvider keys;
        const auto desc{ParseOne("mr({multi_a(2," + EncodeSecret(key0) + "," + s(4) + "),pk(" + XOnlyHex(key1) + ")})", keys)};
        const Output out{ExpandOne(*desc, keys)};
        const FlatSigningProvider all{SigningData(*desc, keys)};
        const Signed result{SignSpend(all, out.script_pubkey)};
        BOOST_REQUIRE(result.complete);
        BOOST_REQUIRE_EQUAL(result.stack.size(), 4U);
        BOOST_CHECK_EQUAL(result.stack[0].size(), SHRINCS_STATELESS_SIG); // the second key's signature, on top
        BOOST_CHECK_EQUAL(result.stack[1].size(), 64U);
        FlatSigningProvider ec_only{all};
        ec_only.shrincs_keys.clear();
        BOOST_CHECK(!SignSpend(ec_only, out.script_pubkey).complete);
        FlatSigningProvider pq_only{all};
        pq_only.keys.clear();
        BOOST_CHECK(!SignSpend(pq_only, out.script_pubkey).complete);
    }

    // A hashtype: every signature carries it, and the witness still spends.
    {
        FlatSigningProvider keys;
        const auto desc{ParseOne("mr({multi_a(2," + EncodeSecret(key0) + "," + s(5) + "),pk(" + XOnlyHex(key1) + ")})", keys)};
        const Output out{ExpandOne(*desc, keys)};
        for (const int sighash : {int{SIGHASH_ALL}, int{SIGHASH_NONE}, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY}) {
            const Signed result{SignSpend(SigningData(*desc, keys), out.script_pubkey, sighash)};
            BOOST_REQUIRE(result.complete);
            BOOST_CHECK_EQUAL(result.stack[0].size(), SHRINCS_STATELESS_SIG + 1);
            BOOST_CHECK_EQUAL(int{result.stack[0].back()}, sighash);
            BOOST_CHECK_EQUAL(result.stack[1].size(), 65U);
            BOOST_CHECK_EQUAL(int{result.stack[1].back()}, sighash);
        }
    }

    // Hidden secrets: no signature, but the key origins unless they are hidden too.
    {
        FlatSigningProvider keys;
        const auto desc{ParseOne("mr({pk(" + s(6) + "),pk(" + XOnlyHex(key1) + ")})", keys)};
        const Output out{ExpandOne(*desc, keys)};
        const FlatSigningProvider all{SigningData(*desc, keys)};
        const HidingSigningProvider no_secrets{&all, /*hide_secret=*/true, /*hide_origin=*/false};
        const Signed hidden{SignSpend(no_secrets, out.script_pubkey)};
        BOOST_CHECK(!hidden.complete);
        BOOST_CHECK(hidden.sigdata.pq_script_sigs.empty());
        BOOST_CHECK_EQUAL(hidden.sigdata.pq_misc_pubkeys.size(), 1U);
        const HidingSigningProvider nothing{&all, /*hide_secret=*/true, /*hide_origin=*/true};
        const Signed bare{SignSpend(nothing, out.script_pubkey)};
        BOOST_CHECK(!bare.complete);
        BOOST_CHECK(bare.sigdata.pq_misc_pubkeys.empty());
        const HidingSigningProvider origins_hidden{&all, /*hide_secret=*/false, /*hide_origin=*/true};
        BOOST_CHECK(SignSpend(origins_hidden, out.script_pubkey).complete);
    }

    // A secret key that belongs to another public key is never used.
    {
        FlatSigningProvider keys;
        const auto desc{ParseOne("mr({pk(" + s(7) + "),pk(" + XOnlyHex(key1) + ")})", keys)};
        const Output out{ExpandOne(*desc, keys)};
        FlatSigningProvider wrong{out.provider};
        FlatSigningProvider other_keys;
        ParseOne("mr({pk(" + s(8) + "),pk(" + XOnlyHex(key1) + ")})", other_keys);
        BOOST_REQUIRE_EQUAL(keys.shrincs_keys.size(), 1U);
        BOOST_REQUIRE_EQUAL(other_keys.shrincs_keys.size(), 1U);
        wrong.shrincs_keys.emplace(keys.shrincs_keys.begin()->first, other_keys.shrincs_keys.begin()->second);
        BOOST_CHECK(!SignSpend(wrong, out.script_pubkey).complete);
    }

    // A miniscript leaf of secp256k1 keys signs as in Taproot, with key version 0.
    {
        FlatSigningProvider keys;
        const auto desc{ParseOne("mr({and_v(v:pk(" + EncodeSecret(key0) + "),pk(" + EncodeSecret(key1) + ")),pk(" + s(9) + ")})", keys)};
        const Output out{ExpandOne(*desc, keys)};
        FlatSigningProvider ec_only{SigningData(*desc, keys)};
        ec_only.shrincs_keys.clear();
        const Signed result{SignSpend(ec_only, out.script_pubkey)};
        BOOST_REQUIRE(result.complete);
        BOOST_CHECK_EQUAL(result.stack.size(), 4U);
        BOOST_CHECK_EQUAL(int{result.stack.back()[0]}, LEAF_C0 | 1);
    }
}

BOOST_AUTO_TEST_SUITE_END()

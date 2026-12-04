// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Tests for the PSBT fields of P2MR and SHRINCS (doc/p2mr-wallet/p2mr-psbt.md). The vectors in
// test/data/p2mr_psbt.json come from a separate Python implementation of the draft
// (contrib/p2mr-wallet/gen_vectors.py), which also checked each finished witness.

#include <chainparams.h>
#include <consensus/amount.h>
#include <crypto/common.h>
#include <crypto/shrincs.h>
#include <hash.h>
#include <key.h>
#include <key_io.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/shrincs_derivation.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <serialize.h>
#include <streams.h>
#include <test/data/p2mr_psbt.json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/result.h>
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
#include <vector>

namespace {

using valtype = std::vector<unsigned char>;

// The field types of the draft and of BIP 174/371, written out.
constexpr uint8_t IN_WITNESS_UTXO{0x01};
constexpr uint8_t IN_SIGHASH_TYPE{0x03};
constexpr uint8_t IN_TAP_SCRIPT_SIG{0x14};
constexpr uint8_t IN_TAP_LEAF_SCRIPT{0x15};
constexpr uint8_t IN_TAP_BIP32_DERIVATION{0x16};
constexpr uint8_t IN_PQ_SCRIPT_SIG{0x21};
constexpr uint8_t IN_PQ_KEY_DERIVATION{0x22};
constexpr uint8_t OUT_TAP_TREE{0x06};
constexpr uint8_t OUT_TAP_BIP32_DERIVATION{0x07};
constexpr uint8_t OUT_PQ_KEY_DERIVATION{0x0b};
constexpr uint8_t FLAG_SHRINCS{0x01};
static_assert(IN_PQ_SCRIPT_SIG == PSBT_IN_PQ_SCRIPT_SIG && IN_PQ_KEY_DERIVATION == PSBT_IN_PQ_KEY_DERIVATION &&
              OUT_PQ_KEY_DERIVATION == PSBT_OUT_PQ_KEY_DERIVATION);

constexpr CAmount AMOUNT{1'000'000};
const script_verify_flags CONSENSUS_FLAGS{MANDATORY_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_TAPSCRIPT_PQ};

std::string Encode(const PartiallySignedTransaction& psbt)
{
    DataStream ss{};
    ss << psbt;
    return EncodeBase64(ss);
}

PartiallySignedTransaction Decode(const std::string& base64)
{
    util::Result<PartiallySignedTransaction> psbt{DecodeBase64PSBT(base64)};
    BOOST_REQUIRE_MESSAGE(psbt, util::ErrorString(psbt).original);
    return *psbt;
}

//! A derivation value: compact size count, the leaf hashes, the fingerprint, then the path in
//! 4-byte little-endian steps (BIP 371's layout, which the draft reuses). Parsed by hand here.
void CheckDerivation(const std::pair<std::set<uint256>, KeyOriginInfo>& got, const valtype& value)
{
    BOOST_REQUIRE(!value.empty() && value[0] < 253);
    const size_t count{value[0]};
    const size_t fp_pos{1 + 32 * count};
    BOOST_REQUIRE_GE(value.size(), fp_pos + 4);
    BOOST_REQUIRE_EQUAL((value.size() - fp_pos - 4) % 4, 0U);
    std::set<uint256> hashes;
    for (size_t i = 0; i < count; ++i) hashes.insert(uint256{std::span{value}.subspan(1 + 32 * i, 32)});
    BOOST_CHECK(hashes == got.first);
    BOOST_CHECK(std::equal(value.begin() + fp_pos, value.begin() + fp_pos + 4, got.second.fingerprint.begin()));
    std::vector<uint32_t> path;
    for (size_t pos = fp_pos + 4; pos < value.size(); pos += 4) path.push_back(ReadLE32(value.data() + pos));
    BOOST_CHECK(path == got.second.path);
}

void CheckUnknown(const std::map<valtype, valtype>& unknown, const valtype& key, const valtype& value)
{
    const auto it{unknown.find(key)};
    BOOST_REQUIRE_MESSAGE(it != unknown.end(), "not kept as unknown: " << HexStr(key));
    BOOST_CHECK(it->second == value);
}

//! Check that one key-value pair of the vector's input map is where the draft puts it.
void CheckInputField(const PSBTInput& input, const valtype& key, const valtype& value)
{
    const std::span<const unsigned char> data{std::span{key}.subspan(1)};
    switch (key.at(0)) {
    case IN_WITNESS_UTXO: {
        DataStream ss{};
        ss << input.witness_utxo;
        BOOST_CHECK_EQUAL(HexStr(ss), HexStr(value));
        break;
    }
    case IN_SIGHASH_TYPE:
        BOOST_REQUIRE(input.sighash_type);
        BOOST_CHECK_EQUAL(*input.sighash_type, int(ReadLE32(value.data())));
        break;
    case IN_TAP_SCRIPT_SIG: {
        const auto it{input.m_tap_script_sigs.find({XOnlyPubKey{data.first(32)}, uint256{data.subspan(32)}})};
        BOOST_REQUIRE(it != input.m_tap_script_sigs.end());
        BOOST_CHECK(it->second == value);
        break;
    }
    case IN_TAP_LEAF_SCRIPT: {
        const valtype script(value.begin(), value.end() - 1);
        const auto it{input.m_tap_scripts.find({script, int{value.back()}})};
        BOOST_REQUIRE(it != input.m_tap_scripts.end());
        BOOST_CHECK(it->second.contains(valtype(data.begin(), data.end())));
        break;
    }
    case IN_TAP_BIP32_DERIVATION: {
        const auto it{input.m_tap_bip32_paths.find(XOnlyPubKey{data})};
        BOOST_REQUIRE(it != input.m_tap_bip32_paths.end());
        CheckDerivation(it->second, value);
        break;
    }
    case IN_PQ_SCRIPT_SIG:
        if (data.size() == 1 + 48 + 32 && data[0] == FLAG_SHRINCS) {
            const auto it{input.m_pq_script_sigs.find({valtype(data.begin(), data.begin() + 49), uint256{data.subspan(49)}})};
            BOOST_REQUIRE(it != input.m_pq_script_sigs.end());
            BOOST_CHECK(it->second == value);
        } else {
            CheckUnknown(input.unknown, key, value);
        }
        break;
    case IN_PQ_KEY_DERIVATION:
        if (data.size() == 1 + 48 && data[0] == FLAG_SHRINCS) {
            const auto it{input.m_pq_key_paths.find(valtype(data.begin(), data.end()))};
            BOOST_REQUIRE(it != input.m_pq_key_paths.end());
            CheckDerivation(it->second, value);
        } else {
            CheckUnknown(input.unknown, key, value);
        }
        break;
    default:
        CheckUnknown(input.unknown, key, value);
    }
}

void CheckOutputField(const PSBTOutput& output, const valtype& key, const valtype& value)
{
    const std::span<const unsigned char> data{std::span{key}.subspan(1)};
    switch (key.at(0)) {
    case OUT_TAP_TREE: {
        DataStream ss{};
        for (const auto& [depth, leaf_ver, script] : output.m_tap_tree) ss << depth << leaf_ver << script;
        BOOST_CHECK_EQUAL(HexStr(ss), HexStr(value));
        break;
    }
    case OUT_TAP_BIP32_DERIVATION: {
        const auto it{output.m_tap_bip32_paths.find(XOnlyPubKey{data})};
        BOOST_REQUIRE(it != output.m_tap_bip32_paths.end());
        CheckDerivation(it->second, value);
        break;
    }
    case OUT_PQ_KEY_DERIVATION:
        if (data.size() == 1 + 48 && data[0] == FLAG_SHRINCS) {
            const auto it{output.m_pq_key_paths.find(valtype(data.begin(), data.end()))};
            BOOST_REQUIRE(it != output.m_pq_key_paths.end());
            CheckDerivation(it->second, value);
        } else {
            CheckUnknown(output.unknown, key, value);
        }
        break;
    default:
        CheckUnknown(output.unknown, key, value);
    }
}

size_t InputFieldCount(const PSBTInput& input)
{
    size_t count{input.witness_utxo.IsNull() ? 0U : 1U};
    count += input.sighash_type.has_value();
    count += input.m_tap_script_sigs.size() + input.m_tap_bip32_paths.size();
    for (const auto& [_, control_blocks] : input.m_tap_scripts) count += control_blocks.size();
    count += input.m_pq_script_sigs.size() + input.m_pq_key_paths.size() + input.unknown.size();
    // A P2MR input has none of these: no key path, no internal key, no Taproot Merkle root.
    BOOST_CHECK(input.m_tap_key_sig.empty());
    BOOST_CHECK(input.m_tap_internal_key.IsNull());
    BOOST_CHECK(input.m_tap_merkle_root.IsNull());
    BOOST_CHECK(!input.non_witness_utxo);
    BOOST_CHECK(input.partial_sigs.empty() && input.hd_keypaths.empty());
    BOOST_CHECK(input.final_script_witness.IsNull() && input.final_script_sig.empty());
    return count;
}

size_t OutputFieldCount(const PSBTOutput& output)
{
    BOOST_CHECK(output.m_tap_internal_key.IsNull());
    return (output.m_tap_tree.empty() ? 0U : 1U) + output.m_tap_bip32_paths.size() + output.m_pq_key_paths.size() + output.unknown.size();
}

//! Check an extracted transaction's input 0 against the output it spends.
void CheckSpends(const CMutableTransaction& tx, const CTxOut& spent)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent});
    const MutableTransactionSignatureChecker checker{&tx, 0, spent.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
    for (const script_verify_flags flags : {CONSENSUS_FLAGS, STANDARD_SCRIPT_VERIFY_FLAGS}) {
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        BOOST_CHECK_MESSAGE(VerifyScript(tx.vin[0].scriptSig, spent.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err),
                            "the extracted witness fails: " << ScriptErrorString(err));
    }
}

CKey EcKey(uint8_t n)
{
    const uint256 secret{(HashWriter{} << std::string{"p2mr psbt test key"} << n).GetSHA256()};
    CKey key;
    key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    BOOST_REQUIRE(key.IsValid());
    return key;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_psbt_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(psbt_vectors)
{
    UniValue file;
    BOOST_REQUIRE(file.read(json_tests::p2mr_psbt));

    int valid_checked{0};
    for (const UniValue& vec : file["valid"].getValues()) {
        BOOST_TEST_CONTEXT(vec["comment"].get_str())
        {
            const std::string base64{vec["psbt"].get_str()};
            const PartiallySignedTransaction psbt{Decode(base64)};
            // Byte for byte: every field is kept, and written back in the same order.
            BOOST_CHECK_EQUAL(Encode(psbt), base64);
            BOOST_REQUIRE_EQUAL(psbt.inputs.size(), 1U);

            const UniValue& input_fields{vec["input_fields"]};
            for (const std::string& key : input_fields.getKeys()) {
                BOOST_TEST_CONTEXT("input field " << key)
                {
                    CheckInputField(psbt.inputs[0], ParseHex(key), ParseHex(input_fields[key].get_str()));
                }
            }
            BOOST_CHECK_EQUAL(InputFieldCount(psbt.inputs[0]), input_fields.size());
            const UniValue& output_fields{vec["output_fields"]};
            for (const std::string& key : output_fields.getKeys()) {
                BOOST_TEST_CONTEXT("output field " << key)
                {
                    CheckOutputField(psbt.outputs.at(0), ParseHex(key), ParseHex(output_fields[key].get_str()));
                }
            }
            BOOST_CHECK_EQUAL(OutputFieldCount(psbt.outputs.at(0)), output_fields.size());

            const UniValue& spent{vec["spent_outputs"][0]};
            const valtype spent_script{ParseHex(spent["script_pubkey"].get_str())};
            const CTxOut spent_out{spent["amount"].getInt<int64_t>(), CScript(spent_script.begin(), spent_script.end())};
            BOOST_CHECK(psbt.inputs[0].witness_utxo == spent_out);

            PartiallySignedTransaction finished{psbt};
            CMutableTransaction tx;
            const bool complete{FinalizeAndExtractPSBT(finished, tx)};
            if (vec["final_witness"].isNull()) {
                BOOST_CHECK(!complete);
                // An unfinished input keeps every field.
                BOOST_CHECK(finished.inputs[0] == psbt.inputs[0]);
            } else {
                BOOST_REQUIRE(complete);
                std::vector<valtype> expected;
                for (const UniValue& elem : vec["final_witness"].getValues()) expected.push_back(ParseHex(elem.get_str()));
                BOOST_CHECK(tx.vin[0].scriptWitness.stack == expected);
                CheckSpends(tx, spent_out);
                // The finalizer drops the PQ fields that the final witness replaces.
                const PSBTInput& done{finished.inputs[0]};
                BOOST_CHECK(done.m_pq_script_sigs.empty());
                BOOST_CHECK(done.m_pq_key_paths.empty());
                BOOST_CHECK(done.final_script_witness.stack == expected);
                // The finished PSBT round-trips byte for byte. A finished input is written with its
                // UTXO and its final witness only (PSBTInput::Serialize skips every other field once
                // a final witness exists), so that is all a reader gets back.
                const std::string finished_base64{Encode(finished)};
                const PartiallySignedTransaction reread{Decode(finished_base64)};
                BOOST_CHECK_EQUAL(Encode(reread), finished_base64);
                const PSBTInput& reread_input{reread.inputs[0]};
                BOOST_CHECK(reread_input.final_script_witness.stack == expected);
                BOOST_CHECK(reread_input.witness_utxo == spent_out);
                BOOST_CHECK(!reread_input.sighash_type);
                BOOST_CHECK(reread_input.m_tap_scripts.empty() && reread_input.m_tap_script_sigs.empty());
                BOOST_CHECK(reread_input.m_tap_bip32_paths.empty());
                BOOST_CHECK(reread_input.m_pq_script_sigs.empty() && reread_input.m_pq_key_paths.empty());
            }
        }
        ++valid_checked;
    }
    BOOST_CHECK_EQUAL(valid_checked, 11);

    int invalid_checked{0};
    for (const UniValue& vec : file["invalid"].getValues()) {
        BOOST_TEST_CONTEXT(vec["comment"].get_str())
        {
            const util::Result<PartiallySignedTransaction> psbt{DecodeBase64PSBT(vec["psbt"].get_str())};
            BOOST_REQUIRE(!psbt);
            const std::string error{util::ErrorString(psbt).original};
            BOOST_CHECK_MESSAGE(error.find(vec["error"].get_str()) != std::string::npos, "error was: " << error);
        }
        ++invalid_checked;
    }
    BOOST_CHECK_EQUAL(invalid_checked, 15);
}

BOOST_AUTO_TEST_CASE(sign_combine_finalize)
{
    // Two signers of a 2-of-3 SHRINCS leaf sign separate copies of one PSBT. Each copy is
    // incomplete; combined, they finalize to a witness that spends the output.
    SelectParams(ChainType::REGTEST);
    const shrincs_hd::ExtKey master{*shrincs_hd::ExtKey::FromSeed(std::vector<uint8_t>(32, 0x41))};
    const std::string tspr{EncodeShrincsExtKey(master)};
    const auto s{[&](int i) { return tspr + "/360h/1h/0h/0h/" + util::ToString(i) + "h"; }};
    const CKey backup{EcKey(1)};
    FlatSigningProvider keys;
    std::string error;
    const auto descs{Parse("mr({multi_a(2," + s(0) + "," + s(1) + "," + s(2) + "),pk(" + HexStr(XOnlyPubKey{backup.GetPubKey()}) + ")})", keys, error)};
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
    std::vector<CScript> scripts;
    FlatSigningProvider public_data;
    BOOST_REQUIRE(descs[0]->Expand(0, keys, scripts, public_data));
    FlatSigningProvider secrets;
    descs[0]->ExpandPrivate(0, keys, secrets);
    BOOST_REQUIRE_EQUAL(secrets.shrincs_keys.size(), 3U);

    // A change output to another mr() descriptor, which the PSBT describes too.
    FlatSigningProvider change_keys;
    const auto change{Parse("mr({pk(" + s(5) + "),pk(" + HexStr(XOnlyPubKey{backup.GetPubKey()}) + ")})", change_keys, error)};
    BOOST_REQUIRE_MESSAGE(change.size() == 1, error);
    std::vector<CScript> change_scripts;
    FlatSigningProvider change_public;
    BOOST_REQUIRE(change[0]->Expand(0, change_keys, change_scripts, change_public));

    CMutableTransaction unsigned_tx;
    unsigned_tx.version = 2;
    unsigned_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 3});
    unsigned_tx.vout.emplace_back(AMOUNT - 10'000, change_scripts[0]);
    PartiallySignedTransaction base{unsigned_tx};
    base.inputs[0].witness_utxo = CTxOut{AMOUNT, scripts[0]};
    UpdatePSBTOutput(change_public, base, 0);
    const PSBTOutput& change_out{base.outputs[0]};
    BOOST_CHECK_EQUAL(change_out.m_tap_tree.size(), 2U);
    BOOST_CHECK(change_out.m_tap_internal_key.IsNull());
    BOOST_CHECK_EQUAL(change_out.m_pq_key_paths.size(), 1U);
    BOOST_CHECK(Decode(Encode(base)).outputs[0] == change_out);

    const std::optional<PrecomputedTransactionData> txdata{PrecomputePSBTData(base)};
    BOOST_REQUIRE(txdata);
    std::vector<PartiallySignedTransaction> signed_copies;
    int signer{0};
    for (const auto& [pubkey, seckey] : secrets.shrincs_keys) {
        if (signer++ == 1) continue; // keys 1 and 3 of the sorted map sign
        FlatSigningProvider provider{public_data};
        provider.shrincs_keys.emplace(pubkey, seckey);
        PartiallySignedTransaction copy{base};
        const auto result{SignPSBTInput(provider, copy, 0, &*txdata, {.finalize = false})};
        BOOST_REQUIRE(!result.has_value());
        BOOST_CHECK(result.error() == PSBTError::INCOMPLETE);
        const PSBTInput& input{copy.inputs[0]};
        BOOST_CHECK_EQUAL(input.m_pq_script_sigs.size(), 1U);
        BOOST_CHECK_EQUAL(input.m_pq_script_sigs.begin()->second.size(), size_t{shrincs::SL_SIGNATURE_SIZE});
        BOOST_CHECK_EQUAL(input.m_pq_key_paths.size(), 3U);
        BOOST_CHECK_EQUAL(input.m_tap_scripts.size(), 2U);
        BOOST_CHECK(input.m_tap_internal_key.IsNull());
        BOOST_CHECK(input.m_tap_merkle_root.IsNull());
        BOOST_CHECK(input.sighash_type == std::nullopt);
        BOOST_CHECK(Decode(Encode(copy)).inputs[0] == input);
        signed_copies.push_back(std::move(copy));
    }
    BOOST_REQUIRE_EQUAL(signed_copies.size(), 2U);
    for (PartiallySignedTransaction alone : signed_copies) BOOST_CHECK(!FinalizePSBT(alone));

    std::optional<PartiallySignedTransaction> combined{CombinePSBTs(signed_copies)};
    BOOST_REQUIRE(combined);
    BOOST_CHECK_EQUAL(combined->inputs[0].m_pq_script_sigs.size(), 2U);
    CMutableTransaction final_tx;
    BOOST_REQUIRE(FinalizeAndExtractPSBT(*combined, final_tx));
    CheckSpends(final_tx, CTxOut{AMOUNT, scripts[0]});
    BOOST_CHECK(combined->inputs[0].m_pq_script_sigs.empty());
    // Two signatures, one empty element, the script and the control block.
    BOOST_CHECK_EQUAL(final_tx.vin[0].scriptWitness.stack.size(), 5U);

    // Signing a finished PSBT changes nothing.
    const std::string finished{Encode(*combined)};
    FlatSigningProvider everything{public_data};
    everything.shrincs_keys = secrets.shrincs_keys;
    BOOST_CHECK(SignPSBTInput(everything, *combined, 0, &*txdata, {}).has_value());
    BOOST_CHECK_EQUAL(Encode(*combined), finished);
}

BOOST_AUTO_TEST_CASE(sighash_rules)
{
    SelectParams(ChainType::REGTEST);
    const shrincs_hd::ExtKey master{*shrincs_hd::ExtKey::FromSeed(std::vector<uint8_t>(32, 0x42))};
    const std::string s0{EncodeShrincsExtKey(master) + "/360h/1h/0h/0h/0h"};
    FlatSigningProvider keys;
    std::string error;
    const auto descs{Parse("mr({pk(" + s0 + "),pk(" + HexStr(XOnlyPubKey{EcKey(2).GetPubKey()}) + ")})", keys, error)};
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
    std::vector<CScript> scripts;
    FlatSigningProvider provider;
    BOOST_REQUIRE(descs[0]->Expand(0, keys, scripts, provider));
    descs[0]->ExpandPrivate(0, keys, provider);

    CMutableTransaction unsigned_tx;
    unsigned_tx.version = 2;
    unsigned_tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    unsigned_tx.vout.emplace_back(AMOUNT - 10'000, scripts[0]);
    PartiallySignedTransaction base{unsigned_tx};
    base.inputs[0].witness_utxo = CTxOut{AMOUNT, scripts[0]};
    const std::optional<PrecomputedTransactionData> txdata{PrecomputePSBTData(base)};
    BOOST_REQUIRE(txdata);

    // P2MR signs with SIGHASH_DEFAULT unless asked, and then writes no hashtype field.
    PartiallySignedTransaction by_default{base};
    BOOST_REQUIRE(SignPSBTInput(provider, by_default, 0, &*txdata, {}).has_value());
    BOOST_CHECK(!by_default.inputs[0].sighash_type);
    BOOST_CHECK_EQUAL(by_default.inputs[0].final_script_witness.stack.at(0).size(), size_t{shrincs::SL_SIGNATURE_SIZE});

    // SIGHASH_ALL: the field is set and the signature carries the byte. Without finalize the
    // signature stays in the PQ field, and SignPSBTInput still reports a complete signature.
    PartiallySignedTransaction all_signed{base};
    const auto all_result{SignPSBTInput(provider, all_signed, 0, &*txdata, {.sighash_type = SIGHASH_ALL, .finalize = false})};
    BOOST_CHECK(all_result.has_value());
    BOOST_CHECK(all_signed.inputs[0].final_script_witness.IsNull());
    BOOST_REQUIRE(all_signed.inputs[0].sighash_type == SIGHASH_ALL);
    BOOST_REQUIRE_EQUAL(all_signed.inputs[0].m_pq_script_sigs.size(), 1U);
    const valtype& sig{all_signed.inputs[0].m_pq_script_sigs.begin()->second};
    BOOST_CHECK_EQUAL(sig.size(), shrincs::SL_SIGNATURE_SIZE + 1);
    BOOST_CHECK_EQUAL(int{sig.back()}, SIGHASH_ALL);
    {
        PartiallySignedTransaction to_finish{all_signed};
        CMutableTransaction tx;
        BOOST_REQUIRE(FinalizeAndExtractPSBT(to_finish, tx));
        CheckSpends(tx, CTxOut{AMOUNT, scripts[0]});
    }

    // A signer asked for another hashtype than the PSBT's refuses.
    {
        PartiallySignedTransaction copy{all_signed};
        const auto result{SignPSBTInput(provider, copy, 0, &*txdata, {.sighash_type = SIGHASH_NONE})};
        BOOST_REQUIRE(!result.has_value());
        BOOST_CHECK(result.error() == PSBTError::SIGHASH_MISMATCH);
    }
    // A PQ signature whose hashtype byte does not match the PSBT's field is refused.
    {
        PartiallySignedTransaction copy{all_signed};
        valtype& stored{copy.inputs[0].m_pq_script_sigs.begin()->second};
        stored.back() = SIGHASH_NONE;
        const auto result{SignPSBTInput(provider, copy, 0, &*txdata, {.sighash_type = SIGHASH_ALL})};
        BOOST_REQUIRE(!result.has_value());
        BOOST_CHECK(result.error() == PSBTError::SIGHASH_MISMATCH);
    }
    // With SIGHASH_DEFAULT, a PQ signature that carries a hashtype byte is refused.
    {
        PartiallySignedTransaction copy{all_signed};
        copy.inputs[0].sighash_type.reset();
        const auto result{SignPSBTInput(provider, copy, 0, &*txdata, {})};
        BOOST_REQUIRE(!result.has_value());
        BOOST_CHECK(result.error() == PSBTError::SIGHASH_MISMATCH);
    }
}

BOOST_AUTO_TEST_CASE(field_parsing)
{
    // Keys and values built here byte by byte, around a minimal PSBT with one P2MR input.
    SelectParams(ChainType::REGTEST);
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    tx.vout.emplace_back(1000, CScript() << OP_TRUE);
    PartiallySignedTransaction psbt{tx, /*version=*/0};
    psbt.inputs[0].witness_utxo = CTxOut{AMOUNT, CScript() << OP_2 << valtype(32, 0x11)};
    const std::string plain{Encode(psbt)};

    // Splice a raw input field into the serialized PSBT: right after the input map's first field.
    const auto with_input_field{[&](const valtype& key, const valtype& value) {
        PartiallySignedTransaction copy{psbt};
        copy.inputs[0].unknown.emplace(key, value);
        return Encode(copy);
    }};
    const valtype pubkey(48, 0x22);
    const valtype leaf_hash(32, 0x33);
    valtype sig_key{IN_PQ_SCRIPT_SIG, FLAG_SHRINCS};
    sig_key.insert(sig_key.end(), pubkey.begin(), pubkey.end());
    sig_key.insert(sig_key.end(), leaf_hash.begin(), leaf_hash.end());
    BOOST_REQUIRE_EQUAL(sig_key.size(), 82U);

    // A stateless signature (indicator 255), with and without a hashtype byte, parses.
    for (const size_t extra : {size_t{0}, size_t{1}}) {
        valtype sig(shrincs::SL_SIGNATURE_SIZE + extra, 0x44);
        sig[0] = 255;
        if (extra) sig.back() = SIGHASH_ALL;
        const PartiallySignedTransaction parsed{Decode(with_input_field(sig_key, sig))};
        BOOST_CHECK(parsed.inputs[0].unknown.empty());
        BOOST_REQUIRE_EQUAL(parsed.inputs[0].m_pq_script_sigs.size(), 1U);
        BOOST_CHECK(parsed.inputs[0].m_pq_script_sigs.begin()->second == sig);
    }
    // Every stateful size is accepted for its indicator; one byte more must be a hashtype.
    for (const uint8_t indicator : {uint8_t{0}, uint8_t{1}, uint8_t{30}, uint8_t{254}}) {
        valtype sig(shrincs::SignatureSizeForIndicator(indicator), 0x44);
        sig[0] = indicator;
        BOOST_CHECK(Decode(with_input_field(sig_key, sig)).inputs[0].m_pq_script_sigs.size() == 1);
        sig.push_back(SIGHASH_DEFAULT);
        BOOST_CHECK(!DecodeBase64PSBT(with_input_field(sig_key, sig)));
        sig.back() = SIGHASH_SINGLE;
        BOOST_CHECK(Decode(with_input_field(sig_key, sig)).inputs[0].m_pq_script_sigs.size() == 1);
        sig.push_back(SIGHASH_ALL);
        BOOST_CHECK(!DecodeBase64PSBT(with_input_field(sig_key, sig)));
    }
    // Flags this version does not define stay unknown fields, whatever their size.
    for (const uint8_t flag : {uint8_t{0x00}, uint8_t{0x03}, uint8_t{0xff}}) {
        const valtype key{IN_PQ_SCRIPT_SIG, flag, 0x01, 0x02};
        const valtype value{0x05};
        const PartiallySignedTransaction parsed{Decode(with_input_field(key, value))};
        BOOST_CHECK(parsed.inputs[0].m_pq_script_sigs.empty());
        BOOST_CHECK_EQUAL(parsed.inputs[0].unknown.size(), 1U);
        const valtype deriv_key{IN_PQ_KEY_DERIVATION, flag};
        const PartiallySignedTransaction parsed_deriv{Decode(with_input_field(deriv_key, value))};
        BOOST_CHECK(parsed_deriv.inputs[0].m_pq_key_paths.empty());
        BOOST_CHECK_EQUAL(parsed_deriv.inputs[0].unknown.size(), 1U);
    }
    // A derivation with a hardened path parses; an unhardened step is refused.
    valtype deriv_key{IN_PQ_KEY_DERIVATION, FLAG_SHRINCS};
    deriv_key.insert(deriv_key.end(), pubkey.begin(), pubkey.end());
    valtype deriv{0x01};
    deriv.insert(deriv.end(), leaf_hash.begin(), leaf_hash.end());
    deriv.insert(deriv.end(), {0xde, 0xad, 0xbe, 0xef});
    for (const uint32_t step : {0x80000168U, 0x80000001U}) {
        uint8_t le[4];
        WriteLE32(le, step);
        deriv.insert(deriv.end(), le, le + 4);
    }
    {
        const PartiallySignedTransaction parsed{Decode(with_input_field(deriv_key, deriv))};
        BOOST_REQUIRE_EQUAL(parsed.inputs[0].m_pq_key_paths.size(), 1U);
        const auto& [hashes, origin] = parsed.inputs[0].m_pq_key_paths.begin()->second;
        BOOST_CHECK_EQUAL(hashes.size(), 1U);
        BOOST_CHECK((origin.path == std::vector<uint32_t>{0x80000168U, 0x80000001U}));
        BOOST_CHECK_EQUAL(HexStr(origin.fingerprint), "deadbeef");
    }
    {
        valtype unhardened{deriv};
        unhardened.back() = 0x00; // the last step becomes 1, unhardened
        const auto parsed{DecodeBase64PSBT(with_input_field(deriv_key, unhardened))};
        BOOST_REQUIRE(!parsed);
        BOOST_CHECK(util::ErrorString(parsed).original.find("PQ key derivation path must use hardened steps only") != std::string::npos);
    }
    // A derivation with no leaf hash parses, as in BIP 371: the value format allows n = 0.
    {
        const valtype no_leaf{0x00, 0xde, 0xad, 0xbe, 0xef};
        const PartiallySignedTransaction parsed{Decode(with_input_field(deriv_key, no_leaf))};
        BOOST_REQUIRE_EQUAL(parsed.inputs[0].m_pq_key_paths.size(), 1U);
        BOOST_CHECK(parsed.inputs[0].m_pq_key_paths.begin()->second.first.empty());
        BOOST_CHECK(parsed.inputs[0].m_pq_key_paths.begin()->second.second.path.empty());
    }
    // The BIP 340 flag is refused in both PQ input fields, and a key of the wrong size too.
    for (const uint8_t type : {IN_PQ_SCRIPT_SIG, IN_PQ_KEY_DERIVATION}) {
        const auto schnorr{DecodeBase64PSBT(with_input_field(valtype{type, 0x02, 0x01}, valtype{0x05}))};
        BOOST_REQUIRE(!schnorr);
        BOOST_CHECK(util::ErrorString(schnorr).original.find("PQ fields do not take BIP 340 keys") != std::string::npos);
        const auto short_key{DecodeBase64PSBT(with_input_field(valtype{type, FLAG_SHRINCS, 0x01}, valtype{0x05}))};
        BOOST_REQUIRE(!short_key);
        BOOST_CHECK(util::ErrorString(short_key).original.find("Size of key was not") != std::string::npos);
    }
    BOOST_CHECK_EQUAL(Encode(Decode(plain)), plain);
}

BOOST_AUTO_TEST_SUITE_END()

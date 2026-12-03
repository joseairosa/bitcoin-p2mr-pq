// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Tests for the BIP 360 P2MR prototype and tapscript leaf version 0xc2 (doc/p2mr-pq.md).
// Expected values come from the documented rules, written out here as literals, not from
// the implementation's constants.

#include <addresstype.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <common/args.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <crypto/shrincs.h>
#include <deploymentinfo.h>
#include <deploymentstatus.h>
#include <hash.h>
#include <kernel/chainparams.h>
#include <key.h>
#include <key_io.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <test/data/bip360_p2mr_construction.json.h>
#include <test/data/bip360_p2mr_pqc_construction.json.h>
#include <test/data/bip360_p2mr_spending.json.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <test/util/transaction_utils.h>
#include <uint256.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using valtype = std::vector<unsigned char>;
using Stack = std::vector<valtype>;

constexpr CAmount AMOUNT{100'000};

// The documented contract (doc/p2mr-pq.md).
constexpr uint8_t LEAF_C0{0xc0};
constexpr uint8_t LEAF_C2{0xc2};
constexpr uint8_t ALGO_SHRINCS{0x01};
constexpr uint8_t ALGO_BIP340{0x02};
constexpr int64_t COST_BIP340{50};
constexpr int64_t COST_SHRINCS_STATEFUL{210};
constexpr int64_t COST_SHRINCS_STATELESS{1100};
constexpr size_t PQ_MAX_ELEMENT{6000};
const valtype SHRINCS_CTX{'b', 'i', 't', 'c', 'o', 'i', 'n', '-', 't', 'x'};
static_assert(LEAF_C2 == TAPROOT_LEAF_TAPSCRIPT_PQ && ALGO_SHRINCS == TAPSCRIPT_PQ_ALGO_SHRINCS && ALGO_BIP340 == TAPSCRIPT_PQ_ALGO_BIP340);

//! A block's script flags once both prototype deployments are active (see GetBlockScriptFlags).
const script_verify_flags CONSENSUS_FLAGS{MANDATORY_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_TAPSCRIPT_PQ};
//! The mempool's script flags.
const script_verify_flags POLICY_FLAGS{STANDARD_SCRIPT_VERIFY_FLAGS};

bool Has(script_verify_flags flags, script_verify_flag_name flag) { return bool(flags & flag); }

#define CHECK_ERR(expr, expected)                                                                         \
    do {                                                                                                  \
        const ScriptError err_{expr};                                                                     \
        BOOST_CHECK_MESSAGE(err_ == (expected), #expr " gave " << ScriptErrorString(err_) << ", expected " \
                                                               << ScriptErrorString(expected));          \
    } while (0)

valtype Bytes(const uint256& h) { return valtype(h.begin(), h.end()); }
valtype ScriptBytes(const CScript& script) { return valtype(script.begin(), script.end()); }

valtype Concat(uint8_t prefix, std::span<const unsigned char> body)
{
    valtype out{prefix};
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

valtype XOnlyBytes(const CKey& key)
{
    const XOnlyPubKey xonly{key.GetPubKey()};
    return valtype(xonly.begin(), xonly.end());
}

//! Appends a minimal push of data: tapscript policy (MINIMALDATA) rejects any other push.
CScript& PushData(CScript& script, const valtype& data)
{
    if (data.size() == 1 && data[0] >= 1 && data[0] <= 16) return script << CScript::EncodeOP_N(data[0]);
    if (data.size() == 1 && data[0] == 0x81) return script << OP_1NEGATE;
    return script << data;
}

//! Sibling hashes for a leaf at the given depth. Any values work: they only need to hash up to the root.
std::vector<uint256> Siblings(size_t depth, uint8_t seed = 0)
{
    std::vector<uint256> path;
    for (size_t i = 0; i < depth; ++i) path.push_back((HashWriter{} << seed << uint64_t{i}).GetSHA256());
    return path;
}

//! A script leaf and the sibling hashes from the leaf up to the root of its tree.
struct Leaf {
    uint8_t version;
    CScript script;
    std::vector<uint256> path;

    uint256 Hash() const { return ComputeTapleafHash(version, MakeUCharSpan(script)); }
    uint256 Root() const
    {
        uint256 k{Hash()};
        for (const uint256& node : path) k = ComputeTapbranchHash(k, node);
        return k;
    }
    //! BIP 360 control block: the leaf version with the low bit set, then the path.
    valtype Control() const
    {
        valtype control{static_cast<unsigned char>(version | 1)};
        for (const uint256& node : path) control.insert(control.end(), node.begin(), node.end());
        return control;
    }
    CScript P2MR() const { return CScript() << OP_2 << Bytes(Root()); }
};

//! A witness that runs leaf with the given initial stack.
Stack Witness(Stack args, const Leaf& leaf)
{
    args.push_back(ScriptBytes(leaf.script));
    args.push_back(leaf.Control());
    return args;
}

//! A transaction spending one output, and its signature hashing data.
class TestSpend
{
public:
    explicit TestSpend(const CScript& script_pubkey, CAmount amount = AMOUNT)
        : m_credit{BuildCreditingTransaction(script_pubkey, amount)}
    {
        CScriptWitness placeholder; // a witness, so that Init() sets up the BIP 341 data
        placeholder.stack = {{0x01}, {0x01}};
        m_tx = BuildSpendingTransaction(CScript{}, placeholder, CTransaction{m_credit});
        m_txdata.Init(m_tx, std::vector<CTxOut>{m_credit.vout[0]});
    }

    const CTxOut& Prevout() const { return m_credit.vout[0]; }
    const CMutableTransaction& Tx() const { return m_tx; }
    const PrecomputedTransactionData& TxData() const { return m_txdata; }
    void SetScriptSig(const CScript& script_sig) { m_tx.vin[0].scriptSig = script_sig; }

    //! The BIP 341/342 signature hash for a script path spend of the leaf with this hash.
    uint256 Sighash(const uint256& leaf_hash, uint8_t hash_type, uint8_t key_version, const std::optional<valtype>& annex = std::nullopt) const
    {
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = annex.has_value();
        if (annex) execdata.m_annex_hash = (HashWriter{} << *annex).GetSHA256();
        execdata.m_codeseparator_pos_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFF;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_tapleaf_hash = leaf_hash;
        execdata.m_tapscript_pq = true; // allows any key_version
        uint256 hash;
        BOOST_REQUIRE(SignatureHashSchnorr(hash, execdata, m_tx, 0, hash_type, SigVersion::TAPSCRIPT, m_txdata, MissingDataBehavior::FAIL, key_version));
        return hash;
    }

    ScriptError Run(const Stack& stack, script_verify_flags flags)
    {
        m_tx.vin[0].scriptWitness.stack = stack;
        const MutableTransactionSignatureChecker checker{&m_tx, 0, Prevout().nValue, m_txdata, MissingDataBehavior::ASSERT_FAIL};
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        const bool ok{VerifyScript(m_tx.vin[0].scriptSig, Prevout().scriptPubKey, &m_tx.vin[0].scriptWitness, flags, checker, &err)};
        BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
        return err;
    }

    //! Setting a flag never makes a failing spend pass (the rule transaction_tests and the
    //! script_flags fuzz target check). Tries all 256 combinations of eight flags, on top of P2SH
    //! and WITNESS: TAPROOT, P2MR, TAPSCRIPT_PQ and five discourage flags (P2MR depth zero,
    //! upgradable pubkey type, taproot version and witness program, and OP_SUCCESS).
    void CheckFlagsOnlyRestrict(const Stack& stack)
    {
        static const std::array<script_verify_flags, 8> FLAGS{
            SCRIPT_VERIFY_TAPROOT, SCRIPT_VERIFY_P2MR, SCRIPT_VERIFY_TAPSCRIPT_PQ, SCRIPT_VERIFY_DISCOURAGE_P2MR_DEPTH_ZERO,
            SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE, SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION,
            SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS};
        std::array<bool, size_t{1} << FLAGS.size()> ok{};
        for (size_t mask = 0; mask < ok.size(); ++mask) {
            script_verify_flags flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS};
            for (size_t i = 0; i < FLAGS.size(); ++i) {
                if ((mask >> i) & 1) flags |= FLAGS[i];
            }
            ok[mask] = Run(stack, flags) == SCRIPT_ERR_OK;
        }
        for (size_t mask = 0; mask < ok.size(); ++mask) {
            for (size_t i = 0; i < FLAGS.size(); ++i) {
                const size_t more{mask | (size_t{1} << i)};
                if (more != mask && ok[more]) BOOST_CHECK_MESSAGE(ok[mask], "adding flag " << i << " to mask " << mask << " made the spend valid");
            }
        }
    }

private:
    CMutableTransaction m_credit;
    CMutableTransaction m_tx;
    PrecomputedTransactionData m_txdata;
};

valtype SignBIP340(const CKey& key, const uint256& sighash, std::optional<uint8_t> hash_type = std::nullopt)
{
    valtype sig(64);
    BOOST_REQUIRE(key.SignSchnorr(sighash, sig, /*merkle_root=*/nullptr, uint256::ZERO));
    if (hash_type) sig.push_back(*hash_type);
    return sig;
}

//! Test keys reuse state counters across messages, which real signers must never do.
valtype SignShrincs(const shrincs::KeyPair& key, const uint256& sighash, std::optional<uint64_t> state, std::optional<uint8_t> hash_type = std::nullopt)
{
    valtype sig{shrincs::Sign(sighash, SHRINCS_CTX, key.seckey, state)};
    BOOST_REQUIRE(!sig.empty());
    if (hash_type) sig.push_back(*hash_type);
    return sig;
}

//! An unbalanced depth-3 SHRINCS key: state counters 0 to 3 sign statefully, the rest statelessly.
const shrincs::KeyPair& ShrincsKey(uint8_t seed_byte)
{
    static std::map<uint8_t, shrincs::KeyPair> keys;
    auto it{keys.find(seed_byte)};
    if (it == keys.end()) {
        std::array<uint8_t, shrincs::SEED_SIZE> seed;
        seed.fill(seed_byte);
        it = keys.emplace(seed_byte, *Assert(shrincs::KeyGen(seed, shrincs::FXMSS_SHAPE_UNBALANCED, 3))).first;
    }
    return it->second;
}

valtype CorrectlySizedShrincsSig(uint8_t indicator, uint8_t fill = 0x55)
{
    valtype sig(shrincs::SignatureSizeForIndicator(indicator), fill);
    sig[0] = indicator;
    return sig;
}

size_t CompactSizeLen(uint64_t n) { return n < 253 ? 1 : n <= 0xffff ? 3 : n <= 0xffffffff ? 5 : 9; }

//! BIP 342: a script path spend's validation weight budget is 50 plus its serialized witness size.
int64_t WeightBudget(const Stack& stack)
{
    int64_t size = CompactSizeLen(stack.size());
    for (const valtype& elem : stack) size += CompactSizeLen(elem.size()) + elem.size();
    return 50 + size;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_pq_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(p2mr_bip340_script_path)
{
    const CKey key{GenerateRandomKey()};
    for (const size_t depth : {1, 2, 7, 128}) {
        const Leaf leaf{LEAF_C0, CScript() << XOnlyBytes(key) << OP_CHECKSIG, Siblings(depth)};
        TestSpend spend{leaf.P2MR()};
        const valtype sig{SignBIP340(key, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, /*key_version=*/0))};
        CHECK_ERR(spend.Run(Witness({sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(spend.Run(Witness({sig}, leaf), POLICY_FLAGS), SCRIPT_ERR_OK);
        valtype bad_sig{sig};
        bad_sig[10] ^= 1;
        CHECK_ERR(spend.Run(Witness({bad_sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG);
        // Before activation (no SCRIPT_VERIFY_P2MR) the output is an unknown witness program.
        CHECK_ERR(spend.Run(Witness({bad_sig}, leaf), MANDATORY_SCRIPT_VERIFY_FLAGS), SCRIPT_ERR_OK);
        if (depth == 1) {
            spend.CheckFlagsOnlyRestrict(Witness({sig}, leaf));
            spend.CheckFlagsOnlyRestrict(Witness({bad_sig}, leaf));
        }
    }
}

BOOST_AUTO_TEST_CASE(p2mr_spend_rules)
{
    const CKey key{GenerateRandomKey()};
    const Leaf leaf{LEAF_C0, CScript() << XOnlyBytes(key) << OP_CHECKSIG, Siblings(2)};
    TestSpend spend{leaf.P2MR()};
    const valtype sig{SignBIP340(key, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, 0))};
    const valtype script{ScriptBytes(leaf.script)};
    const valtype control{leaf.Control()};
    const valtype annex{ANNEX_TAG, 0x01};
    CHECK_ERR(spend.Run({sig, script, control}, CONSENSUS_FLAGS), SCRIPT_ERR_OK);

    // There is no key path: a witness needs a script and a control block.
    CHECK_ERR(spend.Run(Stack{}, CONSENSUS_FLAGS), SCRIPT_ERR_P2MR_STACK_SIZE);
    CHECK_ERR(spend.Run(Stack{sig}, CONSENSUS_FLAGS), SCRIPT_ERR_P2MR_STACK_SIZE);
    CHECK_ERR(spend.Run(Stack{control}, CONSENSUS_FLAGS), SCRIPT_ERR_P2MR_STACK_SIZE);
    CHECK_ERR(spend.Run(Stack{control, annex}, CONSENSUS_FLAGS), SCRIPT_ERR_P2MR_STACK_SIZE);

    // Consensus allows an annex, and signatures commit to it.
    const valtype annex_sig{SignBIP340(key, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, 0, annex))};
    CHECK_ERR(spend.Run({annex_sig, script, control, annex}, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Run({sig, script, control, annex}, CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG);
    CHECK_ERR(spend.Run({annex_sig, script, control}, CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG);

    // The control block is 1 + 32m bytes with m at most 128.
    for (const size_t size : {0, 2, 32, 34, 1 + 32 * 129, 1 + 32 * 129 + 1}) {
        CHECK_ERR(spend.Run({sig, script, valtype(size, 0xc1)}, CONSENSUS_FLAGS), SCRIPT_ERR_P2MR_WRONG_CONTROL_SIZE);
    }
    // The control byte's low bit must be 1.
    valtype low_bit_clear{control};
    low_bit_clear[0] = LEAF_C0;
    CHECK_ERR(spend.Run({sig, script, low_bit_clear}, CONSENSUS_FLAGS), SCRIPT_ERR_P2MR_CONTROL_LOW_BIT);

    // Any other leaf version, script, sibling, sibling order or path length commits to another root.
    valtype other_version{control};
    other_version[0] = LEAF_C2 | 1;
    CHECK_ERR(spend.Run({sig, script, other_version}, CONSENSUS_FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    valtype other_sibling{control};
    other_sibling[1] ^= 1;
    CHECK_ERR(spend.Run({sig, script, other_sibling}, CONSENSUS_FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    BOOST_REQUIRE_EQUAL(control.size(), 1U + 2 * 32);
    valtype swapped{control};
    std::swap_ranges(swapped.begin() + 1, swapped.begin() + 33, swapped.begin() + 33);
    CHECK_ERR(spend.Run({sig, script, swapped}, CONSENSUS_FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    valtype longer{control};
    longer.insert(longer.end(), 32, 0x00);
    CHECK_ERR(spend.Run({sig, script, longer}, CONSENSUS_FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    valtype other_script{script};
    other_script.push_back(OP_NOP);
    CHECK_ERR(spend.Run({sig, other_script, control}, CONSENSUS_FLAGS), SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);

    for (const Stack& stack : {Stack{sig, script, control}, Stack{sig}, Stack{sig, script, low_bit_clear}, Stack{annex_sig, script, control, annex}}) {
        spend.CheckFlagsOnlyRestrict(stack);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_other_witness_programs)
{
    const Leaf leaf{LEAF_C0, CScript() << OP_1, Siblings(1)};
    const Stack witness{Witness({}, leaf)};
    {
        TestSpend spend{leaf.P2MR()};
        CHECK_ERR(spend.Run(witness, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(spend.Run(witness, POLICY_FLAGS), SCRIPT_ERR_OK);
        // Before activation any witness passes, even an empty one.
        for (const Stack& stack : {Stack{}, Stack{valtype{}}, Stack{valtype(64, 1)}, Stack{valtype(65, 1), valtype{0x01}}}) {
            CHECK_ERR(spend.Run(stack, MANDATORY_SCRIPT_VERIFY_FLAGS), SCRIPT_ERR_OK);
        }
    }
    // Witness v2 programs of other sizes are not P2MR: they stay unknown (valid, discouraged by policy).
    for (const size_t size : {2, 20, 31, 33, 40}) {
        TestSpend spend{CScript() << OP_2 << valtype(size, 0x42)};
        CHECK_ERR(spend.Run(witness, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(spend.Run(Stack{valtype{0x00}}, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(spend.Run(witness, POLICY_FLAGS), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }
    // Nor is a P2MR program wrapped in P2SH.
    {
        const CScript redeem{leaf.P2MR()};
        TestSpend spend{GetScriptForDestination(ScriptHash(redeem))};
        spend.SetScriptSig(CScript() << ScriptBytes(redeem));
        CHECK_ERR(spend.Run(witness, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(spend.Run(Stack{valtype{0x00}}, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(spend.Run(witness, POLICY_FLAGS), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_depth_zero_and_unknown_leaf_versions)
{
    for (const uint8_t version : {LEAF_C0, LEAF_C2, uint8_t{0xc4}, uint8_t{0xfe}}) {
        // BIP 360: a leaf at depth zero (a 1-byte control block) succeeds without running its
        // script, so anyone who has seen the script can spend it. Policy refuses to relay these.
        const Leaf top{version, CScript() << OP_RETURN, {}};
        TestSpend top_spend{top.P2MR()};
        CHECK_ERR(top_spend.Run(Witness({}, top), CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(top_spend.Run(Witness({}, top), POLICY_FLAGS), SCRIPT_ERR_DISCOURAGE_P2MR_DEPTH_ZERO);
        top_spend.CheckFlagsOnlyRestrict(Witness({}, top));

        // At depth one the script runs (known leaf versions) or the version is unknown.
        const Leaf deeper{version, CScript() << OP_RETURN, Siblings(1)};
        TestSpend spend{deeper.P2MR()};
        const bool known{version == LEAF_C0 || version == LEAF_C2};
        CHECK_ERR(spend.Run(Witness({}, deeper), CONSENSUS_FLAGS), known ? SCRIPT_ERR_OP_RETURN : SCRIPT_ERR_OK);
        CHECK_ERR(spend.Run(Witness({}, deeper), POLICY_FLAGS), known ? SCRIPT_ERR_OP_RETURN : SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
        spend.CheckFlagsOnlyRestrict(Witness({}, deeper));
    }
}

BOOST_AUTO_TEST_CASE(pq_leaf_bip340)
{
    const CKey key{GenerateRandomKey()};
    const valtype pubkey{Concat(ALGO_BIP340, XOnlyBytes(key))};
    const Leaf leaf{LEAF_C2, CScript() << pubkey << OP_CHECKSIG, Siblings(1)};
    TestSpend spend{leaf.P2MR()};
    // The signature hash commits to the algorithm flag as BIP 342's key_version.
    const uint256 hash{spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_BIP340)};
    const uint256 hash_v0{spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, 0)};
    const uint256 hash_v1{spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_SHRINCS)};
    BOOST_CHECK(hash != hash_v0 && hash != hash_v1 && hash_v0 != hash_v1);

    const valtype sig{SignBIP340(key, hash)};
    CHECK_ERR(spend.Run(Witness({sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Run(Witness({sig}, leaf), POLICY_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Run(Witness({SignBIP340(key, hash_v0)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG);
    CHECK_ERR(spend.Run(Witness({SignBIP340(key, hash_v1)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG);
    // Hash types work as in leaf version 0xc0.
    CHECK_ERR(spend.Run(Witness({SignBIP340(key, spend.Sighash(leaf.Hash(), SIGHASH_ALL, ALGO_BIP340), SIGHASH_ALL)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    const uint8_t single_acp{SIGHASH_SINGLE | SIGHASH_ANYONECANPAY};
    CHECK_ERR(spend.Run(Witness({SignBIP340(key, spend.Sighash(leaf.Hash(), single_acp, ALGO_BIP340), single_acp)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Run(Witness({SignBIP340(key, hash, SIGHASH_ALL)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG);
    CHECK_ERR(spend.Run(Witness({SignBIP340(key, hash, SIGHASH_DEFAULT)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG_HASHTYPE);
    CHECK_ERR(spend.Run(Witness({SignBIP340(key, hash, 0x04)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG_HASHTYPE);
    for (const size_t size : {1, 63, 66, 548}) {
        CHECK_ERR(spend.Run(Witness({valtype(size, 0x01)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG_SIZE);
    }
    spend.CheckFlagsOnlyRestrict(Witness({sig}, leaf));
    spend.CheckFlagsOnlyRestrict(Witness({SignBIP340(key, hash_v0)}, leaf));

    // An empty signature is a failed check that does not fail the script, and costs nothing.
    {
        const Leaf not_leaf{LEAF_C2, CScript() << pubkey << OP_CHECKSIG << OP_NOT, Siblings(1)};
        TestSpend not_spend{not_leaf.P2MR()};
        CHECK_ERR(not_spend.Run(Witness({valtype{}}, not_leaf), CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(not_spend.Run(Witness({valtype{}}, not_leaf), POLICY_FLAGS), SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(pq_leaf_pubkey_rules)
{
    // A known flag with a key of the wrong size fails the script, even with an empty signature.
    const std::vector<std::pair<uint8_t, size_t>> bad_keys{
        {ALGO_BIP340, 0}, {ALGO_BIP340, 31}, {ALGO_BIP340, 33}, {ALGO_BIP340, 48},
        {ALGO_SHRINCS, 0}, {ALGO_SHRINCS, 32}, {ALGO_SHRINCS, 47}, {ALGO_SHRINCS, 49}};
    for (const auto& [algorithm, size] : bad_keys) {
        CScript script;
        PushData(script, Concat(algorithm, valtype(size, 0x11))) << OP_CHECKSIG << OP_NOT;
        const Leaf leaf{LEAF_C2, script, Siblings(1)};
        TestSpend spend{leaf.P2MR()};
        for (const valtype& sig : {valtype{}, valtype(64, 0x01), CorrectlySizedShrincsSig(254)}) {
            CHECK_ERR(spend.Run(Witness({sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_PQ_PUBKEY_SIZE);
        }
        spend.CheckFlagsOnlyRestrict(Witness({valtype{}}, leaf));
    }
    // An empty public key fails the script.
    {
        const Leaf leaf{LEAF_C2, CScript() << OP_0 << OP_CHECKSIG << OP_NOT, Siblings(1)};
        TestSpend spend{leaf.P2MR()};
        CHECK_ERR(spend.Run(Witness({valtype{}}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY);
        CHECK_ERR(spend.Run(Witness({valtype(64, 1)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY);
    }
    // Unknown flags are upgrade hooks: consensus passes any non-empty signature, and policy
    // rejects any use, empty signatures included.
    for (const uint8_t algorithm : {uint8_t{0x00}, uint8_t{0x03}, uint8_t{0x7f}, uint8_t{0xff}}) {
        for (const size_t key_size : {0, 32, 48, 100}) {
            CScript script;
            PushData(script, Concat(algorithm, valtype(key_size, 0x33))) << OP_CHECKSIG;
            const Leaf leaf{LEAF_C2, script, Siblings(1)};
            TestSpend spend{leaf.P2MR()};
            for (const valtype& sig : {valtype{0x01}, valtype(64, 0x01), valtype(600, 0x01)}) {
                CHECK_ERR(spend.Run(Witness({sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_OK);
                CHECK_ERR(spend.Run(Witness({sig}, leaf), POLICY_FLAGS), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
            }
            CScript not_script{script};
            not_script << OP_NOT;
            const Leaf not_leaf{LEAF_C2, not_script, Siblings(1)};
            TestSpend not_spend{not_leaf.P2MR()};
            CHECK_ERR(not_spend.Run(Witness({valtype{}}, not_leaf), CONSENSUS_FLAGS), SCRIPT_ERR_OK);
            CHECK_ERR(not_spend.Run(Witness({valtype{}}, not_leaf), POLICY_FLAGS), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
            if (key_size == 32) {
                spend.CheckFlagsOnlyRestrict(Witness({valtype{0x01}}, leaf));
                not_spend.CheckFlagsOnlyRestrict(Witness({valtype{}}, not_leaf));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(pq_leaf_shrincs)
{
    const shrincs::KeyPair& key{ShrincsKey(0x5a)};
    const Leaf leaf{LEAF_C2, CScript() << Concat(ALGO_SHRINCS, key.pubkey) << OP_CHECKSIG, Siblings(1)};
    TestSpend spend{leaf.P2MR()};
    const uint256 hash{spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_SHRINCS)};

    // Every stateful leaf of the depth-3 tree (548 to 580 bytes), then the stateless path (5777 bytes).
    for (const auto& state : std::vector<std::optional<uint64_t>>{0, 1, 2, 3, std::nullopt}) {
        const valtype sig{SignShrincs(key, hash, state)};
        BOOST_CHECK_EQUAL(sig[0] == shrincs::STATELESS_INDICATOR, !state.has_value());
        CHECK_ERR(spend.Run(Witness({sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(spend.Run(Witness({sig}, leaf), POLICY_FLAGS), SCRIPT_ERR_OK);
    }

    const valtype stateful{SignShrincs(key, hash, 0)};
    const valtype stateless{SignShrincs(key, hash, std::nullopt)};
    for (const valtype& sig : {stateful, stateless}) {
        valtype tampered{sig};
        tampered[sig.size() / 2] ^= 1;
        CHECK_ERR(spend.Run(Witness({tampered}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_PQ_SIG);
        // The indicator byte fixes the size. One extra byte is a hash type; any other size fails early.
        CHECK_ERR(spend.Run(Witness({valtype(sig.begin(), sig.end() - 1)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_PQ_SIG_SIZE);
        valtype two_more{sig};
        two_more.insert(two_more.end(), {SIGHASH_ALL, SIGHASH_ALL});
        CHECK_ERR(spend.Run(Witness({two_more}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_PQ_SIG_SIZE);
        valtype explicit_default{sig};
        explicit_default.push_back(SIGHASH_DEFAULT);
        CHECK_ERR(spend.Run(Witness({explicit_default}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG_HASHTYPE);
        valtype bad_hash_type{sig};
        bad_hash_type.push_back(0x04);
        CHECK_ERR(spend.Run(Witness({bad_hash_type}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG_HASHTYPE);
        // Signed for SIGHASH_DEFAULT, labelled SIGHASH_ALL: another message.
        valtype relabelled{sig};
        relabelled.push_back(SIGHASH_ALL);
        CHECK_ERR(spend.Run(Witness({relabelled}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_PQ_SIG);
        spend.CheckFlagsOnlyRestrict(Witness({sig}, leaf));
        spend.CheckFlagsOnlyRestrict(Witness({tampered}, leaf));
    }
    // Explicit hash types.
    CHECK_ERR(spend.Run(Witness({SignShrincs(key, spend.Sighash(leaf.Hash(), SIGHASH_ALL, ALGO_SHRINCS), 1, SIGHASH_ALL)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    const uint8_t none_acp{SIGHASH_NONE | SIGHASH_ANYONECANPAY};
    CHECK_ERR(spend.Run(Witness({SignShrincs(key, spend.Sighash(leaf.Hash(), none_acp, ALGO_SHRINCS), 2, none_acp)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    // Domain separation: a SHRINCS signature over the key_version 0 or BIP340 message, or with
    // another signing context, does not verify.
    CHECK_ERR(spend.Run(Witness({SignShrincs(key, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, 0), 1)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_PQ_SIG);
    CHECK_ERR(spend.Run(Witness({SignShrincs(key, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_BIP340), 1)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_PQ_SIG);
    const valtype other_ctx{'b', 'i', 't', 'c', 'o', 'i', 'n'};
    CHECK_ERR(spend.Run(Witness({shrincs::Sign(hash, other_ctx, key.seckey, 1)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_PQ_SIG);
    // Another key's signature on the same message.
    CHECK_ERR(spend.Run(Witness({SignShrincs(ShrincsKey(0xa5), hash, 0)}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_PQ_SIG);
    // A signature for one transaction fails in another (here the spent amount and outpoint differ).
    {
        TestSpend other_amount{leaf.P2MR(), AMOUNT + 1};
        CHECK_ERR(other_amount.Run(Witness({stateful}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_PQ_SIG);
    }
}

BOOST_AUTO_TEST_CASE(pq_leaf_in_taproot)
{
    // Leaf version 0xc2 also works in P2TR script paths (witness v1).
    const shrincs::KeyPair& pq_key{ShrincsKey(0x5a)};
    const CKey ec_key{GenerateRandomKey()};
    const CKey internal_key{GenerateRandomKey()};
    const XOnlyPubKey internal{internal_key.GetPubKey()};
    const Leaf leaf{LEAF_C2, CScript() << Concat(ALGO_BIP340, XOnlyBytes(ec_key)) << OP_CHECKSIGVERIFY << Concat(ALGO_SHRINCS, pq_key.pubkey) << OP_CHECKSIG, Siblings(1)};
    const uint256 root{leaf.Root()};
    const auto tweaked{internal.CreateTapTweak(&root)};
    BOOST_REQUIRE(tweaked);
    TestSpend spend{CScript() << OP_1 << ToByteVector(tweaked->first)};
    valtype control{static_cast<unsigned char>(LEAF_C2 | (tweaked->second ? 1 : 0))};
    control.insert(control.end(), internal.begin(), internal.end());
    for (const uint256& node : leaf.path) control.insert(control.end(), node.begin(), node.end());

    const valtype ec_sig{SignBIP340(ec_key, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_BIP340))};
    const valtype pq_sig{SignShrincs(pq_key, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_SHRINCS), 1)};
    const Stack witness{pq_sig, ec_sig, ScriptBytes(leaf.script), control};
    CHECK_ERR(spend.Run(witness, CONSENSUS_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(spend.Run(witness, POLICY_FLAGS), SCRIPT_ERR_OK);
    Stack tampered{witness};
    tampered[0][100] ^= 1;
    CHECK_ERR(spend.Run(tampered, CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_PQ_SIG);
    // Before activation (no SCRIPT_VERIFY_TAPSCRIPT_PQ), leaf version 0xc2 succeeds as an unknown
    // leaf version would; policy keeps it non-standard until then (see policy_needs_active_deployments).
    CHECK_ERR(spend.Run(tampered, MANDATORY_SCRIPT_VERIFY_FLAGS), SCRIPT_ERR_OK);
    spend.CheckFlagsOnlyRestrict(witness);
    spend.CheckFlagsOnlyRestrict(tampered);
}

BOOST_AUTO_TEST_CASE(pq_leaf_hybrid)
{
    // Crypto agility: one leaf needs valid signatures of both algorithms, so the coins stay safe
    // while either algorithm is unbroken.
    const shrincs::KeyPair& pq_key{ShrincsKey(0x5a)};
    const CKey ec_key{GenerateRandomKey()};
    const valtype pq_pub{Concat(ALGO_SHRINCS, pq_key.pubkey)};
    const valtype ec_pub{Concat(ALGO_BIP340, XOnlyBytes(ec_key))};
    {
        const Leaf leaf{LEAF_C2, CScript() << ec_pub << OP_CHECKSIGVERIFY << pq_pub << OP_CHECKSIG, Siblings(1)};
        TestSpend spend{leaf.P2MR()};
        const valtype ec_sig{SignBIP340(ec_key, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_BIP340))};
        const valtype pq_sig{SignShrincs(pq_key, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_SHRINCS), 0)};
        CHECK_ERR(spend.Run(Witness({pq_sig, ec_sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(spend.Run(Witness({pq_sig, ec_sig}, leaf), POLICY_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(spend.Run(Witness({pq_sig, valtype{}}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_CHECKSIGVERIFY);
        CHECK_ERR(spend.Run(Witness({valtype{}, ec_sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_EVAL_FALSE);
        valtype bad_ec{ec_sig};
        bad_ec[0] ^= 1;
        CHECK_ERR(spend.Run(Witness({pq_sig, bad_ec}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG);
        valtype bad_pq{pq_sig};
        bad_pq[30] ^= 1;
        CHECK_ERR(spend.Run(Witness({bad_pq, ec_sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_PQ_SIG);
        // Swapped signatures: the SHRINCS signature reaches the BIP340 key.
        CHECK_ERR(spend.Run(Witness({ec_sig, pq_sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_SCHNORR_SIG_SIZE);
        spend.CheckFlagsOnlyRestrict(Witness({pq_sig, ec_sig}, leaf));
    }
    // OP_CHECKSIGADD counts checks of both algorithms.
    {
        const Leaf leaf{LEAF_C2, CScript() << ec_pub << OP_CHECKSIG << pq_pub << OP_CHECKSIGADD << OP_2 << OP_NUMEQUAL, Siblings(1)};
        TestSpend spend{leaf.P2MR()};
        const valtype ec_sig{SignBIP340(ec_key, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_BIP340))};
        const valtype pq_sig{SignShrincs(pq_key, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_SHRINCS), std::nullopt)};
        CHECK_ERR(spend.Run(Witness({pq_sig, ec_sig}, leaf), POLICY_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(spend.Run(Witness({pq_sig, valtype{}}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_EVAL_FALSE);
        CHECK_ERR(spend.Run(Witness({valtype{}, ec_sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_EVAL_FALSE);
    }
    // A threshold across algorithms: any 2 of a BIP340 key and two SHRINCS keys. The witness lists
    // the signatures last key first, with an empty element for each key that does not sign.
    {
        const shrincs::KeyPair& pq_key2{ShrincsKey(0xa5)};
        const valtype pq_pub2{Concat(ALGO_SHRINCS, pq_key2.pubkey)};
        const Leaf leaf{LEAF_C2, CScript() << ec_pub << OP_CHECKSIG << pq_pub << OP_CHECKSIGADD << pq_pub2 << OP_CHECKSIGADD << OP_2 << OP_NUMEQUAL, Siblings(1)};
        TestSpend spend{leaf.P2MR()};
        const valtype ec_sig{SignBIP340(ec_key, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_BIP340))};
        const valtype pq_sig{SignShrincs(pq_key, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_SHRINCS), 2)};
        const valtype pq_sig2{SignShrincs(pq_key2, spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_SHRINCS), 0)};
        for (const Stack& sigs : std::vector<Stack>{{valtype{}, pq_sig, ec_sig}, {pq_sig2, valtype{}, ec_sig}, {pq_sig2, pq_sig, valtype{}}}) {
            CHECK_ERR(spend.Run(Witness(sigs, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_OK);
            CHECK_ERR(spend.Run(Witness(sigs, leaf), POLICY_FLAGS), SCRIPT_ERR_OK);
        }
        // One signature is too few, and three are not exactly 2.
        CHECK_ERR(spend.Run(Witness({valtype{}, valtype{}, ec_sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_EVAL_FALSE);
        CHECK_ERR(spend.Run(Witness({pq_sig2, valtype{}, valtype{}}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_EVAL_FALSE);
        CHECK_ERR(spend.Run(Witness({pq_sig2, pq_sig, ec_sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_EVAL_FALSE);
        // An invalid non-empty signature fails the script, even next to two valid ones.
        valtype bad_pq{pq_sig};
        bad_pq[30] ^= 1;
        CHECK_ERR(spend.Run(Witness({pq_sig2, bad_pq, ec_sig}, leaf), CONSENSUS_FLAGS), SCRIPT_ERR_TAPSCRIPT_PQ_SIG);
        spend.CheckFlagsOnlyRestrict(Witness({pq_sig2, valtype{}, ec_sig}, leaf));
    }
}

BOOST_AUTO_TEST_CASE(pq_validation_weight)
{
    // A non-empty signature check spends 50 (BIP340 or an unknown flag), 210 (stateful SHRINCS) or
    // 1100 (stateless SHRINCS) validation weight before the signature is checked. Each case runs
    // k unknown-flag checks with 1-byte signatures (50 each, passing) and then the check under test
    // with a correctly sized invalid signature: the spend fails with TAPSCRIPT_VALIDATION_WEIGHT
    // when the budget runs out, else with that check's own result. An annex pads the witness one
    // byte at a time across the exact boundary.
    struct Case {
        valtype pubkey;
        valtype sig;
        int64_t cost;
        ScriptError result_with_budget;
    };
    const std::vector<Case> cases{
        {Concat(ALGO_SHRINCS, valtype(48, 0x44)), CorrectlySizedShrincsSig(shrincs::STATELESS_INDICATOR), COST_SHRINCS_STATELESS, SCRIPT_ERR_TAPSCRIPT_PQ_SIG},
        {Concat(ALGO_SHRINCS, valtype(48, 0x44)), CorrectlySizedShrincsSig(254), COST_SHRINCS_STATEFUL, SCRIPT_ERR_TAPSCRIPT_PQ_SIG},
        {Concat(ALGO_SHRINCS, valtype(48, 0x44)), CorrectlySizedShrincsSig(0), COST_SHRINCS_STATEFUL, SCRIPT_ERR_TAPSCRIPT_PQ_SIG},
        {Concat(ALGO_BIP340, valtype(32, 0x44)), valtype(64, 0x55), COST_BIP340, SCRIPT_ERR_SCHNORR_SIG},
        {valtype{0x03}, valtype{0x01}, COST_BIP340, SCRIPT_ERR_OK},
    };
    BOOST_REQUIRE_EQUAL(cases[0].sig.size(), 5777U);
    BOOST_REQUIRE_EQUAL(cases[1].sig.size(), 548U);
    BOOST_REQUIRE_EQUAL(cases[2].sig.size(), 4619U);

    for (const Case& c : cases) {
        auto make = [&](size_t k) {
            CScript script;
            for (size_t i = 0; i < k; ++i) script << OP_3 << OP_CHECKSIGVERIFY; // flag 0x03, empty key
            PushData(script, c.pubkey) << OP_CHECKSIG;
            return Leaf{LEAF_C2, script, Siblings(1)};
        };
        auto stack_for = [&](const Leaf& leaf, size_t k, size_t annex_size) {
            Stack stack{c.sig};
            stack.insert(stack.end(), k, valtype{0x01});
            stack.push_back(ScriptBytes(leaf.script));
            stack.push_back(leaf.Control());
            valtype annex(annex_size, 0x00);
            annex[0] = ANNEX_TAG;
            stack.push_back(annex);
            return stack;
        };
        // The smallest k at which the budget falls short with a 1-byte annex.
        size_t k{0};
        while (WeightBudget(stack_for(make(k), k, 1)) - COST_BIP340 * int64_t(k) - c.cost >= 0) ++k;
        for (const size_t kk : {k, k + 1}) {
            const Leaf leaf{make(kk)};
            TestSpend spend{leaf.P2MR()};
            bool seen_short{false}, seen_enough{false};
            for (size_t annex_size = 1; annex_size < 200 && !(seen_short && seen_enough && annex_size > 60); ++annex_size) {
                const Stack stack{stack_for(leaf, kk, annex_size)};
                const bool enough{WeightBudget(stack) - COST_BIP340 * int64_t(kk) - c.cost >= 0};
                (enough ? seen_enough : seen_short) = true;
                CHECK_ERR(spend.Run(stack, CONSENSUS_FLAGS), enough ? c.result_with_budget : SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
            }
            BOOST_CHECK(seen_short && seen_enough);
        }
    }
}

BOOST_AUTO_TEST_CASE(pq_large_elements)
{
    const valtype big(521, 0x01); // one byte over the 0xc0 limit, and true as a boolean
    const valtype one{0x01};
    auto run = [](uint8_t version, const CScript& script, Stack stack, script_verify_flags flags = CONSENSUS_FLAGS) {
        const Leaf leaf{version, script, Siblings(1)};
        TestSpend spend{leaf.P2MR()};
        return spend.Run(Witness(std::move(stack), leaf), flags);
    };

    // Initial stack elements: up to 520 bytes in 0xc0, up to 6000 in 0xc2.
    CHECK_ERR(run(LEAF_C0, CScript() << OP_DROP << OP_1, {big}), SCRIPT_ERR_PUSH_SIZE);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_DROP << OP_1, {big}), SCRIPT_ERR_OK);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_DROP << OP_1, {valtype(PQ_MAX_ELEMENT, 1)}), SCRIPT_ERR_OK);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_DROP << OP_1, {valtype(PQ_MAX_ELEMENT + 1, 1)}), SCRIPT_ERR_PUSH_SIZE);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_DROP << OP_1, {valtype(PQ_MAX_ELEMENT, 1)}, POLICY_FLAGS), SCRIPT_ERR_OK);
    // Script pushes stay at 520 bytes, executed or not.
    CHECK_ERR(run(LEAF_C2, CScript() << valtype(521, 1) << OP_DROP << OP_1, {}), SCRIPT_ERR_PUSH_SIZE);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_0 << OP_IF << valtype(521, 1) << OP_ENDIF << OP_1, {}), SCRIPT_ERR_PUSH_SIZE);
    // 520 bytes is not large: OP_DUP works in both leaf versions.
    CHECK_ERR(run(LEAF_C0, CScript() << OP_DUP << OP_2DROP << OP_1, {valtype(520, 1)}), SCRIPT_ERR_OK);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_DUP << OP_2DROP << OP_1, {valtype(520, 1)}), SCRIPT_ERR_OK);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_DUP << OP_2DROP << OP_1, {big}), SCRIPT_ERR_TAPSCRIPT_PQ_LARGE_OPERAND);

    // Opcodes that may use a large element consume or measure it, never copy it.
    CHECK_ERR(run(LEAF_C2, CScript() << OP_2DROP << OP_1, {big, big}), SCRIPT_ERR_OK);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_NIP, {big, one}), SCRIPT_ERR_OK);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_SIZE << OP_NIP << 521 << OP_NUMEQUAL, {big}), SCRIPT_ERR_OK);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_3 << OP_CHECKSIG, {big}), SCRIPT_ERR_OK);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_3 << OP_CHECKSIGVERIFY << OP_1, {big}), SCRIPT_ERR_OK);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_0 << OP_3 << OP_CHECKSIGADD, {big}), SCRIPT_ERR_OK);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_CHECKSIG, {one, Concat(0x03, valtype(520, 0x01))}), SCRIPT_ERR_OK);
    // Unexecuted branches do not count.
    CHECK_ERR(run(LEAF_C2, CScript() << OP_0 << OP_IF << OP_DUP << OP_ENDIF << OP_DROP << OP_1, {big}), SCRIPT_ERR_OK);
    // OP_PICK and OP_ROLL may only reach small elements.
    CHECK_ERR(run(LEAF_C2, CScript() << OP_0 << OP_PICK << OP_NIP << OP_NIP, {big, one}), SCRIPT_ERR_OK);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_0 << OP_ROLL << OP_NIP, {big, one}), SCRIPT_ERR_OK);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_1 << OP_PICK, {big, one}), SCRIPT_ERR_TAPSCRIPT_PQ_LARGE_OPERAND);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_1 << OP_ROLL, {big, one}), SCRIPT_ERR_TAPSCRIPT_PQ_LARGE_OPERAND);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_PICK, {one, big}), SCRIPT_ERR_TAPSCRIPT_PQ_LARGE_OPERAND);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_5 << OP_PICK, {big, one}), SCRIPT_ERR_INVALID_STACK_OPERATION);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_PICK, {one}), SCRIPT_ERR_INVALID_STACK_OPERATION);
    // OP_CHECKMULTISIG (disabled in tapscript) and other failing opcodes check the whole stack.
    CHECK_ERR(run(LEAF_C2, CScript() << OP_CHECKMULTISIG, {big, one, one}), SCRIPT_ERR_TAPSCRIPT_PQ_LARGE_OPERAND);
    CHECK_ERR(run(LEAF_C2, CScript() << OP_CHECKMULTISIG, {one, one, one}), SCRIPT_ERR_TAPSCRIPT_CHECKMULTISIG);

    // Every other opcode fails when a large element is among the elements it reads, and runs
    // normally when the large element sits just below them.
    const std::vector<std::pair<opcodetype, size_t>> readers{
        {OP_IF, 1}, {OP_NOTIF, 1}, {OP_VERIFY, 1}, {OP_TOALTSTACK, 1}, {OP_IFDUP, 1}, {OP_DUP, 1},
        {OP_CHECKLOCKTIMEVERIFY, 1}, {OP_CHECKSEQUENCEVERIFY, 1}, {OP_1ADD, 1}, {OP_1SUB, 1}, {OP_NEGATE, 1},
        {OP_ABS, 1}, {OP_NOT, 1}, {OP_0NOTEQUAL, 1}, {OP_RIPEMD160, 1}, {OP_SHA1, 1}, {OP_SHA256, 1},
        {OP_HASH160, 1}, {OP_HASH256, 1}, {OP_2DUP, 2}, {OP_OVER, 2}, {OP_SWAP, 2}, {OP_TUCK, 2}, {OP_EQUAL, 2},
        {OP_EQUALVERIFY, 2}, {OP_ADD, 2}, {OP_SUB, 2}, {OP_BOOLAND, 2}, {OP_BOOLOR, 2}, {OP_NUMEQUAL, 2},
        {OP_NUMEQUALVERIFY, 2}, {OP_NUMNOTEQUAL, 2}, {OP_LESSTHAN, 2}, {OP_GREATERTHAN, 2},
        {OP_LESSTHANOREQUAL, 2}, {OP_GREATERTHANOREQUAL, 2}, {OP_MIN, 2}, {OP_MAX, 2}, {OP_3DUP, 3},
        {OP_ROT, 3}, {OP_WITHIN, 3}, {OP_2OVER, 4}, {OP_2SWAP, 4}, {OP_2ROT, 6}};
    for (const auto& [op, operands] : readers) {
        Stack reach(operands - 1, one);
        reach.insert(reach.begin(), big);
        CHECK_ERR(run(LEAF_C2, CScript() << op, reach), SCRIPT_ERR_TAPSCRIPT_PQ_LARGE_OPERAND);
        Stack below(operands, one);
        below.insert(below.begin(), big);
        const ScriptError err{run(LEAF_C2, CScript() << op, below)};
        BOOST_CHECK_MESSAGE(err != SCRIPT_ERR_TAPSCRIPT_PQ_LARGE_OPERAND, GetOpName(op) << " read past its operands");
        // In leaf version 0xc0 the same scripts with 520-byte elements give the same results.
        Stack reach_c0{reach};
        reach_c0[0] = valtype(520, 0x01);
        Stack reach_c2{reach_c0};
        BOOST_CHECK_EQUAL(run(LEAF_C0, CScript() << op, reach_c0), run(LEAF_C2, CScript() << op, reach_c2));
    }
}

BOOST_AUTO_TEST_CASE(policy_needs_active_deployments)
{
    struct PolicyCase {
        CCoinsViewCache coins{&CoinsViewEmpty::Get()};
        CMutableTransaction tx;
        PolicyCase(const CScript& script_pubkey, const Stack& stack)
        {
            const CMutableTransaction credit{BuildCreditingTransaction(script_pubkey, AMOUNT)};
            AddCoins(coins, CTransaction{credit}, 0);
            CScriptWitness witness;
            witness.stack = stack;
            tx = BuildSpendingTransaction(CScript{}, witness, CTransaction{credit});
        }
        bool InputsStandard(ScriptFeatureDeployments d) { return ValidateInputsStandardness(CTransaction{tx}, coins, d).IsValid(); }
        bool WitnessStandard(ScriptFeatureDeployments d) { return IsWitnessStandard(CTransaction{tx}, coins, d); }
    };
    const ScriptFeatureDeployments none{}, p2mr{.p2mr = true}, pq{.tapscript_pq = true}, both{.p2mr = true, .tapscript_pq = true};

    // The mempool always checks the new rules, so it keeps spends that rely on them out until
    // the chain enforces them.
    BOOST_CHECK(Has(STANDARD_SCRIPT_VERIFY_FLAGS, SCRIPT_VERIFY_P2MR));
    BOOST_CHECK(Has(STANDARD_SCRIPT_VERIFY_FLAGS, SCRIPT_VERIFY_TAPSCRIPT_PQ));
    BOOST_CHECK(Has(STANDARD_SCRIPT_VERIFY_FLAGS, SCRIPT_VERIFY_DISCOURAGE_P2MR_DEPTH_ZERO));
    BOOST_CHECK(!Has(MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_VERIFY_P2MR));
    BOOST_CHECK(!Has(MANDATORY_SCRIPT_VERIFY_FLAGS, SCRIPT_VERIFY_TAPSCRIPT_PQ));

    const Leaf c0{LEAF_C0, CScript() << OP_DROP << OP_1, Siblings(1)};
    {
        PolicyCase p{c0.P2MR(), Witness({valtype(80, 1)}, c0)};
        const TxValidationState state{ValidateInputsStandardness(CTransaction{p.tx}, p.coins, none)};
        BOOST_CHECK(state.IsInvalid());
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-nonstandard-inputs");
        BOOST_CHECK_EQUAL(state.GetDebugMessage(), "input 0 witness program is undefined");
        BOOST_CHECK(p.InputsStandard(p2mr));
        BOOST_CHECK(!p.WitnessStandard(none));
        BOOST_CHECK(!p.WitnessStandard(pq));
        BOOST_CHECK(p.WitnessStandard(p2mr));
    }
    // Leaf version 0xc0 items keep the 80-byte limit; P2MR annexes are non-standard.
    BOOST_CHECK(!PolicyCase(c0.P2MR(), Witness({valtype(81, 1)}, c0)).WitnessStandard(both));
    {
        Stack with_annex{Witness({valtype(80, 1)}, c0)};
        with_annex.push_back({ANNEX_TAG});
        BOOST_CHECK(!PolicyCase(c0.P2MR(), with_annex).WitnessStandard(both));
    }
    BOOST_CHECK(!PolicyCase(c0.P2MR(), Stack{ScriptBytes(c0.script)}).WitnessStandard(both));
    BOOST_CHECK(!PolicyCase(c0.P2MR(), Stack{ScriptBytes(c0.script), valtype{}}).WitnessStandard(both));
    // Depth zero and unknown leaf versions pass here; the policy script flags reject them.
    {
        const Leaf top{LEAF_C0, CScript() << OP_1, {}};
        BOOST_CHECK(PolicyCase(top.P2MR(), Witness({}, top)).WitnessStandard(both));
        const Leaf unknown{0xc4, CScript() << OP_1, Siblings(1)};
        BOOST_CHECK(PolicyCase(unknown.P2MR(), Witness({valtype(200, 1)}, unknown)).WitnessStandard(both));
    }
    // Leaf version 0xc2 needs its own deployment, in P2MR and in P2TR, and has no 80-byte limit.
    const Leaf c2{LEAF_C2, CScript() << OP_DROP << OP_1, Siblings(1)};
    for (const size_t size : {80, 81, 5777, 6000}) {
        PolicyCase p{c2.P2MR(), Witness({valtype(size, 1)}, c2)};
        BOOST_CHECK(!p.WitnessStandard(p2mr));
        BOOST_CHECK(p.WitnessStandard(both));
    }
    {
        const CKey internal_key{GenerateRandomKey()};
        const XOnlyPubKey internal{internal_key.GetPubKey()};
        const uint256 root{c2.Root()};
        const auto tweaked{internal.CreateTapTweak(&root)};
        BOOST_REQUIRE(tweaked);
        valtype control{static_cast<unsigned char>(LEAF_C2 | (tweaked->second ? 1 : 0))};
        control.insert(control.end(), internal.begin(), internal.end());
        for (const uint256& node : c2.path) control.insert(control.end(), node.begin(), node.end());
        PolicyCase p{CScript() << OP_1 << ToByteVector(tweaked->first), Stack{valtype(600, 1), ScriptBytes(c2.script), control}};
        BOOST_CHECK(p.InputsStandard(none));
        BOOST_CHECK(!p.WitnessStandard(none));
        BOOST_CHECK(!p.WitnessStandard(p2mr));
        BOOST_CHECK(p.WitnessStandard(pq));
    }
}

BOOST_AUTO_TEST_CASE(p2mr_precomputed_data)
{
    // P2MR spends sign the BIP 341 message, so the precomputed data must include it; without it
    // a signature check would hit the missing-data assertion in consensus code.
    const Leaf leaf{LEAF_C0, CScript() << OP_1, Siblings(1)};
    BOOST_CHECK(TestSpend{leaf.P2MR()}.TxData().m_bip341_taproot_ready);
    BOOST_CHECK(!TestSpend{CScript() << OP_2 << valtype(20, 0x42)}.TxData().m_bip341_taproot_ready);
    BOOST_CHECK(!TestSpend{CScript() << OP_3 << valtype(32, 0x42)}.TxData().m_bip341_taproot_ready);
}

BOOST_AUTO_TEST_CASE(shrincs_signature_cache)
{
    SignatureCache cache{DEFAULT_SIGNATURE_CACHE_BYTES};
    // Entries are salted per algorithm: the same bytes give different SHRINCS and Schnorr entries.
    {
        const valtype sig(64, 0x11), key(32, 0x22);
        uint256 schnorr_entry, shrincs_entry;
        cache.ComputeEntrySchnorr(schnorr_entry, uint256::ONE, sig, XOnlyPubKey{key});
        cache.ComputeEntryShrincs(shrincs_entry, uint256::ONE, sig, key);
        BOOST_CHECK(schnorr_entry != shrincs_entry);
    }
    const shrincs::KeyPair& key{ShrincsKey(0x5a)};
    const Leaf leaf{LEAF_C2, CScript() << Concat(ALGO_SHRINCS, key.pubkey) << OP_CHECKSIG, Siblings(1)};
    const TestSpend spend{leaf.P2MR()};
    const uint256 sighash{spend.Sighash(leaf.Hash(), SIGHASH_DEFAULT, ALGO_SHRINCS)};
    const valtype good{SignShrincs(key, sighash, 0)};
    valtype bad{good};
    bad[100] ^= 1;

    auto verify = [&](const valtype& sig, bool store) {
        CMutableTransaction mtx{spend.Tx()};
        mtx.vin[0].scriptWitness.stack = Witness({sig}, leaf);
        const CTransaction tx{mtx};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spend.Prevout()});
        const CachingTransactionSignatureChecker checker{&tx, 0, AMOUNT, store, cache, txdata};
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        (void)VerifyScript(tx.vin[0].scriptSig, spend.Prevout().scriptPubKey, &tx.vin[0].scriptWitness, CONSENSUS_FLAGS, checker, &err);
        return err;
    };
    // The entry covers the signature hash, the 48-byte key (without its flag) and the signature.
    uint256 good_entry, bad_entry;
    cache.ComputeEntryShrincs(good_entry, sighash, good, key.pubkey);
    cache.ComputeEntryShrincs(bad_entry, sighash, bad, key.pubkey);
    BOOST_CHECK(!cache.Get(good_entry, /*erase=*/false));
    // Block checks (store=false) verify without adding entries.
    CHECK_ERR(verify(good, /*store=*/false), SCRIPT_ERR_OK);
    BOOST_CHECK(!cache.Get(good_entry, /*erase=*/false));
    // Mempool checks (store=true) store valid signatures only.
    CHECK_ERR(verify(good, /*store=*/true), SCRIPT_ERR_OK);
    CHECK_ERR(verify(bad, /*store=*/true), SCRIPT_ERR_TAPSCRIPT_PQ_SIG);
    BOOST_CHECK(cache.Get(good_entry, /*erase=*/false));
    BOOST_CHECK(!cache.Get(bad_entry, /*erase=*/false));
    // A hit skips verification, so the checker must look up exactly this entry: a planted entry
    // for the bad signature makes it pass. A block check's hit only marks the entry for reuse
    // (cuckoocache.h, contains()), so the entry stays visible afterwards.
    cache.Set(bad_entry);
    CHECK_ERR(verify(bad, /*store=*/false), SCRIPT_ERR_OK);
    BOOST_CHECK(cache.Get(bad_entry, /*erase=*/false));
}

BOOST_AUTO_TEST_CASE(deployments_default_to_never)
{
    std::vector<std::unique_ptr<const CChainParams>> networks;
    networks.push_back(CChainParams::Main());
    networks.push_back(CChainParams::TestNet());
    networks.push_back(CChainParams::TestNet4());
    networks.push_back(CChainParams::SigNet());
    networks.push_back(CChainParams::RegTest());
    for (const auto& params : networks) {
        const Consensus::Params& consensus{params->GetConsensus()};
        for (const auto dep : {Consensus::DEPLOYMENT_P2MR, Consensus::DEPLOYMENT_TAPSCRIPT_PQ}) {
            BOOST_CHECK_EQUAL(consensus.DeploymentHeight(dep), std::numeric_limits<int>::max());
            BOOST_CHECK(!DeploymentEnabled(consensus, dep));
        }
    }
    CChainParams::RegTestOptions opts;
    opts.dep_opts.activation_heights[Consensus::DEPLOYMENT_P2MR] = 5;
    opts.dep_opts.activation_heights[Consensus::DEPLOYMENT_TAPSCRIPT_PQ] = 7;
    const auto regtest{CChainParams::RegTest(opts)};
    BOOST_CHECK_EQUAL(regtest->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P2MR), 5);
    BOOST_CHECK_EQUAL(regtest->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_TAPSCRIPT_PQ), 7);
    // Names for -testactivationheight=name@height and getdeploymentinfo.
    BOOST_CHECK(GetBuriedDeployment("p2mr") == Consensus::DEPLOYMENT_P2MR);
    BOOST_CHECK(GetBuriedDeployment("pqsig") == Consensus::DEPLOYMENT_TAPSCRIPT_PQ);
    BOOST_CHECK_EQUAL(DeploymentName(Consensus::DEPLOYMENT_P2MR), "p2mr");
    BOOST_CHECK_EQUAL(DeploymentName(Consensus::DEPLOYMENT_TAPSCRIPT_PQ), "pqsig");
}

BOOST_AUTO_TEST_CASE(activation_heights_regtest_only)
{
    // P2MR and leaf version 0xc2 are a regtest-only prototype. Every network applies the heights that
    // -testactivationheight sets (mainnet then refuses the option in init), so only regtest may take them.
    const auto params_with = [](const std::string& value, ChainType chain) {
        ArgsManager args;
        args.ForceSetArg("-testactivationheight", value);
        return CreateChainParams(args, chain);
    };
    constexpr std::array OTHER_NETWORKS{ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET};
    for (const char* value : {"p2mr@1", "pqsig@1"}) {
        for (const ChainType chain : OTHER_NETWORKS) {
            BOOST_CHECK_EXCEPTION(params_with(value, chain), std::runtime_error, HasReason{"p2mr and pqsig may only be set on regtest"});
        }
    }
    BOOST_CHECK_EQUAL(params_with("p2mr@1", ChainType::REGTEST)->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P2MR), 1);
    BOOST_CHECK_EQUAL(params_with("pqsig@1", ChainType::REGTEST)->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_TAPSCRIPT_PQ), 1);
    // The base deployments keep their test heights on the other networks.
    for (const ChainType chain : OTHER_NETWORKS) {
        BOOST_CHECK_EQUAL(params_with("csv@1", chain)->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_CSV), 1);
    }
    // Without the option, both stay at "never" on every network.
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST}) {
        const auto params{CreateChainParams(ArgsManager{}, chain)};
        BOOST_CHECK_EQUAL(params->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P2MR), std::numeric_limits<int>::max());
        BOOST_CHECK_EQUAL(params->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_TAPSCRIPT_PQ), std::numeric_limits<int>::max());
    }
}

namespace {
//! A script tree from BIP 360's test vectors: its root, and each leaf's hash, version, path (the sibling
//! hashes from the leaf up to the root) and id, from left to right.
struct VectorTree {
    struct Leaf {
        uint256 hash;
        uint8_t version;
        std::vector<uint256> path;
        int id;
    };
    uint256 hash;
    std::vector<Leaf> leaves;
};

//! A leaf is an object with "script" and "leafVersion". A branch is an array of two nodes.
VectorTree BuildVectorTree(const UniValue& node)
{
    VectorTree tree;
    if (node.isObject()) {
        const int version{node["leafVersion"].getInt<int>()};
        BOOST_REQUIRE(version >= 0 && version <= 0xff && (version & ~TAPROOT_LEAF_MASK) == 0);
        tree.hash = ComputeTapleafHash(static_cast<uint8_t>(version), ParseHex(node["script"].get_str()));
        tree.leaves.push_back({tree.hash, static_cast<uint8_t>(version), {}, node["id"].getInt<int>()});
        return tree;
    }
    BOOST_REQUIRE(node.isArray() && node.size() == 2);
    VectorTree left{BuildVectorTree(node[0])};
    VectorTree right{BuildVectorTree(node[1])};
    tree.hash = ComputeTapbranchHash(left.hash, right.hash);
    for (auto& leaf : left.leaves) leaf.path.push_back(right.hash);
    for (auto& leaf : right.leaves) leaf.path.push_back(left.hash);
    tree.leaves = std::move(left.leaves);
    tree.leaves.insert(tree.leaves.end(), right.leaves.begin(), right.leaves.end());
    return tree;
}

//! Checks every vector with a script tree in one of BIP 360's construction files, and returns how many
//! there were. The vectors that expect an error test a wallet's construction interface, which this code
//! does not have, so they are skipped.
int CheckBip360Vectors(std::string_view json)
{
    UniValue file;
    BOOST_REQUIRE(file.read(json));
    int checked{0};
    for (const UniValue& vec : file["test_vectors"].getValues()) {
        const UniValue& expected{vec["expected"]};
        if (!expected["error"].isNull()) continue;
        BOOST_TEST_CONTEXT("vector " << vec["id"].get_str())
        {
            const VectorTree tree{BuildVectorTree(vec["given"]["scriptTree"])};
            const UniValue& leaf_hashes{vec["intermediary"]["leafHashes"]};
            const UniValue& controls{expected["scriptPathControlBlocks"]};
            BOOST_REQUIRE_EQUAL(leaf_hashes.size(), tree.leaves.size());
            BOOST_REQUIRE_EQUAL(controls.size(), tree.leaves.size());
            BOOST_CHECK_EQUAL(HexStr(tree.hash), vec["intermediary"]["merkleRoot"].get_str());
            // The output: OP_2 and the root, as a bech32m address with witness version 2.
            const WitnessUnknown dest{2, valtype(tree.hash.begin(), tree.hash.end())};
            BOOST_CHECK_EQUAL(HexStr(GetScriptForDestination(dest)), expected["scriptPubKey"].get_str());
            BOOST_CHECK_EQUAL(EncodeDestination(dest), expected["bip350Address"].get_str());
            BOOST_CHECK(DecodeDestination(expected["bip350Address"].get_str()) == CTxDestination{dest});
            for (size_t i{0}; i < tree.leaves.size(); ++i) {
                const auto& leaf{tree.leaves[i]};
                BOOST_CHECK_EQUAL(HexStr(leaf.hash), leaf_hashes[i].get_str());
                valtype control{static_cast<unsigned char>(leaf.version | 1)};
                for (const uint256& node : leaf.path) control.insert(control.end(), node.begin(), node.end());
                BOOST_CHECK_EQUAL(HexStr(control), controls[i].get_str());
                // The consensus code's own step: the vector's control block leads from the leaf to the root.
                const valtype vector_control{ParseHex(controls[i].get_str())};
                BOOST_REQUIRE(vector_control.size() >= P2MR_CONTROL_BASE_SIZE && vector_control.size() <= P2MR_CONTROL_MAX_SIZE &&
                              (vector_control.size() - P2MR_CONTROL_BASE_SIZE) % TAPROOT_CONTROL_NODE_SIZE == 0);
                BOOST_CHECK((vector_control[0] & 1) == 1);
                BOOST_CHECK(ComputeP2MRMerkleRoot(vector_control, leaf.hash) == tree.hash);
            }
            ++checked;
        }
    }
    return checked;
}

//! The leaf with this id in a tree from BIP 360's test vectors.
const VectorTree::Leaf& VectorLeaf(const VectorTree& tree, int id)
{
    const auto has_id{[id](const VectorTree::Leaf& leaf) { return leaf.id == id; }};
    BOOST_REQUIRE_EQUAL(std::ranges::count_if(tree.leaves, has_id), 1);
    return *std::ranges::find_if(tree.leaves, has_id);
}

//! A spent output from BIP 360's spend vectors.
CTxOut VectorTxOut(const UniValue& utxo)
{
    const valtype script{ParseHex(utxo["scriptPubKey"].get_str())};
    return CTxOut{utxo["amountSats"].getInt<int64_t>(), CScript(script.begin(), script.end())};
}

//! BIP 360's spend vectors name each failure in words. This code gives both of BIP 360's checks of the
//! witness's size, "empty witness" and "fewer than two witness elements", the one error
//! SCRIPT_ERR_P2MR_STACK_SIZE. Error codes are not consensus: only the failure is.
ScriptError Bip360SpendError(const std::string& name)
{
    static const std::map<std::string, ScriptError> errors{
        {"empty witness", SCRIPT_ERR_P2MR_STACK_SIZE},
        {"fewer than two witness elements", SCRIPT_ERR_P2MR_STACK_SIZE},
        {"annex with fewer than two remaining witness elements", SCRIPT_ERR_P2MR_STACK_SIZE},
        {"invalid control block size", SCRIPT_ERR_P2MR_WRONG_CONTROL_SIZE},
        {"invalid control byte", SCRIPT_ERR_P2MR_CONTROL_LOW_BIT},
        {"witness program mismatch", SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH},
        {"invalid signature", SCRIPT_ERR_SCHNORR_SIG},
        {"invalid hash type", SCRIPT_ERR_SCHNORR_SIG_HASHTYPE},
    };
    const auto it{errors.find(name)};
    BOOST_REQUIRE_MESSAGE(it != errors.end(), "no error code for BIP 360's error name: " << name);
    return it->second;
}
} // namespace

BOOST_AUTO_TEST_CASE(bip360_construction_vectors)
{
    // BIP 360's own test vectors, byte for byte: bitcoin/bips, bip-0360/ref-impl/common/tests/data at
    // 7f62087ef574acd4ffb4b56b7e753418fdf9d8d7, files p2mr_construction.json and p2mr_pqc_construction.json.
    BOOST_REQUIRE(Params().GetChainType() == ChainType::MAIN); // their addresses start with bc1z
    BOOST_CHECK_EQUAL(CheckBip360Vectors(json_tests::bip360_p2mr_construction), 7);
    BOOST_CHECK_EQUAL(CheckBip360Vectors(json_tests::bip360_p2mr_pqc_construction), 6);
}

BOOST_AUTO_TEST_CASE(bip360_spend_vectors)
{
    // BIP 360's spend-path test vectors, byte for byte: bitcoin/bips, bip-0360/ref-impl/common/tests/data/
    // p2mr_spending.json at 78255e0eb44953ad8d2541b87e0e492a10b63e09 (bitcoin/bips pull request 2232).
    UniValue file;
    BOOST_REQUIRE(file.read(json_tests::bip360_p2mr_spending));
    BOOST_REQUIRE_EQUAL(file["version"].getInt<int>(), 1);

    // Signed transactions: every input must pass consensus, and each step must give the vector's values.
    int valid_inputs{0};
    for (const UniValue& vec : file["scriptPathSpending"].getValues()) {
        CMutableTransaction mtx;
        BOOST_REQUIRE(DecodeHexTx(mtx, vec["auxiliary"]["fullySignedTx"].get_str()));
        const CTransaction tx{mtx};
        CMutableTransaction unsigned_mtx;
        BOOST_REQUIRE(DecodeHexTx(unsigned_mtx, vec["given"]["rawUnsignedTx"].get_str()));
        BOOST_CHECK(CTransaction{unsigned_mtx}.GetHash() == tx.GetHash()); // only the witnesses differ
        std::vector<CTxOut> spent;
        for (const UniValue& utxo : vec["given"]["utxosSpent"].getValues()) spent.push_back(VectorTxOut(utxo));
        BOOST_REQUIRE_EQUAL(spent.size(), tx.vin.size());
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        BOOST_CHECK(txdata.m_bip341_taproot_ready);
        const UniValue& tx_hashes{vec["intermediary"]};
        BOOST_CHECK_EQUAL(HexStr(txdata.m_spent_amounts_single_hash), tx_hashes["hashAmounts"].get_str());
        BOOST_CHECK_EQUAL(HexStr(txdata.m_outputs_single_hash), tx_hashes["hashOutputs"].get_str());
        BOOST_CHECK_EQUAL(HexStr(txdata.m_prevouts_single_hash), tx_hashes["hashPrevouts"].get_str());
        BOOST_CHECK_EQUAL(HexStr(txdata.m_spent_scripts_single_hash), tx_hashes["hashScriptPubkeys"].get_str());
        BOOST_CHECK_EQUAL(HexStr(txdata.m_sequences_single_hash), tx_hashes["hashSequences"].get_str());

        const UniValue& inputs{vec["inputSpending"]};
        BOOST_REQUIRE_EQUAL(inputs.size(), tx.vin.size());
        std::set<unsigned int> seen;
        for (const UniValue& input : inputs.getValues()) {
            const UniValue& given{input["given"]};
            const unsigned int n{given["txinIndex"].getInt<unsigned int>()};
            BOOST_REQUIRE(n < tx.vin.size() && seen.insert(n).second);
            BOOST_TEST_CONTEXT("input " << n << ": " << input["comment"].get_str())
            {
                const std::vector<valtype>& stack{tx.vin[n].scriptWitness.stack};
                const UniValue& witness{input["expected"]["witness"]};
                BOOST_REQUIRE_EQUAL(stack.size(), witness.size());
                for (size_t i{0}; i < stack.size(); ++i) BOOST_CHECK_EQUAL(HexStr(stack[i]), witness[i].get_str());

                // The tree, the spent leaf and its control block, built from the vector's description.
                const VectorTree tree{BuildVectorTree(given["scriptTree"])};
                const VectorTree::Leaf& leaf{VectorLeaf(tree, given["leafId"].getInt<int>())};
                const UniValue& steps{input["intermediary"]};
                BOOST_CHECK_EQUAL(HexStr(tree.hash), steps["merkleRoot"].get_str());
                BOOST_CHECK_EQUAL(HexStr(leaf.hash), steps["leafHash"].get_str());
                valtype control{static_cast<unsigned char>(leaf.version | 1)};
                for (const uint256& node : leaf.path) control.insert(control.end(), node.begin(), node.end());
                BOOST_CHECK_EQUAL(HexStr(control), steps["controlBlock"].get_str());
                const WitnessUnknown dest{2, valtype(tree.hash.begin(), tree.hash.end())};
                BOOST_CHECK(GetScriptForDestination(dest) == spent[n].scriptPubKey);
                const bool has_annex{!given["annex"].isNull()};
                BOOST_REQUIRE(stack.size() >= (has_annex ? 3U : 2U));
                BOOST_CHECK(stack[stack.size() - (has_annex ? 2 : 1)] == control);
                if (has_annex) BOOST_CHECK_EQUAL(HexStr(stack.back()), given["annex"].get_str());

                // The signature hash, for the inputs that carry a signature: BIP 342's message for this leaf.
                if (!given["hashType"].isNull()) {
                    const int hash_type{given["hashType"].getInt<int>()};
                    BOOST_REQUIRE(hash_type >= 0 && hash_type <= 0xff);
                    ScriptExecutionData execdata;
                    execdata.m_annex_init = true;
                    execdata.m_annex_present = has_annex;
                    if (has_annex) execdata.m_annex_hash = (HashWriter{} << stack.back()).GetSHA256();
                    execdata.m_tapleaf_hash_init = true;
                    execdata.m_tapleaf_hash = leaf.hash;
                    execdata.m_codeseparator_pos_init = true;
                    execdata.m_codeseparator_pos = 0xFFFFFFFF;
                    uint256 sighash;
                    BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, tx, n, static_cast<uint8_t>(hash_type), SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL));
                    BOOST_CHECK_EQUAL(HexStr(sighash), steps["sigHash"].get_str());
                }

                ScriptError err;
                const TransactionSignatureChecker checker{&tx, n, spent[n].nValue, txdata, MissingDataBehavior::FAIL};
                BOOST_CHECK_MESSAGE(VerifyScript(tx.vin[n].scriptSig, spent[n].scriptPubKey, &tx.vin[n].scriptWitness, CONSENSUS_FLAGS, checker, &err),
                                    "consensus refused the spend: " << ScriptErrorString(err));
                ++valid_inputs;
            }
        }
    }
    BOOST_CHECK_EQUAL(valid_inputs, 12);

    // Invalid spends: consensus must refuse each one, with the error that BIP 360 names.
    int invalid{0};
    for (const UniValue& vec : file["invalidSpending"].getValues()) {
        BOOST_TEST_CONTEXT("vector " << vec["id"].get_str())
        {
            CMutableTransaction mtx;
            BOOST_REQUIRE(DecodeHexTx(mtx, vec["given"]["rawTx"].get_str()));
            const CTransaction tx{mtx};
            BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
            const CTxOut spent{VectorTxOut(vec["given"]["utxoSpent"])};
            PrecomputedTransactionData txdata;
            txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
            ScriptError err;
            const TransactionSignatureChecker checker{&tx, 0, spent.nValue, txdata, MissingDataBehavior::FAIL};
            BOOST_CHECK(!VerifyScript(tx.vin[0].scriptSig, spent.scriptPubKey, &tx.vin[0].scriptWitness, CONSENSUS_FLAGS, checker, &err));
            BOOST_CHECK_EQUAL(ScriptErrorString(err), ScriptErrorString(Bip360SpendError(vec["expected"]["error"].get_str())));
            ++invalid;
        }
    }
    BOOST_CHECK_EQUAL(invalid, 10);
}

BOOST_AUTO_TEST_SUITE_END()

namespace {
struct ActivationSetup : public TestChain100Setup {
    ActivationSetup() : TestChain100Setup{ChainType::REGTEST, {.extra_args = {"-testactivationheight=p2mr@50", "-testactivationheight=pqsig@60"}}} {}
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_pq_tests_activation, ActivationSetup)

BOOST_AUTO_TEST_CASE(block_script_flags_follow_activation)
{
    LOCK(cs_main);
    const CChain& chain{m_node.chainman->ActiveChain()};
    BOOST_REQUIRE_EQUAL(chain.Height(), 100);
    auto flags_at = [&](int height) { return GetBlockScriptFlags(*Assert(chain[height]), *m_node.chainman); };
    BOOST_CHECK(!Has(flags_at(49), SCRIPT_VERIFY_P2MR));
    BOOST_CHECK(Has(flags_at(50), SCRIPT_VERIFY_P2MR));
    BOOST_CHECK(!Has(flags_at(59), SCRIPT_VERIFY_TAPSCRIPT_PQ));
    BOOST_CHECK(Has(flags_at(60), SCRIPT_VERIFY_TAPSCRIPT_PQ));
    // The depth-zero rule is policy only.
    BOOST_CHECK(!Has(flags_at(100), SCRIPT_VERIFY_DISCOURAGE_P2MR_DEPTH_ZERO));
    // The mempool treats a deployment as active from the block before (the next block enforces it).
    BOOST_CHECK(!DeploymentActiveAfter(chain[48], *m_node.chainman, Consensus::DEPLOYMENT_P2MR));
    BOOST_CHECK(DeploymentActiveAfter(chain[49], *m_node.chainman, Consensus::DEPLOYMENT_P2MR));
}

BOOST_AUTO_TEST_SUITE_END()

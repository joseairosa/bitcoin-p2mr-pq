// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// SHRINCS and P2MR benchmarks (doc/p2mr-pq.md). Compare the script benchmarks with
// VerifyScriptP2TR_ScriptPath in verify_script.cpp.

#include <bench/bench.h>
#include <crypto/shrincs.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <span.h>
#include <test/util/transaction_utils.h>
#include <uint256.h>
#include <util/check.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <optional>
#include <vector>

namespace {

const std::vector<uint8_t> CTX{'b', 'i', 't', 'c', 'o', 'i', 'n', '-', 't', 'x'};

shrincs::KeyPair MakeKey(uint8_t shape, uint8_t depth)
{
    std::array<uint8_t, shrincs::SEED_SIZE> seed;
    seed.fill(0x42);
    return *Assert(shrincs::KeyGen(seed, shape, depth));
}

//! One SHRINCS verification. state picks the stateful leaf; nullopt signs statelessly.
void ShrincsVerify(benchmark::Bench& bench, uint8_t shape, uint8_t depth, std::optional<uint64_t> state, size_t expected_size)
{
    const shrincs::KeyPair key{MakeKey(shape, depth)};
    const uint256 message{uint256::ONE};
    const std::vector<uint8_t> sig{shrincs::Sign(message, CTX, key.seckey, state)};
    assert(sig.size() == expected_size);
    assert(shrincs::Verify(message, sig, CTX, key.pubkey));
    bench.unit("verify").run([&] {
        const bool ok{shrincs::Verify(message, sig, CTX, key.pubkey)};
        assert(ok);
    });
}

enum class P2MRSpend {
    SCHNORR_C0,        //!< leaf version 0xc0: <xonly> OP_CHECKSIG
    SCHNORR_C2,        //!< leaf version 0xc2: <0x02 xonly> OP_CHECKSIG
    SHRINCS_STATEFUL,  //!< leaf version 0xc2: <0x01 pk> OP_CHECKSIG, 548-byte signature
    SHRINCS_STATELESS, //!< the same, 5777-byte signature
    HYBRID_STATEFUL,   //!< <0x02 xonly> OP_CHECKSIGVERIFY <0x01 pk> OP_CHECKSIG
    HYBRID_STATELESS,
};

//! Whole-script verification of a P2MR spend of a depth-1 leaf, with the mempool's flags.
void VerifyP2MR(benchmark::Bench& bench, P2MRSpend type)
{
    ECC_Context ecc_context{};
    CKey ec_key;
    ec_key.Set(uint256::ONE.begin(), uint256::ONE.end(), /*fCompressedIn=*/true);
    const XOnlyPubKey xonly{ec_key.GetPubKey()};
    const shrincs::KeyPair pq_key{MakeKey(shrincs::FXMSS_SHAPE_UNBALANCED, 8)};
    const bool use_ec{type == P2MRSpend::SCHNORR_C0 || type == P2MRSpend::SCHNORR_C2 || type == P2MRSpend::HYBRID_STATEFUL || type == P2MRSpend::HYBRID_STATELESS};
    const bool use_pq{type != P2MRSpend::SCHNORR_C0 && type != P2MRSpend::SCHNORR_C2};
    const bool stateless{type == P2MRSpend::SHRINCS_STATELESS || type == P2MRSpend::HYBRID_STATELESS};

    uint8_t leaf_version{TAPROOT_LEAF_TAPSCRIPT_PQ};
    CScript script;
    if (type == P2MRSpend::SCHNORR_C0) {
        leaf_version = TAPROOT_LEAF_TAPSCRIPT;
        script << ToByteVector(xonly) << OP_CHECKSIG;
    } else {
        if (use_ec) {
            std::vector<unsigned char> pub{TAPSCRIPT_PQ_ALGO_BIP340};
            pub.insert(pub.end(), xonly.begin(), xonly.end());
            script << pub << (use_pq ? OP_CHECKSIGVERIFY : OP_CHECKSIG);
        }
        if (use_pq) {
            std::vector<unsigned char> pub{TAPSCRIPT_PQ_ALGO_SHRINCS};
            pub.insert(pub.end(), pq_key.pubkey.begin(), pq_key.pubkey.end());
            script << pub << OP_CHECKSIG;
        }
    }
    const uint256 leaf_hash{ComputeTapleafHash(leaf_version, MakeUCharSpan(script))};
    const uint256 sibling{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, MakeUCharSpan(CScript() << OP_RETURN))};
    const uint256 root{ComputeTapbranchHash(leaf_hash, sibling)};
    std::vector<unsigned char> control{static_cast<unsigned char>(leaf_version | 1)};
    control.insert(control.end(), sibling.begin(), sibling.end());

    const CMutableTransaction credit{BuildCreditingTransaction(CScript() << OP_2 << ToByteVector(root), 1)};
    CScriptWitness placeholder;
    placeholder.stack = {{0x01}, {0x01}};
    CMutableTransaction spend{BuildSpendingTransaction(/*scriptSig=*/{}, placeholder, CTransaction(credit))};
    PrecomputedTransactionData txdata;
    txdata.Init(spend, /*spent_outputs=*/{credit.vout[0]});
    auto sighash = [&](uint8_t key_version) {
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        execdata.m_codeseparator_pos_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFF;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_tapleaf_hash = leaf_hash;
        execdata.m_tapscript_pq = leaf_version == TAPROOT_LEAF_TAPSCRIPT_PQ;
        uint256 hash;
        Assert(SignatureHashSchnorr(hash, execdata, spend, 0, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL, key_version));
        return hash;
    };
    std::vector<std::vector<unsigned char>> stack;
    if (use_pq) stack.push_back(shrincs::Sign(sighash(TAPSCRIPT_PQ_ALGO_SHRINCS), CTX, pq_key.seckey, stateless ? std::nullopt : std::optional<uint64_t>{0}));
    if (use_ec) {
        std::vector<unsigned char> sig(64);
        Assert(ec_key.SignSchnorr(sighash(leaf_version == TAPROOT_LEAF_TAPSCRIPT ? 0 : TAPSCRIPT_PQ_ALGO_BIP340), sig, /*merkle_root=*/nullptr, uint256::ZERO));
        stack.push_back(sig);
    }
    stack.emplace_back(script.begin(), script.end());
    stack.push_back(control);
    spend.vin[0].scriptWitness.stack = stack;

    bench.unit("script").run([&] {
        ScriptError err;
        const bool success{VerifyScript(spend.vin[0].scriptSig, credit.vout[0].scriptPubKey, &spend.vin[0].scriptWitness,
                                        STANDARD_SCRIPT_VERIFY_FLAGS,
                                        MutableTransactionSignatureChecker(&spend, 0, credit.vout[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL),
                                        &err)};
        assert(err == SCRIPT_ERR_OK);
        assert(success);
    });
}

} // namespace

// Signature sizes: 1 + 16 + ceil(min(depth, 64) / 8) + 2 + 512 + 16 * depth bytes stateful, 5777 stateless.
static void ShrincsVerifyStatefulDepth1(benchmark::Bench& bench) { ShrincsVerify(bench, shrincs::FXMSS_SHAPE_UNBALANCED, 8, 0, 548); }
static void ShrincsVerifyStatefulBalanced10(benchmark::Bench& bench) { ShrincsVerify(bench, shrincs::FXMSS_SHAPE_BALANCED, 10, 0, 693); }
static void ShrincsVerifyStatefulDepth255(benchmark::Bench& bench) { ShrincsVerify(bench, shrincs::FXMSS_SHAPE_UNBALANCED, 255, 255, 4619); }
static void ShrincsVerifyStateless(benchmark::Bench& bench) { ShrincsVerify(bench, shrincs::FXMSS_SHAPE_UNBALANCED, 8, std::nullopt, 5777); }

// The signer rebuilds the trees it needs on every call (no caching), so these are upper bounds.
static void ShrincsSignStateful(benchmark::Bench& bench)
{
    const shrincs::KeyPair key{MakeKey(shrincs::FXMSS_SHAPE_UNBALANCED, 8)};
    const uint256 message{uint256::ONE};
    bench.unit("sign").run([&] {
        const auto sig{shrincs::Sign(message, CTX, key.seckey, 0)};
        assert(sig.size() == 548);
    });
}
static void ShrincsSignStateless(benchmark::Bench& bench)
{
    const shrincs::KeyPair key{MakeKey(shrincs::FXMSS_SHAPE_UNBALANCED, 8)};
    const uint256 message{uint256::ONE};
    bench.unit("sign").epochs(3).run([&] {
        const auto sig{shrincs::Sign(message, CTX, key.seckey, std::nullopt)};
        assert(sig.size() == shrincs::SL_SIGNATURE_SIZE);
    });
}

static void VerifyScriptP2MR_SchnorrC0(benchmark::Bench& bench) { VerifyP2MR(bench, P2MRSpend::SCHNORR_C0); }
static void VerifyScriptP2MR_SchnorrC2(benchmark::Bench& bench) { VerifyP2MR(bench, P2MRSpend::SCHNORR_C2); }
static void VerifyScriptP2MR_ShrincsStateful(benchmark::Bench& bench) { VerifyP2MR(bench, P2MRSpend::SHRINCS_STATEFUL); }
static void VerifyScriptP2MR_ShrincsStateless(benchmark::Bench& bench) { VerifyP2MR(bench, P2MRSpend::SHRINCS_STATELESS); }
static void VerifyScriptP2MR_HybridStateful(benchmark::Bench& bench) { VerifyP2MR(bench, P2MRSpend::HYBRID_STATEFUL); }
static void VerifyScriptP2MR_HybridStateless(benchmark::Bench& bench) { VerifyP2MR(bench, P2MRSpend::HYBRID_STATELESS); }

BENCHMARK(ShrincsVerifyStatefulDepth1);
BENCHMARK(ShrincsVerifyStatefulBalanced10);
BENCHMARK(ShrincsVerifyStatefulDepth255);
BENCHMARK(ShrincsVerifyStateless);
BENCHMARK(ShrincsSignStateful);
BENCHMARK(ShrincsSignStateless);
BENCHMARK(VerifyScriptP2MR_SchnorrC0);
BENCHMARK(VerifyScriptP2MR_SchnorrC2);
BENCHMARK(VerifyScriptP2MR_ShrincsStateful);
BENCHMARK(VerifyScriptP2MR_ShrincsStateless);
BENCHMARK(VerifyScriptP2MR_HybridStateful);
BENCHMARK(VerifyScriptP2MR_HybridStateless);

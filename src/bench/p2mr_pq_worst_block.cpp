// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Worst-case blocks for the signature checks of tapscript leaf version 0xc2 (doc/p2mr-pq.md,
// "Worst-case blocks"). Each block holds one transaction that spends eight P2MR outputs, and
// fills the block's 4,000,000 weight units with the signature checks that cost the most CPU
// time per weight unit:
//
// - SHRINCS stateful: the smallest stateful signature (548 bytes). A script can never copy an
//   element over 520 bytes, so every check needs its own witness element. The public key
//   waits on the altstack, so each further check costs 4 bytes of script.
// - SHRINCS stateless: the same, with 5,777-byte signatures.
// - Schnorr in leaf 0xc2: one 64-byte signature that the script copies for every check, as
//   BIP 342 allows for small elements. Each check spends 50 validation weight, so each one
//   comes with 50 bytes of script. This is today's worst case for tapscript: leaf version 0xc0
//   has the same one.
//
// WorstBlockScripts_* check every input's script on one core, with the block's consensus
// flags. WorstBlockConnect_* run ConnectBlock on the same block, with the test setup's two
// script check threads. Both print the block's weight and its number of signature checks.
//
// WorstBlockScriptsPlainSha256_* and WorstBlockScriptsNoShaNi_* run the same checks with a
// slower SHA-256, for nodes without SHA instructions: the plain C code, which Bitcoin Core uses
// on ARM chips without crypto extensions, and the SSE4 code of x86 chips without SHA-NI. Only
// the checks switch: the block is built with the fastest code. libsecp256k1 keeps its own plain
// C SHA-256 either way, so a Schnorr check only slows in its signature hash.
//
// WorstBlockScriptsNoShaNi_* leave out the 8-way AVX2 code, which such a chip also uses, because
// it only hashes Merkle trees, and because SHA256AutoDetect's self test runs it: built with GCC 16,
// v32.1's copy returns with the upper halves of the YMM registers in use (no vzeroupper), which
// slowed every later benchmark in the process that uses SSE code. doc/p2mr-pq.md has the details.

#include <bench/bench.h>
#include <chain.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <crypto/shrincs.h>
#include <key.h>
#include <node/blockstorage.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <span.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/check.h>
#include <validation.h>

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace {

enum class WorstCase {
    SHRINCS_STATEFUL,
    SHRINCS_STATELESS,
    SCHNORR,
};

constexpr size_t INPUTS{8};
//! Room left for the block header and the coinbase transaction.
constexpr int64_t BLOCK_OVERHEAD{4'000};
//! The spends must fill the block to within one stateless check plus the overhead.
constexpr int64_t MIN_BLOCK_WEIGHT{MAX_BLOCK_WEIGHT - BLOCK_OVERHEAD - 8'000};

const char* Name(WorstCase type)
{
    switch (type) {
    case WorstCase::SHRINCS_STATEFUL: return "SHRINCS stateful";
    case WorstCase::SHRINCS_STATELESS: return "SHRINCS stateless";
    case WorstCase::SCHNORR: return "Schnorr";
    }
    assert(false);
}

//! The leaf script: one public key and `checks` signature checks.
CScript WorstScript(WorstCase type, const std::vector<unsigned char>& pub, size_t checks)
{
    CScript script;
    script << pub;
    if (type == WorstCase::SCHNORR) {
        // Stack: sig pk. Each check copies both, and a dropped push brings the 48 more bytes of
        // witness that its 50 validation weight needs.
        const std::vector<unsigned char> pad(46, 0);
        for (size_t i{0}; i < checks; ++i) script << OP_2DUP << OP_CHECKSIGVERIFY << pad << OP_DROP;
        script << OP_2DROP << OP_1;
    } else {
        // Stack: sig ... sig pk. The key goes to the altstack while each check pops one signature.
        for (size_t i{0}; i < checks; ++i) {
            if (i > 0) script << OP_FROMALTSTACK;
            if (i + 1 < checks) {
                script << OP_DUP << OP_TOALTSTACK << OP_CHECKSIGVERIFY;
            } else {
                script << OP_CHECKSIG;
            }
        }
    }
    return script;
}

std::vector<std::vector<unsigned char>> WorstWitness(WorstCase type, const std::vector<unsigned char>& sig, size_t checks,
                                                     const CScript& script, const std::vector<unsigned char>& control)
{
    std::vector<std::vector<unsigned char>> stack(type == WorstCase::SCHNORR ? 1 : checks, sig);
    stack.emplace_back(script.begin(), script.end());
    stack.push_back(control);
    return stack;
}

//! A depth-1 P2MR tree: the worst-case leaf next to an OP_RETURN leaf.
struct Leaf {
    CScript script;
    uint256 leaf_hash;
    std::vector<unsigned char> control;
    CScript script_pubkey;
};

Leaf MakeLeaf(CScript script)
{
    Leaf leaf;
    leaf.leaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT_PQ, MakeUCharSpan(script));
    const uint256 sibling{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, MakeUCharSpan(CScript() << OP_RETURN))};
    const uint256 root{ComputeTapbranchHash(leaf.leaf_hash, sibling)};
    leaf.control = {static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT_PQ | 1)};
    leaf.control.insert(leaf.control.end(), sibling.begin(), sibling.end());
    leaf.script_pubkey = CScript() << OP_2 << ToByteVector(root);
    leaf.script = std::move(script);
    return leaf;
}

CMutableTransaction SpendSkeleton(const Txid& funding)
{
    CMutableTransaction tx;
    tx.version = 2;
    for (uint32_t i{0}; i < INPUTS; ++i) tx.vin.emplace_back(COutPoint{funding, i});
    tx.vout.emplace_back(INPUTS * COIN - 10'000, CScript() << OP_TRUE);
    return tx;
}

struct WorstBlock {
    CBlock block;
    std::vector<CTxOut> spent;
    size_t checks{0};
};

WorstBlock MakeWorstBlock(TestChain100Setup& setup, WorstCase type)
{
    CKey ec_key;
    ec_key.Set(uint256::ONE.begin(), uint256::ONE.end(), /*fCompressedIn=*/true);
    std::array<uint8_t, shrincs::SEED_SIZE> seed;
    seed.fill(0x42);
    const shrincs::KeyPair pq_key{*Assert(shrincs::KeyGen(seed, shrincs::FXMSS_SHAPE_UNBALANCED, 8))};

    std::vector<unsigned char> pub;
    size_t sig_size{0};
    size_t max_checks{0};
    uint8_t key_version{0};
    if (type == WorstCase::SCHNORR) {
        const XOnlyPubKey xonly{ec_key.GetPubKey()};
        key_version = TAPSCRIPT_PQ_ALGO_BIP340;
        pub.push_back(key_version);
        pub.insert(pub.end(), xonly.begin(), xonly.end());
        sig_size = 64;
        max_checks = MAX_BLOCK_WEIGHT / VALIDATION_WEIGHT_PER_SIGOP_PASSED;
    } else {
        key_version = TAPSCRIPT_PQ_ALGO_SHRINCS;
        pub.push_back(key_version);
        pub.insert(pub.end(), pq_key.pubkey.begin(), pq_key.pubkey.end());
        sig_size = type == WorstCase::SHRINCS_STATEFUL ? shrincs::SF_SIGNATURE_SIZE_MIN : shrincs::SL_SIGNATURE_SIZE;
        // The signatures and the key, then the key's copy, must fit on the stack.
        max_checks = MAX_STACK_SIZE - 2;
    }

    // Fill the block: as many checks as fit in every input, then as many as fit in the last one.
    // The weight does not depend on the signatures' or the funding transaction's contents.
    const auto fits = [&](const std::vector<size_t>& checks) {
        CMutableTransaction tx{SpendSkeleton(Txid::FromUint256(uint256::ONE))};
        for (size_t i{0}; i < INPUTS; ++i) {
            const Leaf leaf{MakeLeaf(WorstScript(type, pub, checks[i]))};
            tx.vin[i].scriptWitness.stack = WorstWitness(type, std::vector<unsigned char>(sig_size), checks[i], leaf.script, leaf.control);
        }
        return GetTransactionWeight(CTransaction{tx}) <= MAX_BLOCK_WEIGHT - BLOCK_OVERHEAD;
    };
    const auto largest = [&](size_t lo, size_t hi, auto&& with) {
        assert(fits(with(lo)));
        while (lo < hi) {
            const size_t mid{lo + (hi - lo + 1) / 2};
            if (fits(with(mid))) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        return lo;
    };
    const size_t each{largest(1, max_checks, [](size_t k) { return std::vector<size_t>(INPUTS, k); })};
    const size_t last{largest(each, max_checks, [&](size_t k) {
        std::vector<size_t> checks(INPUTS, each);
        checks.back() = k;
        return checks;
    })};
    std::vector<size_t> checks(INPUTS, each);
    checks.back() = last;

    // Fund the eight outputs in a block of their own, so the benchmark only checks the spends.
    std::vector<Leaf> leaves;
    std::vector<CTxOut> outputs;
    for (size_t i{0}; i < INPUTS; ++i) {
        leaves.push_back(MakeLeaf(WorstScript(type, pub, checks[i])));
        outputs.emplace_back(COIN, leaves.back().script_pubkey);
    }
    const CScript coinbase_spk{CScript() << OP_TRUE};
    const CTransactionRef& coinbase{setup.m_coinbase_txns[0]};
    const int height{WITH_LOCK(cs_main, return setup.m_node.chainman->ActiveChain().Height())};
    const auto [funding, _]{setup.CreateValidTransaction({coinbase}, {COutPoint{coinbase->GetHash(), 0}}, height + 1,
                                                         {setup.coinbaseKey}, outputs, std::nullopt, std::nullopt)};
    setup.CreateAndProcessBlock({funding}, coinbase_spk);

    CMutableTransaction spend{SpendSkeleton(funding.GetHash())};
    PrecomputedTransactionData txdata;
    // The spend has no witness yet, so Init() would skip the BIP 341 data: force it, as the signer does.
    txdata.Init(spend, std::vector<CTxOut>{outputs}, /*force=*/true);
    for (size_t i{0}; i < INPUTS; ++i) {
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        execdata.m_codeseparator_pos_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFF;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_tapleaf_hash = leaves[i].leaf_hash;
        execdata.m_tapscript_pq = true;
        uint256 sighash;
        Assert(SignatureHashSchnorr(sighash, execdata, spend, static_cast<uint32_t>(i), SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL, key_version));
        std::vector<unsigned char> sig;
        if (type == WorstCase::SCHNORR) {
            sig.resize(64);
            Assert(ec_key.SignSchnorr(sighash, sig, /*merkle_root=*/nullptr, uint256::ZERO));
        } else {
            const std::optional<uint64_t> state{type == WorstCase::SHRINCS_STATEFUL ? std::optional<uint64_t>{0} : std::nullopt};
            sig = shrincs::Sign(sighash, MakeUCharSpan(TAPSCRIPT_PQ_SHRINCS_CTX), pq_key.seckey, state);
        }
        assert(sig.size() == sig_size);
        spend.vin[i].scriptWitness.stack = WorstWitness(type, sig, checks[i], leaves[i].script, leaves[i].control);
    }

    WorstBlock worst;
    worst.block = setup.CreateBlock({spend}, coinbase_spk);
    worst.spent = outputs;
    for (const size_t k : checks) worst.checks += k;
    const int64_t weight{GetBlockWeight(worst.block)};
    assert(weight <= MAX_BLOCK_WEIGHT && weight >= MIN_BLOCK_WEIGHT);
    tfm::format(std::cerr, "Worst-case block, %s: weight %d, %u signature checks (%u inputs of %u, the last %u)\n",
                Name(type), weight, worst.checks, INPUTS, each, last);
    return worst;
}

std::unique_ptr<TestChain100Setup> MakeSetup()
{
    return MakeNoLogFileContext<TestChain100Setup>(ChainType::REGTEST,
                                                   {.extra_args = {"-testactivationheight=p2mr@1", "-testactivationheight=pqsig@1"}});
}

//! Every input's script on one core, with the block's consensus flags and no signature cache.
//! With `sha256` set, only the checks run with that SHA-256 implementation (see the top of this file).
void WorstBlockScripts(benchmark::Bench& bench, WorstCase type,
                       std::optional<sha256_implementation::UseImplementation> sha256 = std::nullopt, const std::string& name = {})
{
    const auto setup{MakeSetup()};
    const WorstBlock worst{MakeWorstBlock(*setup, type)};
    const CTransaction& tx{*worst.block.vtx[1]};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{worst.spent});
    const script_verify_flags flags{[&] {
        LOCK(cs_main);
        auto& chainman{*setup->m_node.chainman};
        const CBlockIndex* pindex{chainman.m_blockman.AddToBlockIndex(worst.block, chainman.m_best_header)};
        return GetBlockScriptFlags(*pindex, chainman);
    }()};
    assert((flags & SCRIPT_VERIFY_P2MR) && (flags & SCRIPT_VERIFY_TAPSCRIPT_PQ));
    if (sha256) {
        // The implementation is global: let the setup's background callbacks finish before it changes.
        setup->m_node.validation_signals->SyncWithValidationInterfaceQueue();
        bench.name(strprintf("%s using the '%s' SHA256 implementation", name, SHA256AutoDetect(*sha256)));
    }
    bench.unit("block").run([&] {
        for (unsigned i{0}; i < tx.vin.size(); ++i) {
            ScriptError err;
            const bool ok{VerifyScript(tx.vin[i].scriptSig, worst.spent[i].scriptPubKey, &tx.vin[i].scriptWitness, flags,
                                       TransactionSignatureChecker{&tx, i, worst.spent[i].nValue, txdata, MissingDataBehavior::ASSERT_FAIL},
                                       &err)};
            assert(ok && err == SCRIPT_ERR_OK);
        }
    });
    if (sha256) SHA256AutoDetect();
}

//! ConnectBlock on the same block, as the connectblock benchmarks do.
void WorstBlockConnect(benchmark::Bench& bench, WorstCase type)
{
    const auto setup{MakeSetup()};
    const WorstBlock worst{MakeWorstBlock(*setup, type)};
    bench.unit("block").run([&] {
        LOCK(cs_main);
        auto& chainman{*setup->m_node.chainman};
        auto& chainstate{chainman.ActiveChainstate()};
        BlockValidationState state;
        auto* pindex{chainman.m_blockman.AddToBlockIndex(worst.block, chainman.m_best_header)};
        CCoinsViewCache view{&chainstate.CoinsTip()};
        Assert(chainstate.ConnectBlock(worst.block, state, pindex, view));
    });
}

} // namespace

static void WorstBlockScripts_ShrincsStateful(benchmark::Bench& bench) { WorstBlockScripts(bench, WorstCase::SHRINCS_STATEFUL); }
static void WorstBlockScripts_ShrincsStateless(benchmark::Bench& bench) { WorstBlockScripts(bench, WorstCase::SHRINCS_STATELESS); }
static void WorstBlockScripts_Schnorr(benchmark::Bench& bench) { WorstBlockScripts(bench, WorstCase::SCHNORR); }
static void WorstBlockConnect_ShrincsStateful(benchmark::Bench& bench) { WorstBlockConnect(bench, WorstCase::SHRINCS_STATEFUL); }
static void WorstBlockConnect_ShrincsStateless(benchmark::Bench& bench) { WorstBlockConnect(bench, WorstCase::SHRINCS_STATELESS); }
static void WorstBlockConnect_Schnorr(benchmark::Bench& bench) { WorstBlockConnect(bench, WorstCase::SCHNORR); }

using sha256_implementation::STANDARD;
using sha256_implementation::USE_SSE4;
static void WorstBlockScriptsPlainSha256_ShrincsStateful(benchmark::Bench& bench) { WorstBlockScripts(bench, WorstCase::SHRINCS_STATEFUL, STANDARD, __func__); }
static void WorstBlockScriptsPlainSha256_ShrincsStateless(benchmark::Bench& bench) { WorstBlockScripts(bench, WorstCase::SHRINCS_STATELESS, STANDARD, __func__); }
static void WorstBlockScriptsPlainSha256_Schnorr(benchmark::Bench& bench) { WorstBlockScripts(bench, WorstCase::SCHNORR, STANDARD, __func__); }
static void WorstBlockScriptsNoShaNi_ShrincsStateful(benchmark::Bench& bench) { WorstBlockScripts(bench, WorstCase::SHRINCS_STATEFUL, USE_SSE4, __func__); }
static void WorstBlockScriptsNoShaNi_ShrincsStateless(benchmark::Bench& bench) { WorstBlockScripts(bench, WorstCase::SHRINCS_STATELESS, USE_SSE4, __func__); }
static void WorstBlockScriptsNoShaNi_Schnorr(benchmark::Bench& bench) { WorstBlockScripts(bench, WorstCase::SCHNORR, USE_SSE4, __func__); }

BENCHMARK(WorstBlockScripts_ShrincsStateful);
BENCHMARK(WorstBlockScripts_ShrincsStateless);
BENCHMARK(WorstBlockScripts_Schnorr);
BENCHMARK(WorstBlockConnect_ShrincsStateful);
BENCHMARK(WorstBlockConnect_ShrincsStateless);
BENCHMARK(WorstBlockConnect_Schnorr);
BENCHMARK(WorstBlockScriptsPlainSha256_ShrincsStateful);
BENCHMARK(WorstBlockScriptsPlainSha256_ShrincsStateless);
BENCHMARK(WorstBlockScriptsPlainSha256_Schnorr);
BENCHMARK(WorstBlockScriptsNoShaNi_ShrincsStateful);
BENCHMARK(WorstBlockScriptsNoShaNi_ShrincsStateless);
BENCHMARK(WorstBlockScriptsNoShaNi_Schnorr);

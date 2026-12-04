// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Fuzz targets for tapscript leaf version 0xc2 and BIP 360 P2MR (doc/p2mr-pq.md).

#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/solver.h>
#include <span.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/util/script.h>
#include <uint256.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <span>
#include <vector>

namespace {

using valtype = std::vector<unsigned char>;

//! Gives fixed results chosen up front, so that repeated runs over one input agree.
class FixedResultChecker : public BaseSignatureChecker
{
    uint8_t m_sig_results; //!< bit (first signature byte % 8) gives a signature's result
    bool m_locktime_ok;
    bool m_sequence_ok;

    bool SigResult(std::span<const unsigned char> sig, ScriptError* serror, ScriptError fail_error) const
    {
        if (!sig.empty() && ((m_sig_results >> (sig[0] % 8)) & 1)) return true;
        if (serror) *serror = fail_error;
        return false;
    }

public:
    FixedResultChecker(uint8_t sig_results, bool locktime_ok, bool sequence_ok)
        : m_sig_results{sig_results}, m_locktime_ok{locktime_ok}, m_sequence_ok{sequence_ok} {}

    bool CheckSchnorrSignature(std::span<const unsigned char> sig, std::span<const unsigned char>, SigVersion, ScriptExecutionData&, ScriptError* serror) const override
    {
        return SigResult(sig, serror, SCRIPT_ERR_SCHNORR_SIG);
    }
    bool CheckTapscriptPQSignature(uint8_t, std::span<const unsigned char> sig, std::span<const unsigned char>, SigVersion, ScriptExecutionData&, ScriptError* serror) const override
    {
        return SigResult(sig, serror, SCRIPT_ERR_TAPSCRIPT_PQ_SIG);
    }
    bool CheckLockTime(const CScriptNum&) const override { return m_locktime_ok; }
    bool CheckSequence(const CScriptNum&) const override { return m_sequence_ok; }
};

FixedResultChecker ConsumeChecker(FuzzedDataProvider& fdp)
{
    const uint8_t sig_results{fdp.ConsumeIntegral<uint8_t>()};
    const bool locktime_ok{fdp.ConsumeBool()};
    const bool sequence_ok{fdp.ConsumeBool()};
    return FixedResultChecker{sig_results, locktime_ok, sequence_ok};
}

//! A stack element of up to 520 bytes, or a large one (521 to 6000 bytes) as leaf version 0xc2 allows.
valtype ConsumeElement(FuzzedDataProvider& fdp)
{
    const bool large{fdp.ConsumeBool()};
    const size_t size{large ? fdp.ConsumeIntegralInRange<size_t>(MAX_SCRIPT_ELEMENT_SIZE + 1, TAPSCRIPT_PQ_MAX_ELEMENT_SIZE) :
                              fdp.ConsumeIntegralInRange<size_t>(0, MAX_SCRIPT_ELEMENT_SIZE)};
    valtype elem(size, fdp.ConsumeIntegral<uint8_t>());
    const valtype head{fdp.ConsumeBytes<unsigned char>(std::min<size_t>(size, 8))};
    std::copy(head.begin(), head.end(), elem.begin());
    return elem;
}

//! The stack elements over 520 bytes, sorted, so that multiset inclusion can be checked.
std::vector<valtype> LargeElements(const std::vector<valtype>& stack)
{
    std::vector<valtype> large;
    for (const valtype& elem : stack) {
        if (elem.size() > MAX_SCRIPT_ELEMENT_SIZE) large.push_back(elem);
    }
    std::sort(large.begin(), large.end());
    return large;
}

bool HasSignatureCheck(const CScript& script)
{
    CScript::const_iterator pc{script.begin()};
    opcodetype opcode;
    while (pc < script.end()) {
        if (!script.GetOp(pc, opcode)) return false; // execution stops here
        if (opcode == OP_CHECKSIG || opcode == OP_CHECKSIGVERIFY || opcode == OP_CHECKSIGADD) return true;
    }
    return false;
}

} // namespace

// Leaf version 0xc2 script execution:
// 1. A large stack element is never copied: the large elements left on the stack are always
//    some of the ones the stack started with, whatever the script does and wherever it fails.
// 2. Without large elements and signature checks, leaf versions 0xc0 and 0xc2 give the same
//    result, error and stack: the 0xc2 rules change nothing else.
FUZZ_TARGET(tapscript_pq_eval)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    const auto flags{script_verify_flags::from_int(fdp.ConsumeIntegral<script_verify_flags::value_type>())};
    const FixedResultChecker checker{ConsumeChecker(fdp)};
    const int64_t budget{fdp.ConsumeIntegralInRange<int64_t>(0, 200'000)};
    std::vector<valtype> stack;
    LIMITED_WHILE(fdp.ConsumeBool(), 16) stack.push_back(ConsumeElement(fdp));
    const CScript script{ConsumeScript(fdp)};

    auto eval = [&](bool pq, std::vector<valtype>& st, ScriptError& err) {
        ScriptExecutionData execdata;
        execdata.m_validation_weight_left_init = true;
        execdata.m_validation_weight_left = budget;
        execdata.m_tapscript_pq = pq;
        return EvalScript(st, script, flags, checker, SigVersion::TAPSCRIPT, execdata, &err);
    };

    const std::vector<valtype> initial_large{LargeElements(stack)};
    std::vector<valtype> pq_stack{stack};
    ScriptError pq_err;
    const bool pq_ok{eval(/*pq=*/true, pq_stack, pq_err)};
    assert(pq_ok == (pq_err == SCRIPT_ERR_OK));
    const std::vector<valtype> final_large{LargeElements(pq_stack)};
    assert(std::includes(initial_large.begin(), initial_large.end(), final_large.begin(), final_large.end()));

    if (initial_large.empty() && !HasSignatureCheck(script)) {
        std::vector<valtype> c0_stack{stack};
        ScriptError c0_err;
        const bool c0_ok{eval(/*pq=*/false, c0_stack, c0_err)};
        assert(c0_ok == pq_ok);
        assert(c0_err == pq_err);
        assert(c0_stack == pq_stack);
    }
}

// P2MR script path spends with valid or corrupted commitments, for any flags: the result
// matches the error, and setting flags never makes a failing spend pass (nor does clearing
// them make a passing spend fail), as the script_flags target checks for arbitrary spends.
FUZZ_TARGET(p2mr_script_path)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    const auto flags{script_verify_flags::from_int(fdp.ConsumeIntegral<script_verify_flags::value_type>())};
    if (!IsValidFlagCombination(flags)) return;
    const FixedResultChecker checker{ConsumeChecker(fdp)};

    const uint8_t random_version{static_cast<uint8_t>(fdp.ConsumeIntegral<uint8_t>() & TAPROOT_LEAF_MASK)};
    const uint8_t leaf_version{fdp.PickValueInArray<uint8_t>({TAPROOT_LEAF_TAPSCRIPT, TAPROOT_LEAF_TAPSCRIPT_PQ, random_version})};
    const CScript script{ConsumeScript(fdp)};
    valtype control{static_cast<unsigned char>(leaf_version | 1)};
    uint256 root{ComputeTapleafHash(leaf_version, MakeUCharSpan(script))};
    LIMITED_WHILE(fdp.ConsumeBool(), 8) {
        uint256 node;
        const valtype bytes{fdp.ConsumeBytes<unsigned char>(node.size())};
        std::copy(bytes.begin(), bytes.end(), node.begin());
        control.insert(control.end(), node.begin(), node.end());
        root = ComputeTapbranchHash(root, node);
    }
    if (fdp.ConsumeBool() && !control.empty()) {
        // Corrupt the control block: flip bits, or cut or grow it.
        const size_t pos{fdp.ConsumeIntegralInRange<size_t>(0, control.size() - 1)};
        control[pos] ^= fdp.ConsumeIntegral<uint8_t>();
        control.resize(fdp.ConsumeIntegralInRange<size_t>(0, control.size() + 33));
    }
    CScriptWitness witness;
    LIMITED_WHILE(fdp.ConsumeBool(), 8) witness.stack.push_back(ConsumeElement(fdp));
    if (fdp.ConsumeBool()) witness.stack.push_back(valtype(script.begin(), script.end()));
    if (fdp.ConsumeBool()) witness.stack.push_back(control);
    if (fdp.ConsumeBool()) {
        valtype annex{fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 64))};
        annex.insert(annex.begin(), ANNEX_TAG);
        witness.stack.push_back(annex);
    }
    const CScript script_pubkey{CScript() << OP_2 << valtype(root.begin(), root.end())};

    ScriptError err;
    const bool ok{VerifyScript(CScript{}, script_pubkey, &witness, flags, checker, &err)};
    assert(ok == (err == SCRIPT_ERR_OK));

    const auto fuzzed_flags{script_verify_flags::from_int(fdp.ConsumeIntegral<script_verify_flags::value_type>())};
    const script_verify_flags other_flags{ok ? (flags & ~fuzzed_flags) : (flags | fuzzed_flags)};
    if (!IsValidFlagCombination(other_flags)) return;
    ScriptError other_err;
    const bool other_ok{VerifyScript(CScript{}, script_pubkey, &witness, other_flags, checker, &other_err)};
    assert(other_ok == (other_err == SCRIPT_ERR_OK));
    assert(other_ok == ok);
}

namespace {
/** Write a leaf as an mr() descriptor does (doc/p2mr-wallet/mr-descriptors.md). */
CScript WritePQLeaf(const std::vector<valtype>& keys, bool multi, int threshold)
{
    CScript script;
    for (size_t i{0}; i < keys.size(); ++i) {
        script << keys[i] << (i == 0 ? OP_CHECKSIG : OP_CHECKSIGADD);
    }
    if (multi) script << int64_t{threshold} << OP_NUMEQUAL;
    return script;
}
} // namespace

/** MatchPQLeaf() reads exactly the leaf version 0xc2 scripts that mr() descriptors write. */
FUZZ_TARGET(pq_leaf_match)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    if (fdp.ConsumeBool()) {
        // Any script: a match writes back to the same script, byte for byte.
        const valtype bytes{fdp.ConsumeRemainingBytes<unsigned char>()};
        const CScript script(bytes.begin(), bytes.end());
        const auto match{MatchPQLeaf(script)};
        if (!match) return;
        assert(!match->keys.empty() && match->keys.size() <= MAX_PUBKEYS_PER_MULTI_A);
        assert(match->threshold >= 1 && size_t(match->threshold) <= match->keys.size());
        assert(match->multi || (match->keys.size() == 1 && match->threshold == 1));
        std::vector<valtype> keys;
        for (const auto& key : match->keys) {
            assert((key.size() == 1 + 48) ? (key[0] == TAPSCRIPT_PQ_ALGO_SHRINCS) : (key.size() == 1 + 32 && key[0] == TAPSCRIPT_PQ_ALGO_BIP340));
            keys.emplace_back(key.begin(), key.end());
        }
        assert(WritePQLeaf(keys, match->multi, match->threshold) == script);
        return;
    }
    // A leaf written as a descriptor writes it: the match gives back its keys and threshold.
    std::vector<valtype> keys(fdp.ConsumeIntegralInRange<size_t>(1, 20));
    for (valtype& key : keys) {
        const bool shrincs{fdp.ConsumeBool()};
        key = fdp.ConsumeBytes<unsigned char>(shrincs ? 48 : 32);
        key.resize(shrincs ? 48 : 32);
        key.insert(key.begin(), shrincs ? TAPSCRIPT_PQ_ALGO_SHRINCS : TAPSCRIPT_PQ_ALGO_BIP340);
    }
    const bool multi{keys.size() > 1 || fdp.ConsumeBool()};
    const int threshold{multi ? fdp.ConsumeIntegralInRange<int>(1, static_cast<int>(keys.size())) : 1};
    const CScript script{WritePQLeaf(keys, multi, threshold)};
    const auto match{MatchPQLeaf(script)};
    assert(match);
    assert(match->multi == multi && match->threshold == threshold && match->keys.size() == keys.size());
    for (size_t i{0}; i < keys.size(); ++i) {
        assert(std::ranges::equal(match->keys[i], keys[i]));
    }
}

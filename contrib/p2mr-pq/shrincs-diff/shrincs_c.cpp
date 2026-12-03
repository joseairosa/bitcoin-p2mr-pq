// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A C interface to the SHRINCS port (src/crypto/shrincs.h), so that shrincs_diff.py can
// call it through ctypes. shrincs_diff.py compiles this file with src/crypto/shrincs.cpp
// and plain C++ SHA-256 into one shared library.

#include <crypto/shrincs.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

extern "C" {

//! 1 if shrincs::Verify accepts the signature, else 0.
int shrincs_c_verify(const uint8_t* msg, size_t msg_len, const uint8_t* sig, size_t sig_len,
                     const uint8_t* ctx, size_t ctx_len, const uint8_t* pubkey, size_t pubkey_len)
{
    return shrincs::Verify({msg, msg_len}, {sig, sig_len}, {ctx, ctx_len}, {pubkey, pubkey_len}) ? 1 : 0;
}

//! 1 and the 82-byte secret key and 48-byte public key, or 0 if KeyGen refuses the structure.
int shrincs_c_keygen(const uint8_t* seed, uint8_t shape, uint8_t depth, uint8_t* seckey_out, uint8_t* pubkey_out)
{
    const auto kp{shrincs::KeyGen(std::span<const uint8_t, shrincs::SEED_SIZE>{seed, shrincs::SEED_SIZE}, shape, depth)};
    if (!kp) return 0;
    std::copy(kp->seckey.begin(), kp->seckey.end(), seckey_out);
    std::copy(kp->pubkey.begin(), kp->pubkey.end(), pubkey_out);
    return 1;
}

//! The signature's length, written to sig_out, or 0 if Sign returns no signature or it does not
//! fit. has_state 0 means no state counter. opt_rand is 16 bytes, or null.
size_t shrincs_c_sign(const uint8_t* msg, size_t msg_len, const uint8_t* ctx, size_t ctx_len, const uint8_t* seckey,
                      int has_state, uint64_t state, const uint8_t* opt_rand, uint8_t* sig_out, size_t sig_cap)
{
    std::optional<uint64_t> state_ctr;
    if (has_state) state_ctr = state;
    std::optional<std::array<uint8_t, shrincs::HASH_SIZE>> rand;
    if (opt_rand) {
        rand.emplace();
        std::copy_n(opt_rand, shrincs::HASH_SIZE, rand->begin());
    }
    const auto sig{shrincs::Sign({msg, msg_len}, {ctx, ctx_len}, std::span<const uint8_t, shrincs::SECKEY_SIZE>{seckey, shrincs::SECKEY_SIZE},
                                 state_ctr, rand)};
    if (sig.size() > sig_cap) return 0;
    std::copy(sig.begin(), sig.end(), sig_out);
    return sig.size();
}

//! 1 and the leaf (index, height) that the counter selects, or 0 if it selects none.
int shrincs_c_select_leaf(uint8_t shape, uint8_t depth, int has_state, uint64_t state, uint64_t* index_out, uint8_t* height_out)
{
    std::optional<uint64_t> state_ctr;
    if (has_state) state_ctr = state;
    const auto leaf{shrincs::SelectStatefulLeaf(shape, depth, state_ctr)};
    if (!leaf) return 0;
    *index_out = leaf->first;
    *height_out = leaf->second;
    return 1;
}

//! The signature length that the indicator byte implies.
size_t shrincs_c_signature_size(uint8_t indicator)
{
    return shrincs::SignatureSizeForIndicator(indicator);
}

} // extern "C"

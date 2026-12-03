// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/shrincs.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <util/check.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <optional>
#include <vector>

namespace {

struct ValidSignature {
    std::vector<uint8_t> message;
    std::vector<uint8_t> ctx;
    std::array<uint8_t, shrincs::PUBKEY_SIZE> pubkey;
    std::vector<uint8_t> signature;
};

//! Valid signatures, made once: stateful at depths 1 and 4 of an unbalanced tree, and stateless.
const std::vector<ValidSignature>& ValidSignatures()
{
    static const std::vector<ValidSignature> sigs{[] {
        std::array<uint8_t, shrincs::SEED_SIZE> seed;
        seed.fill(0x42);
        const shrincs::KeyPair key{*Assert(shrincs::KeyGen(seed, shrincs::FXMSS_SHAPE_UNBALANCED, 4))};
        const std::vector<uint8_t> message(32, 0x6d);
        const std::vector<uint8_t> ctx{'b', 'i', 't', 'c', 'o', 'i', 'n', '-', 't', 'x'};
        std::vector<ValidSignature> out;
        for (const auto& state : std::vector<std::optional<uint64_t>>{0, 3, std::nullopt}) {
            out.push_back({message, ctx, key.pubkey, shrincs::Sign(message, ctx, key.seckey, state)});
            assert(shrincs::Verify(message, out.back().signature, ctx, key.pubkey));
        }
        return out;
    }()};
    return sigs;
}

void initialize_shrincs_mutate() { (void)ValidSignatures(); }

} // namespace

// Arbitrary input: Verify never crashes, and accepts only a 48-byte key, a context of at most
// 255 bytes and a signature of exactly the size its indicator byte implies.
FUZZ_TARGET(shrincs_verify)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    const auto message{fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(0, 64))};
    const auto ctx{fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(0, 256))};
    const auto pubkey{fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(47, 49))};
    std::vector<uint8_t> signature;
    if (fdp.ConsumeBool()) {
        // A correctly sized signature, so that verification runs to the end.
        const uint8_t indicator{fdp.ConsumeIntegral<uint8_t>()};
        const size_t size{shrincs::SignatureSizeForIndicator(indicator)};
        signature = fdp.ConsumeBytes<uint8_t>(size);
        signature.resize(size);
        signature[0] = indicator;
    } else {
        signature = fdp.ConsumeRemainingBytes<uint8_t>();
    }
    if (shrincs::Verify(message, signature, ctx, pubkey)) {
        assert(pubkey.size() == shrincs::PUBKEY_SIZE && ctx.size() <= shrincs::MAX_CTX_SIZE);
        assert(!signature.empty() && signature.size() == shrincs::SignatureSizeForIndicator(signature[0]));
    }
}

// Mutations of valid signatures: any change to the message, context, public key or signature
// makes verification fail, and without a change it passes. A counterexample would be a forgery
// or a malleable signature.
FUZZ_TARGET(shrincs_mutate, .init = initialize_shrincs_mutate)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    const std::vector<ValidSignature>& valid{ValidSignatures()};
    const ValidSignature& v{valid[fdp.ConsumeIntegralInRange<size_t>(0, valid.size() - 1)]};
    std::vector<uint8_t> message{v.message}, ctx{v.ctx}, signature{v.signature};
    std::vector<uint8_t> pubkey(v.pubkey.begin(), v.pubkey.end());
    LIMITED_WHILE(fdp.ConsumeBool(), 8) {
        std::vector<uint8_t>& target{*fdp.PickValueInArray({&message, &ctx, &pubkey, &signature})};
        switch (fdp.ConsumeIntegralInRange(0, 2)) {
        case 0:
            if (!target.empty()) target[fdp.ConsumeIntegralInRange<size_t>(0, target.size() - 1)] ^= fdp.ConsumeIntegral<uint8_t>();
            break;
        case 1:
            target.resize(fdp.ConsumeIntegralInRange<size_t>(0, target.size() + 2));
            break;
        case 2:
            target.insert(target.begin() + fdp.ConsumeIntegralInRange<size_t>(0, target.size()), fdp.ConsumeIntegral<uint8_t>());
            break;
        }
    }
    const bool unchanged{message == v.message && ctx == v.ctx && signature == v.signature &&
                         std::equal(pubkey.begin(), pubkey.end(), v.pubkey.begin(), v.pubkey.end())};
    assert(shrincs::Verify(message, signature, ctx, pubkey) == unchanged);
}

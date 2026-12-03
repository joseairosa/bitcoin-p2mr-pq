// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// A port of impl/shrincs.py (SHRINCS/shrincs-bip at ab78e53e). Each function names the
// reference function it ports. Python integers never overflow; every shift below that
// could reach 64 bits or more is guarded to give the same result.

#include <crypto/shrincs.h>

#include <crypto/common.h>
#include <crypto/hmac_sha256.h>
#include <crypto/sha256.h>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <utility>

namespace shrincs {
namespace {

// Parameters and derived constants (reference "Parameters" and "Derived constants").
constexpr unsigned WINTERNITZ_BITS{4};                 // WOTS_C_CHAIN_BITS == WOTS_TW_CHAIN_BITS
constexpr unsigned CHAIN_TOP{(1u << WINTERNITZ_BITS) - 1}; // 15, the last index of every hash chain
constexpr unsigned WOTS_C_CONSTANT_SUM{240};
constexpr unsigned WOTS_TW_CHAIN_COUNT1{32};
constexpr unsigned WOTS_TW_CHAIN_COUNT2{3};
constexpr unsigned WOTS_TW_CHECKSUM_MAX{480};
static_assert(WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2 == WOTS_TW_CHAIN_COUNT);
constexpr size_t WOTS_TW_CHAINS_SIZE{WOTS_TW_CHAIN_COUNT * HASH_SIZE};                       // 560
constexpr size_t WOTS_C_SIGNATURE_SIZE{2 + WOTS_C_CHAINS_SIZE};                               // 514
constexpr unsigned SPHX_LAYER_COUNT{5};
constexpr unsigned SPHX_XMSS_HEIGHT{9};
constexpr unsigned SPHX_FORS_HEIGHT{13};
constexpr unsigned SPHX_FORS_COUNT{10};
constexpr size_t SPHX_XMSS_SIGNATURE_SIZE{WOTS_TW_CHAINS_SIZE + HASH_SIZE * SPHX_XMSS_HEIGHT}; // 704
constexpr size_t HYPERTREE_SIGNATURE_SIZE{SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE};       // 3520
constexpr size_t FORS_DIGEST_SIZE{17};
constexpr size_t FORS_TREE_SIGNATURE_SIZE{HASH_SIZE * (SPHX_FORS_HEIGHT + 1)};                // 224
constexpr size_t FORS_SIGNATURE_SIZE{FORS_TREE_SIGNATURE_SIZE * SPHX_FORS_COUNT};              // 2240
constexpr unsigned SPHX_TREE_INDEX_BITS{SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1)};          // 36
constexpr size_t SPHX_DIGEST_TREE_INDEX_SIZE{5};
constexpr size_t SPHX_DIGEST_LEAF_INDEX_SIZE{2};
static_assert(HASH_SIZE + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE == SPHX_SIGNATURE_SIZE);
static_assert(FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE + SPHX_DIGEST_LEAF_INDEX_SIZE <= CSHA256::OUTPUT_SIZE);

// ADRS type flags.
constexpr uint8_t SL_WOTS_TW_HASH{0};
constexpr uint8_t SL_WOTS_TW_PK{1};
constexpr uint8_t SL_XMSS_TREE{2};
constexpr uint8_t SL_FORS_TREE{3};
constexpr uint8_t SL_FORS_ROOTS{4};
constexpr uint8_t SL_WOTS_TW_PRF{5};
constexpr uint8_t SL_FORS_PRF{6};
constexpr uint8_t SF_WOTS_C_HASH{16};
constexpr uint8_t SF_WOTS_C_PK{17};
constexpr uint8_t SF_FXMSS_TREE{18};
constexpr uint8_t SF_WOTS_C_PRF{21};
constexpr uint8_t SF_WOTS_C_GRIND{22};

using Hash = std::array<uint8_t, HASH_SIZE>;
using Adrs = std::array<uint8_t, 22>;
using Digest = std::array<uint8_t, CSHA256::OUTPUT_SIZE>;

/** Address.pack(): height (1) || index (8) || type (1) || word1 || word2 || word3 (4 each). */
Adrs PackAdrs(uint8_t height, uint64_t index, uint8_t type, uint32_t word1 = 0, uint32_t word2 = 0, uint32_t word3 = 0)
{
    Adrs a;
    a[0] = height;
    WriteBE64(a.data() + 1, index);
    a[9] = type;
    WriteBE32(a.data() + 10, word1);
    WriteBE32(a.data() + 14, word2);
    WriteBE32(a.data() + 18, word3);
    return a;
}

/** Sets word3 of a packed address (the hash index of a chain step). */
void SetWord3(Adrs& a, uint32_t word3) { WriteBE32(a.data() + 18, word3); }

Hash ToHash(std::span<const uint8_t> b)
{
    assert(b.size() >= HASH_SIZE);
    Hash h;
    std::copy_n(b.begin(), HASH_SIZE, h.begin());
    return h;
}

/** ceildiv(min(leaf_depth, FXMSS_INDEX_BITS), 8): the byte width of a stateful leaf index. */
size_t LeafIndexSize(unsigned leaf_depth) { return (std::min(leaf_depth, FXMSS_INDEX_BITS) + 7) / 8; }

/** x >> n with Python semantics for n >= 64. */
uint64_t Shr(uint64_t x, unsigned n) { return n >= 64 ? 0 : x >> n; }

/**
 * The tweakable hash functions T_sl, T_sf, T_k, F, H, H_grind and PRF. Each one is
 * sha256(pk_seed || zeros(48) || ADRS || M)[:16]. pk_seed || zeros(48) fills exactly one
 * SHA256 block, so its midstate is computed once and copied for every call.
 */
class TweakableHash
{
    CSHA256 m_seeded;

public:
    explicit TweakableHash(std::span<const uint8_t> pk_seed)
    {
        assert(pk_seed.size() == HASH_SIZE);
        uint8_t block[64]{};
        std::copy(pk_seed.begin(), pk_seed.end(), block);
        m_seeded.Write(block, sizeof(block));
    }

    Hash Th(const Adrs& adrs, const uint8_t* m, size_t m_len) const
    {
        CSHA256 h{m_seeded};
        h.Write(adrs.data(), adrs.size()).Write(m, m_len);
        Digest out;
        h.Finalize(out.data());
        return ToHash(out);
    }

    Hash F(const Adrs& adrs, const Hash& m) const { return Th(adrs, m.data(), m.size()); }

    Hash H(const Adrs& adrs, const Hash& left, const Hash& right) const
    {
        uint8_t m[2 * HASH_SIZE];
        std::copy(left.begin(), left.end(), m);
        std::copy(right.begin(), right.end(), m + HASH_SIZE);
        return Th(adrs, m, sizeof(m));
    }

    /** H_grind: only the leading 10 bytes of the address are hashed. */
    Hash Grind(const Adrs& adrs, const Digest& digest, uint16_t counter) const
    {
        uint8_t tail[10]{}; // zeros(8) || counter
        WriteBE16(tail + 8, counter);
        CSHA256 h{m_seeded};
        h.Write(adrs.data(), 10).Write(digest.data(), digest.size()).Write(tail, sizeof(tail));
        Digest out;
        h.Finalize(out.data());
        return ToHash(out);
    }

    /** PRF(pk_seed, sk_seed, ADRS) */
    Hash Prf(const Adrs& adrs, const Hash& sk_seed) const { return Th(adrs, sk_seed.data(), sk_seed.size()); }
};

/** base_2b(x, b, out_len): out_len groups of b bits, reading missing trailing bits as zero. */
template <size_t OUT_LEN>
std::array<uint32_t, OUT_LEN> Base2b(std::span<const uint8_t> x, unsigned b)
{
    std::array<uint32_t, OUT_LEN> out{};
    size_t j{0};
    unsigned bits{0};
    uint64_t total{0};
    for (size_t o = 0; o < OUT_LEN; ++o) {
        // Reads the same ceildiv(b - bits, 8) bytes as the reference's refill loop.
        while (bits < b) {
            total = (total << 8) | (j < x.size() ? x[j] : 0);
            ++j;
            bits += 8;
        }
        bits -= b;
        out[o] = static_cast<uint32_t>(total >> bits);
        total &= (uint64_t{1} << bits) - 1;
    }
    return out;
}

/** Writes 0x00 || len(ctx) || ctx || root || message: the reference's contextualized_msg
 *  (stateless, with root = sf_root) and bound_message (stateful, with root = sl_root). */
void WriteBoundMessage(CSHA256& h, std::span<const uint8_t> ctx, std::span<const uint8_t> root, std::span<const uint8_t> message)
{
    assert(ctx.size() <= MAX_CTX_SIZE && root.size() == HASH_SIZE);
    const uint8_t header[2]{0, static_cast<uint8_t>(ctx.size())};
    h.Write(header, sizeof(header)).Write(ctx.data(), ctx.size()).Write(root.data(), root.size()).Write(message.data(), message.size());
}

void WriteBoundMessage(CHMAC_SHA256& h, std::span<const uint8_t> ctx, std::span<const uint8_t> root, std::span<const uint8_t> message)
{
    assert(ctx.size() <= MAX_CTX_SIZE && root.size() == HASH_SIZE);
    const uint8_t header[2]{0, static_cast<uint8_t>(ctx.size())};
    h.Write(header, sizeof(header)).Write(ctx.data(), ctx.size()).Write(root.data(), root.size()).Write(message.data(), message.size());
}

/** H_msg_sl(R, pk_seed, sl_root, M) with M = contextualized_msg(ctx, sf_root || message). */
Digest HMsgSl(const Hash& r, std::span<const uint8_t> pk_seed, std::span<const uint8_t> sl_root,
              std::span<const uint8_t> ctx, std::span<const uint8_t> sf_root, std::span<const uint8_t> message)
{
    Digest inner, out;
    CSHA256 h1;
    h1.Write(r.data(), r.size()).Write(pk_seed.data(), pk_seed.size()).Write(sl_root.data(), sl_root.size());
    WriteBoundMessage(h1, ctx, sf_root, message);
    h1.Finalize(inner.data());
    static constexpr uint8_t ZEROS4[4]{};
    CSHA256().Write(r.data(), r.size()).Write(pk_seed.data(), pk_seed.size()).Write(inner.data(), inner.size()).Write(ZEROS4, sizeof(ZEROS4)).Finalize(out.data());
    return out;
}

/** leaf_height (1) || leaf_index (8), as H_msg_sf and PRF_msg_sf encode a leaf. */
std::array<uint8_t, 9> EncodeLeaf(uint8_t leaf_height, uint64_t leaf_index)
{
    std::array<uint8_t, 9> leaf;
    leaf[0] = leaf_height;
    WriteBE64(leaf.data() + 1, leaf_index);
    return leaf;
}

/** H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, M) with M = bound_message(ctx, sl_root || message). */
Digest HMsgSf(const Hash& r, std::span<const uint8_t> pk_seed, std::span<const uint8_t> sf_root, uint8_t leaf_height, uint64_t leaf_index,
              std::span<const uint8_t> ctx, std::span<const uint8_t> sl_root, std::span<const uint8_t> message)
{
    const auto leaf{EncodeLeaf(leaf_height, leaf_index)};
    Digest inner, out;
    CSHA256 h1;
    h1.Write(r.data(), r.size()).Write(pk_seed.data(), pk_seed.size()).Write(sf_root.data(), sf_root.size()).Write(leaf.data(), leaf.size());
    WriteBoundMessage(h1, ctx, sl_root, message);
    h1.Finalize(inner.data());
    CSHA256().Write(r.data(), r.size()).Write(pk_seed.data(), pk_seed.size()).Write(inner.data(), inner.size()).Write(leaf.data(), leaf.size()).Finalize(out.data());
    return out;
}

// ---------------------------------------------------------------------------------------
// Winternitz chains
// ---------------------------------------------------------------------------------------

/** wots_tw_chain_iter / wots_c_chain_iter: `adrs` carries everything but the hash index. */
Hash ChainIter(const TweakableHash& th, Hash node, unsigned start, unsigned stop, Adrs adrs)
{
    assert(start <= stop && stop <= CHAIN_TOP);
    for (unsigned j = start; j < stop; ++j) {
        SetWord3(adrs, j);
        node = th.F(adrs, node);
    }
    return node;
}

/** wots_tw_message_to_indexes */
std::array<uint32_t, WOTS_TW_CHAIN_COUNT> WotsTwIndexes(const Hash& message)
{
    const auto msg_indexes{Base2b<WOTS_TW_CHAIN_COUNT1>(message, WINTERNITZ_BITS)};
    uint32_t sum{0};
    for (const uint32_t v : msg_indexes) sum += v;
    const uint32_t checksum{WOTS_TW_CHECKSUM_MAX - sum};
    std::array<uint32_t, WOTS_TW_CHAIN_COUNT> out;
    std::copy(msg_indexes.begin(), msg_indexes.end(), out.begin());
    for (unsigned i = 0; i < WOTS_TW_CHAIN_COUNT2; ++i) {
        out[WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2 - 1 - i] = (checksum >> (WINTERNITZ_BITS * i)) & CHAIN_TOP;
    }
    return out;
}

/** wots_tw_pubkey_from_sig */
Hash WotsTwPubkeyFromSig(const TweakableHash& th, std::span<const uint8_t> sig, const Hash& message, uint8_t layer, uint64_t tree, uint32_t keypair)
{
    assert(sig.size() == WOTS_TW_CHAINS_SIZE);
    const auto indexes{WotsTwIndexes(message)};
    std::array<uint8_t, WOTS_TW_CHAINS_SIZE> tips;
    for (unsigned i = 0; i < WOTS_TW_CHAIN_COUNT; ++i) {
        const Hash tip{ChainIter(th, ToHash(sig.subspan(i * HASH_SIZE)), indexes[i], CHAIN_TOP, PackAdrs(layer, tree, SL_WOTS_TW_HASH, keypair, i))};
        std::copy(tip.begin(), tip.end(), tips.begin() + i * HASH_SIZE);
    }
    return th.Th(PackAdrs(layer, tree, SL_WOTS_TW_PK, keypair), tips.data(), tips.size());
}

/** wots_c_map_digest: the constant-sum index set, or nullopt for a bad counter. */
std::optional<std::array<uint32_t, WOTS_C_CHAIN_COUNT>> WotsCMapDigest(const TweakableHash& th, const Digest& digest, uint8_t node_height, uint64_t node_index, uint16_t counter)
{
    const Hash hashed{th.Grind(PackAdrs(node_height, node_index, SF_WOTS_C_GRIND), digest, counter)};
    const auto indexes{Base2b<WOTS_C_CHAIN_COUNT>(hashed, WINTERNITZ_BITS)};
    uint32_t sum{0};
    for (const uint32_t v : indexes) sum += v;
    if (sum != WOTS_C_CONSTANT_SUM) return std::nullopt;
    return indexes;
}

/** wots_c_pubkey_from_sig */
std::optional<Hash> WotsCPubkeyFromSig(const TweakableHash& th, std::span<const uint8_t> sig, const Digest& digest, uint8_t node_height, uint64_t node_index)
{
    assert(sig.size() == WOTS_C_SIGNATURE_SIZE);
    const auto indexes{WotsCMapDigest(th, digest, node_height, node_index, ReadBE16(sig.data()))};
    if (!indexes) return std::nullopt;
    std::array<uint8_t, WOTS_C_CHAINS_SIZE> tips;
    for (unsigned i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
        const Hash tip{ChainIter(th, ToHash(sig.subspan(2 + i * HASH_SIZE)), (*indexes)[i], CHAIN_TOP, PackAdrs(node_height, node_index, SF_WOTS_C_HASH, 0, i))};
        std::copy(tip.begin(), tip.end(), tips.begin() + i * HASH_SIZE);
    }
    return th.Th(PackAdrs(node_height, node_index, SF_WOTS_C_PK), tips.data(), tips.size());
}

// ---------------------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------------------

/** xmss_pubkey_from_sig */
Hash XmssPubkeyFromSig(const TweakableHash& th, uint32_t keypair, std::span<const uint8_t> sig, const Hash& message, uint8_t layer, uint64_t tree)
{
    assert(sig.size() == SPHX_XMSS_SIGNATURE_SIZE && keypair < (1u << SPHX_XMSS_HEIGHT));
    Hash node{WotsTwPubkeyFromSig(th, sig.first(WOTS_TW_CHAINS_SIZE), message, layer, tree, keypair)};
    for (unsigned k = 0; k < SPHX_XMSS_HEIGHT; ++k) {
        const Adrs parent{PackAdrs(layer, tree, SL_XMSS_TREE, 0, k + 1, keypair >> (k + 1))};
        const Hash sibling{ToHash(sig.subspan(WOTS_TW_CHAINS_SIZE + k * HASH_SIZE))};
        node = ((keypair >> k) & 1) ? th.H(parent, sibling, node) : th.H(parent, node, sibling);
    }
    return node;
}

/** hypertree_verify */
bool HypertreeVerify(const TweakableHash& th, Hash message, std::span<const uint8_t> sig, uint64_t tree, uint32_t leaf, std::span<const uint8_t> sl_root)
{
    assert(sig.size() == HYPERTREE_SIGNATURE_SIZE);
    for (unsigned j = 0; j < SPHX_LAYER_COUNT; ++j) {
        message = XmssPubkeyFromSig(th, leaf, sig.subspan(j * SPHX_XMSS_SIGNATURE_SIZE, SPHX_XMSS_SIGNATURE_SIZE), message, j, tree);
        leaf = static_cast<uint32_t>(tree & ((uint64_t{1} << SPHX_XMSS_HEIGHT) - 1));
        tree >>= SPHX_XMSS_HEIGHT;
    }
    return std::equal(message.begin(), message.end(), sl_root.begin(), sl_root.end());
}

/** fors_pubkey_from_sig */
Hash ForsPubkeyFromSig(const TweakableHash& th, std::span<const uint8_t> sig, std::span<const uint8_t> digest, uint8_t layer, uint64_t tree, uint32_t keypair)
{
    assert(sig.size() == FORS_SIGNATURE_SIZE && digest.size() == FORS_DIGEST_SIZE);
    const auto index_set{Base2b<SPHX_FORS_COUNT>(digest, SPHX_FORS_HEIGHT)};
    std::array<uint8_t, SPHX_FORS_COUNT * HASH_SIZE> roots;
    for (unsigned i = 0; i < SPHX_FORS_COUNT; ++i) {
        const size_t offset{i * FORS_TREE_SIGNATURE_SIZE};
        const uint32_t tree_index{i * (1u << SPHX_FORS_HEIGHT) + index_set[i]};
        Hash node{th.F(PackAdrs(layer, tree, SL_FORS_TREE, keypair, 0, tree_index), ToHash(sig.subspan(offset)))};
        for (unsigned j = 0; j < SPHX_FORS_HEIGHT; ++j) {
            const Adrs parent{PackAdrs(layer, tree, SL_FORS_TREE, keypair, j + 1, tree_index >> (j + 1))};
            const Hash sibling{ToHash(sig.subspan(offset + HASH_SIZE * (j + 1)))};
            node = ((tree_index >> j) & 1) ? th.H(parent, sibling, node) : th.H(parent, node, sibling);
        }
        std::copy(node.begin(), node.end(), roots.begin() + i * HASH_SIZE);
    }
    return th.Th(PackAdrs(layer, tree, SL_FORS_ROOTS, keypair), roots.data(), roots.size());
}

/** slh_dsa_digest_message: (FORS digest, bottom-layer tree index, FORS keypair index). */
struct SlhDigest {
    std::array<uint8_t, FORS_DIGEST_SIZE> fors_digest;
    uint64_t tree_index;
    uint32_t leaf_index;
};

SlhDigest SlhDsaDigestMessage(const Digest& digest)
{
    SlhDigest d;
    std::copy_n(digest.begin(), FORS_DIGEST_SIZE, d.fors_digest.begin());
    uint64_t tree{0};
    for (size_t i = 0; i < SPHX_DIGEST_TREE_INDEX_SIZE; ++i) tree = (tree << 8) | digest[FORS_DIGEST_SIZE + i];
    d.tree_index = tree & ((uint64_t{1} << SPHX_TREE_INDEX_BITS) - 1);
    const uint32_t leaf{ReadBE16(digest.data() + FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE)};
    d.leaf_index = leaf & ((1u << SPHX_XMSS_HEIGHT) - 1);
    return d;
}

/** slh_dsa_verify(sf_root || message, sphx_sig, ctx, pk_seed, sl_root) */
bool SlhDsaVerify(const TweakableHash& th, std::span<const uint8_t> sf_root, std::span<const uint8_t> message, std::span<const uint8_t> sphx_sig,
                  std::span<const uint8_t> ctx, std::span<const uint8_t> pk_seed, std::span<const uint8_t> sl_root)
{
    if (sphx_sig.size() != SPHX_SIGNATURE_SIZE) return false;
    const Hash r{ToHash(sphx_sig)};
    const SlhDigest d{SlhDsaDigestMessage(HMsgSl(r, pk_seed, sl_root, ctx, sf_root, message))};
    const Hash fors_pubkey{ForsPubkeyFromSig(th, sphx_sig.subspan(HASH_SIZE, FORS_SIGNATURE_SIZE), d.fors_digest, 0, d.tree_index, d.leaf_index)};
    return HypertreeVerify(th, fors_pubkey, sphx_sig.subspan(HASH_SIZE + FORS_SIGNATURE_SIZE), d.tree_index, d.leaf_index, sl_root);
}

/** fxmss_pubkey_from_sig */
std::optional<Hash> FxmssPubkeyFromSig(const TweakableHash& th, uint64_t leaf_index, uint8_t leaf_height, std::span<const uint8_t> sig, const Digest& digest)
{
    const unsigned leaf_depth{unsigned{FXMSS_HEIGHT} - leaf_height};
    assert(sig.size() == WOTS_C_SIGNATURE_SIZE + leaf_depth * HASH_SIZE);
    assert(leaf_depth >= FXMSS_INDEX_BITS || (leaf_index >> leaf_depth) == 0);
    std::optional<Hash> node{WotsCPubkeyFromSig(th, sig.first(WOTS_C_SIGNATURE_SIZE), digest, leaf_height, leaf_index)};
    if (!node) return std::nullopt;
    for (unsigned level = 0; level < leaf_depth; ++level) {
        const uint64_t ancestor_index{Shr(leaf_index, level)};
        // leaf_height + level + 1 <= leaf_height + leaf_depth == FXMSS_HEIGHT, so it fits a byte.
        const Adrs parent{PackAdrs(static_cast<uint8_t>(leaf_height + level + 1), ancestor_index >> 1, SF_FXMSS_TREE)};
        const Hash sibling{ToHash(sig.subspan(WOTS_C_SIGNATURE_SIZE + level * HASH_SIZE))};
        node = (ancestor_index % 2 == 0) ? th.H(parent, *node, sibling) : th.H(parent, sibling, *node);
    }
    return node;
}

// ---------------------------------------------------------------------------------------
// Signing (tests, benchmarks and the demo only)
// ---------------------------------------------------------------------------------------

/** wots_tw_pubkey_gen */
Hash WotsTwPubkeyGen(const TweakableHash& th, const Hash& sk_seed, uint8_t layer, uint64_t tree, uint32_t keypair)
{
    std::array<uint8_t, WOTS_TW_CHAINS_SIZE> tips;
    for (unsigned i = 0; i < WOTS_TW_CHAIN_COUNT; ++i) {
        const Hash sk{th.Prf(PackAdrs(layer, tree, SL_WOTS_TW_PRF, keypair, i), sk_seed)};
        const Hash tip{ChainIter(th, sk, 0, CHAIN_TOP, PackAdrs(layer, tree, SL_WOTS_TW_HASH, keypair, i))};
        std::copy(tip.begin(), tip.end(), tips.begin() + i * HASH_SIZE);
    }
    return th.Th(PackAdrs(layer, tree, SL_WOTS_TW_PK, keypair), tips.data(), tips.size());
}

/** wots_tw_sign */
void WotsTwSign(const TweakableHash& th, const Hash& message, const Hash& sk_seed, uint8_t layer, uint64_t tree, uint32_t keypair, std::vector<uint8_t>& out)
{
    const auto indexes{WotsTwIndexes(message)};
    for (unsigned i = 0; i < WOTS_TW_CHAIN_COUNT; ++i) {
        const Hash sk{th.Prf(PackAdrs(layer, tree, SL_WOTS_TW_PRF, keypair, i), sk_seed)};
        const Hash node{ChainIter(th, sk, 0, indexes[i], PackAdrs(layer, tree, SL_WOTS_TW_HASH, keypair, i))};
        out.insert(out.end(), node.begin(), node.end());
    }
}

/** xmss_node */
Hash XmssNode(const TweakableHash& th, const Hash& sk_seed, uint32_t node_index, uint32_t node_height, uint8_t layer, uint64_t tree)
{
    if (node_height == 0) return WotsTwPubkeyGen(th, sk_seed, layer, tree, node_index);
    const Hash left{XmssNode(th, sk_seed, node_index << 1, node_height - 1, layer, tree)};
    const Hash right{XmssNode(th, sk_seed, (node_index << 1) + 1, node_height - 1, layer, tree)};
    return th.H(PackAdrs(layer, tree, SL_XMSS_TREE, 0, node_height, node_index), left, right);
}

/** xmss_sign */
void XmssSign(const TweakableHash& th, const Hash& message, const Hash& sk_seed, uint32_t keypair, uint8_t layer, uint64_t tree, std::vector<uint8_t>& out)
{
    WotsTwSign(th, message, sk_seed, layer, tree, keypair, out);
    for (unsigned j = 0; j < SPHX_XMSS_HEIGHT; ++j) {
        const Hash node{XmssNode(th, sk_seed, (keypair >> j) ^ 1, j, layer, tree)};
        out.insert(out.end(), node.begin(), node.end());
    }
}

/** hypertree_sign */
void HypertreeSign(const TweakableHash& th, Hash message, const Hash& sk_seed, uint64_t tree, uint32_t leaf, std::vector<uint8_t>& out)
{
    for (unsigned j = 0; j < SPHX_LAYER_COUNT; ++j) {
        const size_t start{out.size()};
        XmssSign(th, message, sk_seed, leaf, j, tree, out);
        message = XmssPubkeyFromSig(th, leaf, std::span{out}.subspan(start, SPHX_XMSS_SIGNATURE_SIZE), message, j, tree);
        leaf = static_cast<uint32_t>(tree & ((uint64_t{1} << SPHX_XMSS_HEIGHT) - 1));
        tree >>= SPHX_XMSS_HEIGHT;
    }
}

/** fors_sk_gen */
Hash ForsSkGen(const TweakableHash& th, const Hash& sk_seed, uint8_t layer, uint64_t tree, uint32_t keypair, uint32_t node_index)
{
    return th.Prf(PackAdrs(layer, tree, SL_FORS_PRF, keypair, 0, node_index), sk_seed);
}

/** fors_node */
Hash ForsNode(const TweakableHash& th, const Hash& sk_seed, uint32_t node_index, uint32_t node_height, uint8_t layer, uint64_t tree, uint32_t keypair)
{
    if (node_height == 0) {
        return th.F(PackAdrs(layer, tree, SL_FORS_TREE, keypair, 0, node_index), ForsSkGen(th, sk_seed, layer, tree, keypair, node_index));
    }
    const Hash left{ForsNode(th, sk_seed, node_index << 1, node_height - 1, layer, tree, keypair)};
    const Hash right{ForsNode(th, sk_seed, (node_index << 1) + 1, node_height - 1, layer, tree, keypair)};
    return th.H(PackAdrs(layer, tree, SL_FORS_TREE, keypair, node_height, node_index), left, right);
}

/** fors_sign */
void ForsSign(const TweakableHash& th, std::span<const uint8_t> digest, const Hash& sk_seed, uint8_t layer, uint64_t tree, uint32_t keypair, std::vector<uint8_t>& out)
{
    const auto index_set{Base2b<SPHX_FORS_COUNT>(digest, SPHX_FORS_HEIGHT)};
    for (unsigned i = 0; i < SPHX_FORS_COUNT; ++i) {
        const uint32_t tree_index{i * (1u << SPHX_FORS_HEIGHT) + index_set[i]};
        const Hash sk{ForsSkGen(th, sk_seed, layer, tree, keypair, tree_index)};
        out.insert(out.end(), sk.begin(), sk.end());
        for (unsigned j = 0; j < SPHX_FORS_HEIGHT; ++j) {
            const Hash node{ForsNode(th, sk_seed, (tree_index >> j) ^ 1, j, layer, tree, keypair)};
            out.insert(out.end(), node.begin(), node.end());
        }
    }
}

/** slh_dsa_sign(sf_root || message, ctx, ...), appended to out. */
void SlhDsaSign(const TweakableHash& th, std::span<const uint8_t> sf_root, std::span<const uint8_t> message, std::span<const uint8_t> ctx,
                const Hash& sk_seed, std::span<const uint8_t> sk_prf, std::span<const uint8_t> pk_seed, std::span<const uint8_t> sl_root,
                const std::optional<std::array<uint8_t, HASH_SIZE>>& opt_rand, std::vector<uint8_t>& out)
{
    // PRF_msg_sl(sk_prf, opt_rand, M) = hmac_sha256(key = sk_prf, opt_rand || M)[:16]; opt_rand defaults to pk_seed.
    CHMAC_SHA256 prf{sk_prf.data(), sk_prf.size()};
    if (opt_rand) {
        prf.Write(opt_rand->data(), opt_rand->size());
    } else {
        prf.Write(pk_seed.data(), pk_seed.size());
    }
    WriteBoundMessage(prf, ctx, sf_root, message);
    Digest prf_out;
    prf.Finalize(prf_out.data());
    const Hash r{ToHash(prf_out)};

    const SlhDigest d{SlhDsaDigestMessage(HMsgSl(r, pk_seed, sl_root, ctx, sf_root, message))};
    out.insert(out.end(), r.begin(), r.end());
    const size_t fors_start{out.size()};
    ForsSign(th, d.fors_digest, sk_seed, 0, d.tree_index, d.leaf_index, out);
    const Hash fors_pubkey{ForsPubkeyFromSig(th, std::span{out}.subspan(fors_start, FORS_SIGNATURE_SIZE), d.fors_digest, 0, d.tree_index, d.leaf_index)};
    HypertreeSign(th, fors_pubkey, sk_seed, d.tree_index, d.leaf_index, out);
}

/** wots_c_pubkey_gen */
Hash WotsCPubkeyGen(const TweakableHash& th, const Hash& sk_seed, uint8_t node_height, uint64_t node_index, bool balanced, uint8_t depth)
{
    const uint32_t prf_word1{(uint32_t{balanced} << 24) + (uint32_t{depth} << 16)};
    std::array<uint8_t, WOTS_C_CHAINS_SIZE> tips;
    for (unsigned i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
        const Hash sk{th.Prf(PackAdrs(node_height, node_index, SF_WOTS_C_PRF, prf_word1, i), sk_seed)};
        const Hash tip{ChainIter(th, sk, 0, CHAIN_TOP, PackAdrs(node_height, node_index, SF_WOTS_C_HASH, 0, i))};
        std::copy(tip.begin(), tip.end(), tips.begin() + i * HASH_SIZE);
    }
    return th.Th(PackAdrs(node_height, node_index, SF_WOTS_C_PK), tips.data(), tips.size());
}

/** wots_c_sign (with wots_c_grind_to_constant_sum); false if no counter works. */
bool WotsCSign(const TweakableHash& th, const Digest& digest, const Hash& sk_seed, uint8_t node_height, uint64_t node_index, bool balanced, uint8_t depth, std::vector<uint8_t>& out)
{
    std::optional<std::array<uint32_t, WOTS_C_CHAIN_COUNT>> indexes;
    uint32_t counter{0};
    for (; counter < (1u << 16); ++counter) {
        indexes = WotsCMapDigest(th, digest, node_height, node_index, static_cast<uint16_t>(counter));
        if (indexes) break;
    }
    if (!indexes) return false; // practically impossible
    uint8_t counter_be[2];
    WriteBE16(counter_be, static_cast<uint16_t>(counter));
    out.insert(out.end(), counter_be, counter_be + 2);
    const uint32_t prf_word1{(uint32_t{balanced} << 24) + (uint32_t{depth} << 16)};
    for (unsigned i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
        const Hash sk{th.Prf(PackAdrs(node_height, node_index, SF_WOTS_C_PRF, prf_word1, i), sk_seed)};
        const Hash node{ChainIter(th, sk, 0, (*indexes)[i], PackAdrs(node_height, node_index, SF_WOTS_C_HASH, 0, i))};
        out.insert(out.end(), node.begin(), node.end());
    }
    return true;
}

/** fxmss_node */
Hash FxmssNode(const TweakableHash& th, const Hash& sk_seed, uint64_t node_index, uint8_t node_height, bool balanced, uint8_t depth)
{
    const unsigned node_depth{unsigned{FXMSS_HEIGHT} - node_height};
    // Leaves are at the bottom layer, or right children on the unbalanced spine.
    if (node_depth == depth || (!balanced && node_index == 1)) {
        return WotsCPubkeyGen(th, sk_seed, node_height, node_index, balanced, depth);
    }
    assert(node_height > 0 && node_index < (uint64_t{1} << 63));
    const Hash left{FxmssNode(th, sk_seed, node_index << 1, node_height - 1, balanced, depth)};
    const Hash right{FxmssNode(th, sk_seed, (node_index << 1) + 1, node_height - 1, balanced, depth)};
    return th.H(PackAdrs(node_height, node_index, SF_FXMSS_TREE), left, right);
}

/** Checks an FXMSS structure the way shrincs_keygen and shrincs_sign do, plus the
 *  signer's own limit on balanced depth. */
bool SignerAcceptsStructure(uint8_t shape, uint8_t depth)
{
    if (shape != FXMSS_SHAPE_UNBALANCED && shape != FXMSS_SHAPE_BALANCED) return false;
    if (shape == FXMSS_SHAPE_BALANCED && depth > std::min(BXMSS_MAX_DEPTH, SIGNER_MAX_BALANCED_DEPTH)) return false;
    return true;
}

} // namespace

size_t SignatureSizeForIndicator(uint8_t indicator)
{
    if (indicator == STATELESS_INDICATOR) return SL_SIGNATURE_SIZE;
    const unsigned leaf_depth{unsigned{FXMSS_HEIGHT} - indicator}; // 1..255
    return 1 + HASH_SIZE + LeafIndexSize(leaf_depth) + WOTS_C_SIGNATURE_SIZE + HASH_SIZE * leaf_depth;
}

bool Verify(std::span<const uint8_t> message, std::span<const uint8_t> signature, std::span<const uint8_t> ctx, std::span<const uint8_t> pubkey)
{
    if (pubkey.size() != PUBKEY_SIZE || ctx.size() > MAX_CTX_SIZE || signature.empty()) return false;
    const uint8_t indicator{signature[0]};
    // Checking the exact length first is equivalent to the reference's checks: its
    // stateful size bounds and FXMSS length check accept exactly this length, and its
    // stateless path accepts exactly 1 + SPHX_SIGNATURE_SIZE bytes.
    if (signature.size() != SignatureSizeForIndicator(indicator)) return false;

    const auto pk_seed{pubkey.subspan(0, HASH_SIZE)};
    const auto sl_root{pubkey.subspan(HASH_SIZE, HASH_SIZE)};
    const auto sf_root{pubkey.subspan(2 * HASH_SIZE, HASH_SIZE)};
    const TweakableHash th{pk_seed};

    if (indicator == STATELESS_INDICATOR) {
        // Stateless signatures are bound to the stateful keypair.
        return SlhDsaVerify(th, sf_root, message, signature.subspan(1), ctx, pk_seed, sl_root);
    }

    const uint8_t leaf_height{indicator};
    const unsigned leaf_depth{unsigned{FXMSS_HEIGHT} - leaf_height};
    const size_t index_size{LeafIndexSize(leaf_depth)};
    uint64_t leaf_index{0};
    for (size_t i = 0; i < index_size; ++i) leaf_index = (leaf_index << 8) | signature[1 + HASH_SIZE + i];
    // At the index width or deeper every encoded index fits.
    if (leaf_depth < FXMSS_INDEX_BITS && (leaf_index >> leaf_depth) != 0) return false;

    const Hash r{ToHash(signature.subspan(1))};
    // Stateful signatures are bound to the stateless keypair and the context.
    const Digest digest{HMsgSf(r, pk_seed, sf_root, leaf_height, leaf_index, ctx, sl_root, message)};
    const std::optional<Hash> root{FxmssPubkeyFromSig(th, leaf_index, leaf_height, signature.subspan(1 + HASH_SIZE + index_size), digest)};
    return root && std::equal(root->begin(), root->end(), sf_root.begin(), sf_root.end());
}

std::optional<KeyPair> KeyGen(std::span<const uint8_t, SEED_SIZE> seed, uint8_t shape, uint8_t depth)
{
    if (!SignerAcceptsStructure(shape, depth)) return std::nullopt;
    const Hash sk_seed{ToHash(seed.subspan(0, HASH_SIZE))};
    const auto sk_prf{seed.subspan(HASH_SIZE, HASH_SIZE)};
    const auto pk_seed{seed.subspan(2 * HASH_SIZE, HASH_SIZE)};
    const TweakableHash th{pk_seed};
    const Hash sl_root{XmssNode(th, sk_seed, 0, SPHX_XMSS_HEIGHT, SPHX_LAYER_COUNT - 1, 0)};
    const Hash sf_root{FxmssNode(th, sk_seed, 0, FXMSS_HEIGHT, shape == FXMSS_SHAPE_BALANCED, depth)};

    KeyPair kp;
    auto sk{kp.seckey.begin()};
    sk = std::copy(sk_seed.begin(), sk_seed.end(), sk);
    sk = std::copy(sk_prf.begin(), sk_prf.end(), sk);
    sk = std::copy(pk_seed.begin(), pk_seed.end(), sk);
    sk = std::copy(sl_root.begin(), sl_root.end(), sk);
    *sk++ = shape;
    *sk++ = depth;
    sk = std::copy(sf_root.begin(), sf_root.end(), sk);
    assert(sk == kp.seckey.end());
    kp.pubkey = PubKeyFromSecKey(kp.seckey);
    return kp;
}

std::array<uint8_t, PUBKEY_SIZE> PubKeyFromSecKey(std::span<const uint8_t, SECKEY_SIZE> seckey)
{
    std::array<uint8_t, PUBKEY_SIZE> pk;
    std::copy_n(seckey.begin() + 32, 32, pk.begin());     // pk_seed || sl_root
    std::copy_n(seckey.begin() + 66, 16, pk.begin() + 32); // sf_root
    return pk;
}

std::optional<std::pair<uint64_t, uint8_t>> SelectStatefulLeaf(uint8_t shape, uint8_t depth, std::optional<uint64_t> state_ctr)
{
    if (!state_ctr || depth == 0) return std::nullopt; // a depth-zero tree has no usable leaf
    const uint8_t bottom_height{static_cast<uint8_t>(FXMSS_HEIGHT - depth)};
    if (shape == FXMSS_SHAPE_UNBALANCED) {
        if (*state_ctr == depth) return std::pair<uint64_t, uint8_t>{0, bottom_height};
        if (*state_ctr < depth) return std::pair<uint64_t, uint8_t>{1, static_cast<uint8_t>(FXMSS_HEIGHT - 1 - *state_ctr)};
    } else if (shape == FXMSS_SHAPE_BALANCED && depth <= BXMSS_MAX_DEPTH) {
        if (depth >= FXMSS_INDEX_BITS || (*state_ctr >> depth) == 0) return std::pair<uint64_t, uint8_t>{*state_ctr, bottom_height};
    }
    return std::nullopt;
}

std::vector<uint8_t> Sign(std::span<const uint8_t> message, std::span<const uint8_t> ctx, std::span<const uint8_t, SECKEY_SIZE> seckey,
                          std::optional<uint64_t> state_ctr, std::optional<std::array<uint8_t, HASH_SIZE>> opt_rand)
{
    if (ctx.size() > MAX_CTX_SIZE) return {};
    const Hash sk_seed{ToHash(seckey.subspan(0, 16))};
    const auto sk_prf{seckey.subspan(16, 16)};
    const auto pk_seed{seckey.subspan(32, 16)};
    const auto sl_root{seckey.subspan(48, 16)};
    const uint8_t shape{seckey[64]};
    const uint8_t depth{seckey[65]};
    const auto sf_root{seckey.subspan(66, 16)};
    if (!SignerAcceptsStructure(shape, depth)) return {};
    const bool balanced{shape == FXMSS_SHAPE_BALANCED};
    const TweakableHash th{pk_seed};

    std::vector<uint8_t> sig;
    const auto leaf{SelectStatefulLeaf(shape, depth, state_ctr)};
    if (!leaf) {
        sig.reserve(SL_SIGNATURE_SIZE);
        sig.push_back(STATELESS_INDICATOR);
        SlhDsaSign(th, sf_root, message, ctx, sk_seed, sk_prf, pk_seed, sl_root, opt_rand, sig);
        assert(sig.size() == SL_SIGNATURE_SIZE);
        return sig;
    }

    const auto [leaf_index, leaf_height] = *leaf;
    const unsigned leaf_depth{unsigned{FXMSS_HEIGHT} - leaf_height};
    // PRF_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, M) = hmac_sha256(key = sk_prf || 0xff * 48, pk_seed || leaf || M)[:16]
    uint8_t prf_key[64];
    std::copy(sk_prf.begin(), sk_prf.end(), prf_key);
    std::fill(prf_key + 16, prf_key + 64, 0xff);
    const auto leaf_bytes{EncodeLeaf(leaf_height, leaf_index)};
    CHMAC_SHA256 prf{prf_key, sizeof(prf_key)};
    prf.Write(pk_seed.data(), pk_seed.size()).Write(leaf_bytes.data(), leaf_bytes.size());
    WriteBoundMessage(prf, ctx, sl_root, message);
    Digest prf_out;
    prf.Finalize(prf_out.data());
    const Hash r{ToHash(prf_out)};

    const Digest digest{HMsgSf(r, pk_seed, sf_root, leaf_height, leaf_index, ctx, sl_root, message)};
    sig.reserve(SignatureSizeForIndicator(leaf_height));
    sig.push_back(leaf_height);
    sig.insert(sig.end(), r.begin(), r.end());
    const size_t index_size{LeafIndexSize(leaf_depth)};
    for (size_t i = 0; i < index_size; ++i) sig.push_back(static_cast<uint8_t>(leaf_index >> (8 * (index_size - 1 - i))));
    // fxmss_sign: a WOTS+C signature, then the authentication path.
    if (!WotsCSign(th, digest, sk_seed, leaf_height, leaf_index, balanced, depth, sig)) return {};
    for (unsigned level = 0; level < leaf_depth; ++level) {
        const Hash node{FxmssNode(th, sk_seed, Shr(leaf_index, level) ^ 1, static_cast<uint8_t>(leaf_height + level), balanced, depth)};
        sig.insert(sig.end(), node.begin(), node.end());
    }
    assert(sig.size() == SignatureSizeForIndicator(leaf_height));
    return sig;
}

} // namespace shrincs

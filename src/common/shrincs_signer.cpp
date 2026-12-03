// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/shrincs_signer.h>

#include <crypto/common.h>
#include <crypto/sha256.h>
#include <random.h>
#include <span.h>
#include <support/cleanse.h>
#include <sync.h>
#include <tinyformat.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/result.h>
#include <util/translation.h>

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <limits>
#include <set>
#include <string_view>
#include <system_error>
#include <utility>

#ifndef WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

namespace shrincs {
namespace {

// The state file: magic (8 bytes), version (1), key fingerprint (32), next counter value
// (8, little endian), flags (1), and the SHA256 of all of that (32).
constexpr std::array<uint8_t, 8> MAGIC{'S', 'H', 'R', 'S', 'T', 'A', 'T', 'E'};
constexpr uint8_t VERSION{1};
constexpr size_t FINGERPRINT_POS{9};
constexpr size_t NEXT_POS{41};
constexpr size_t FLAGS_POS{49};
constexpr size_t CHECKSUM_POS{50};
constexpr size_t STATE_FILE_SIZE{82};
constexpr uint8_t FLAG_EXHAUSTED{1};
constexpr uint8_t FLAG_RETIRED{2};

constexpr std::string_view REASON_NO_FILE{"no state file"};
constexpr std::string_view REASON_UNREADABLE{"the state file cannot be read"};
constexpr std::string_view REASON_CORRUPT{"the state file is corrupt"};
constexpr std::string_view REASON_FOREIGN{"the state file belongs to another key"};
constexpr std::string_view REASON_USED_UP{"the key's stateful leaves are used up"};
constexpr std::string_view REASON_RETIRED{"the key is retired"};
constexpr std::string_view REASON_UNWRITABLE{"the state file cannot be written"};

//! The state files that signers in this process hold. The file lock does not cover this
//! process: POSIX record locks belong to the process, not to the file descriptor.
GlobalMutex g_signers_mutex;
std::set<fs::path> g_signers GUARDED_BY(g_signers_mutex);

//! Waits until a rename in the directory is on disk. False if that fails.
bool SyncDirectory(const fs::path& dir)
{
#ifdef WIN32
    (void)dir;
    return true; // Windows has no directory sync. RenameOver uses MoveFileExW.
#else
    const int fd{open(dir.c_str(), O_RDONLY)};
    if (fd == -1) return false;
    const bool ok{fsync(fd) == 0};
    close(fd);
    return ok;
#endif
}

} // namespace

StatefulSigner::StatefulSigner(fs::path state_file, std::span<const uint8_t, SECKEY_SIZE> seckey, std::unique_ptr<fsbridge::FileLock> lock)
    : m_state_file{state_file}, m_lock_key{std::move(state_file)}, m_seckey(seckey.begin(), seckey.end()), m_lock{std::move(lock)}
{
}

StatefulSigner::~StatefulSigner()
{
    m_lock.reset();
    LOCK(g_signers_mutex);
    g_signers.erase(m_lock_key);
}

util::Result<std::unique_ptr<StatefulSigner>> StatefulSigner::Lock(const fs::path& state_file, std::span<const uint8_t, SECKEY_SIZE> seckey)
{
    const uint8_t shape{seckey[64]};
    const uint8_t depth{seckey[65]};
    if (shape != FXMSS_SHAPE_UNBALANCED && !(shape == FXMSS_SHAPE_BALANCED && depth <= SIGNER_MAX_BALANCED_DEPTH)) {
        return util::Error{Untranslated("The secret key's tree structure is not supported.")};
    }
    // One name per file, so that two names for one file cannot give two signers.
    fs::path path{fs::absolute(state_file)};
    std::error_code ec;
    const fs::path canonical{fs::weakly_canonical(path, ec)};
    if (!ec) path = canonical;
    path = path.lexically_normal();
    {
        LOCK(g_signers_mutex);
        if (!g_signers.insert(path).second) {
            return util::Error{Untranslated(strprintf("Another signer in this process holds %s.", fs::PathToString(path)))};
        }
    }
    const fs::path lock_file{path + ".lock"};
    if (FILE* file{fsbridge::fopen(lock_file, "a")}) std::fclose(file);
    auto lock{std::make_unique<fsbridge::FileLock>(lock_file)};
    if (!lock->TryLock()) {
        LOCK(g_signers_mutex);
        g_signers.erase(path);
        return util::Error{Untranslated(strprintf("Cannot lock %s, another process may hold it: %s", fs::PathToString(lock_file), lock->GetReason()))};
    }
    return std::unique_ptr<StatefulSigner>{new StatefulSigner(path, seckey, std::move(lock))};
}

util::Result<StatefulSigner::NewKey> StatefulSigner::Generate(const fs::path& state_file, uint8_t shape, uint8_t depth)
{
    // GetStrongRandBytes() gives at most 32 bytes per call (it asserts that), and the seed is longer.
    std::array<uint8_t, SEED_SIZE> seed;
    for (size_t pos{0}; pos < seed.size(); pos += 32) {
        GetStrongRandBytes(std::span{seed}.subspan(pos, std::min<size_t>(32, seed.size() - pos)));
    }
    const std::optional<KeyPair> key{KeyGen(seed, shape, depth)};
    memory_cleanse(seed.data(), seed.size());
    if (!key) return util::Error{Untranslated(strprintf("No SHRINCS key has tree shape %d and depth %d.", shape, depth))};
    auto signer{Lock(state_file, key->seckey)};
    if (!signer) return util::Error{util::ErrorString(signer)};
    StatefulSigner& s{**signer};
    bool exists{true};
    try {
        exists = fs::exists(s.m_state_file);
    } catch (const fs::filesystem_error&) {
    }
    if (exists) return util::Error{Untranslated(strprintf("%s exists already or cannot be checked.", fs::PathToString(s.m_state_file)))};
    {
        LOCK(s.m_mutex);
        s.m_state = State{};
        s.m_state.exhausted = !SelectStatefulLeaf(shape, depth, 0).has_value();
        // A save can fail after its rename, when the folder sync fails. Then a counter 0 file stays for a key
        // that this call never returns, and a later Generate() at that name refuses.
        if (!s.Save(s.m_state)) return util::Error{Untranslated(strprintf("Cannot write %s. A file may be left at that name for a key that was never returned: delete it before you try again.", fs::PathToString(s.m_state_file)))};
        if (s.m_state.exhausted) s.m_stateless_reason = REASON_USED_UP;
    }
    return NewKey{std::move(*signer), *key};
}

util::Result<std::unique_ptr<StatefulSigner>> StatefulSigner::Open(const fs::path& state_file, std::span<const uint8_t, SECKEY_SIZE> seckey)
{
    auto signer{Lock(state_file, seckey)};
    if (!signer) return signer;
    StatefulSigner& s{**signer};
    LOCK(s.m_mutex);
    s.Load();
    return signer;
}

std::array<uint8_t, 32> StatefulSigner::Fingerprint() const
{
    static constexpr std::string_view TAG{"SHRINCS state file"};
    const auto pubkey{PubKeyFromSecKey(SecKey())};
    std::array<uint8_t, 32> out;
    CSHA256().Write(UCharCast(TAG.data()), TAG.size()).Write(pubkey.data(), pubkey.size()).Write(m_seckey.data() + 64, 2).Finalize(out.data());
    return out;
}

bool StatefulSigner::Save(const State& state) const
{
    std::array<uint8_t, STATE_FILE_SIZE> bytes{};
    std::copy(MAGIC.begin(), MAGIC.end(), bytes.begin());
    bytes[MAGIC.size()] = VERSION;
    const auto fingerprint{Fingerprint()};
    std::copy(fingerprint.begin(), fingerprint.end(), bytes.begin() + FINGERPRINT_POS);
    WriteLE64(bytes.data() + NEXT_POS, state.next);
    bytes[FLAGS_POS] = (state.exhausted ? FLAG_EXHAUSTED : 0) | (state.retired ? FLAG_RETIRED : 0);
    CSHA256().Write(bytes.data(), CHECKSUM_POS).Finalize(bytes.data() + CHECKSUM_POS);

    // Write a new file, wait for the disk, then rename it over the old one: the file on disk
    // is always a whole old state or a whole new one.
    const fs::path tmp{m_state_file + ".new"};
    FILE* file{fsbridge::fopen(tmp, "wb")};
    if (!file) return false;
    bool ok{std::fwrite(bytes.data(), 1, bytes.size(), file) == bytes.size()};
    ok = FileCommit(file) && ok;
    ok = std::fclose(file) == 0 && ok;
    ok = ok && RenameOver(tmp, m_state_file);
    if (!ok) {
        std::error_code ec;
        fs::remove(tmp, ec);
        return false;
    }
    return SyncDirectory(m_state_file.parent_path());
}

void StatefulSigner::Load()
{
    m_state = State{};
    m_stateless_reason.clear();
    m_foreign = false;
    FILE* file{fsbridge::fopen(m_state_file, "rb")};
    if (!file) {
        bool exists{true};
        try {
            exists = fs::exists(m_state_file);
        } catch (const fs::filesystem_error&) {
        }
        m_stateless_reason = exists ? REASON_UNREADABLE : REASON_NO_FILE;
        return;
    }
    std::array<uint8_t, STATE_FILE_SIZE + 1> bytes{};
    const size_t read{std::fread(bytes.data(), 1, bytes.size(), file)};
    std::fclose(file);

    std::array<uint8_t, CSHA256::OUTPUT_SIZE> checksum;
    CSHA256().Write(bytes.data(), CHECKSUM_POS).Finalize(checksum.data());
    if (read != STATE_FILE_SIZE || !std::equal(MAGIC.begin(), MAGIC.end(), bytes.begin()) || bytes[MAGIC.size()] != VERSION ||
        !std::equal(checksum.begin(), checksum.end(), bytes.begin() + CHECKSUM_POS) || (bytes[FLAGS_POS] & ~(FLAG_EXHAUSTED | FLAG_RETIRED)) != 0) {
        m_stateless_reason = REASON_CORRUPT;
        return;
    }
    const auto fingerprint{Fingerprint()};
    if (!std::equal(fingerprint.begin(), fingerprint.end(), bytes.begin() + FINGERPRINT_POS)) {
        m_stateless_reason = REASON_FOREIGN;
        m_foreign = true;
        return;
    }
    m_state.next = ReadLE64(bytes.data() + NEXT_POS);
    m_state.exhausted = (bytes[FLAGS_POS] & FLAG_EXHAUSTED) != 0;
    m_state.retired = (bytes[FLAGS_POS] & FLAG_RETIRED) != 0;
    if (m_state.retired) {
        m_stateless_reason = REASON_RETIRED;
    } else if (m_state.exhausted || !SelectStatefulLeaf(m_seckey[64], m_seckey[65], m_state.next)) {
        m_stateless_reason = REASON_USED_UP;
    }
}

StatefulSigner::Signature StatefulSigner::Sign(std::span<const uint8_t> message, std::span<const uint8_t> ctx,
                                               std::optional<std::array<uint8_t, HASH_SIZE>> opt_rand)
{
    if (ctx.size() > MAX_CTX_SIZE) return {};
    LOCK(m_mutex);
    if (m_stateless_reason.empty()) {
        const uint8_t shape{m_seckey[64]};
        const uint8_t depth{m_seckey[65]};
        const uint64_t counter{m_state.next};
        if (SelectStatefulLeaf(shape, depth, counter)) {
            // Save the next value first. At the last value the tree allows, save that the
            // tree is used up instead, so that this value is the last one ever signed with.
            const bool last{counter == std::numeric_limits<uint64_t>::max() || !SelectStatefulLeaf(shape, depth, counter + 1)};
            State next{m_state};
            next.next = last ? counter : counter + 1;
            next.exhausted = last;
            if (Save(next)) {
                m_state = next;
                if (last) m_stateless_reason = REASON_USED_UP;
                if (m_after_save_for_testing) m_after_save_for_testing();
                std::vector<uint8_t> sig{shrincs::Sign(message, ctx, SecKey(), counter, opt_rand)};
                assert(!sig.empty() && sig[0] != STATELESS_INDICATOR);
                return {std::move(sig), counter};
            }
            // The state on disk is now the old one or the new one: either way, this value
            // was never signed with. Without a saved state, sign only statelessly.
            m_stateless_reason = REASON_UNWRITABLE;
        } else {
            m_stateless_reason = REASON_USED_UP;
        }
    }
    return {shrincs::Sign(message, ctx, SecKey(), std::nullopt, opt_rand), std::nullopt};
}

bool StatefulSigner::RaiseCounter(uint64_t next)
{
    LOCK(m_mutex);
    if (!m_stateless_reason.empty()) return false;
    if (next <= m_state.next) return true;
    State raised{m_state};
    raised.next = next;
    raised.exhausted = !SelectStatefulLeaf(m_seckey[64], m_seckey[65], next).has_value();
    if (!Save(raised)) {
        m_stateless_reason = REASON_UNWRITABLE;
        return false;
    }
    m_state = raised;
    if (raised.exhausted) m_stateless_reason = REASON_USED_UP;
    return true;
}

bool StatefulSigner::Retire()
{
    LOCK(m_mutex);
    if (m_foreign) return false;
    m_stateless_reason = REASON_RETIRED;
    State retired{m_state};
    retired.retired = true;
    if (!Save(retired)) return false;
    m_state = retired;
    return true;
}

std::optional<uint64_t> StatefulSigner::NextCounter() const
{
    LOCK(m_mutex);
    if (!m_stateless_reason.empty()) return std::nullopt;
    return m_state.next;
}

std::string StatefulSigner::StatelessReason() const
{
    LOCK(m_mutex);
    return m_stateless_reason;
}

} // namespace shrincs

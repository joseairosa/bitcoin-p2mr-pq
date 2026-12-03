// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The SHRINCS state rules (SHRINCS draft, "On Managing State") that StatefulSigner keeps.
// Each test tries to make the signer use one state counter value twice, or sign statefully
// without correct state.

#include <common/shrincs_signer.h>
#include <crypto/common.h>
#include <crypto/shrincs.h>
#include <test/util/setup_common.h>
#include <util/fs.h>
#include <util/result.h>
#include <util/translation.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifndef WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

const std::vector<uint8_t> CTX{'b', 'i', 't', 'c', 'o', 'i', 'n', '-', 't', 'x'};

std::vector<uint8_t> Message(uint64_t i)
{
    std::vector<uint8_t> msg(32, 0x5a);
    WriteLE64(msg.data(), i);
    return msg;
}

//! The signer, or a failed test that says why there is none.
std::unique_ptr<shrincs::StatefulSigner> Must(util::Result<std::unique_ptr<shrincs::StatefulSigner>> result)
{
    BOOST_REQUIRE_MESSAGE(result, util::ErrorString(result).original);
    return std::move(*result);
}

//! A new key and its signer, or a failed test that says why there is none.
shrincs::StatefulSigner::NewKey MustGenerate(const fs::path& path, uint8_t shape, uint8_t depth)
{
    auto result{shrincs::StatefulSigner::Generate(path, shape, depth)};
    BOOST_REQUIRE_MESSAGE(result, util::ErrorString(result).original);
    return std::move(*result);
}

//! The state file's bytes, as the next test step finds them on disk.
std::vector<uint8_t> ReadFile(const fs::path& path)
{
    std::vector<uint8_t> bytes(200);
    FILE* file{fsbridge::fopen(path, "rb")};
    if (!file) return {};
    bytes.resize(std::fread(bytes.data(), 1, bytes.size(), file));
    std::fclose(file);
    return bytes;
}

void WriteFile(const fs::path& path, const std::vector<uint8_t>& bytes)
{
    FILE* file{fsbridge::fopen(path, "wb")};
    BOOST_REQUIRE(file);
    BOOST_REQUIRE_EQUAL(std::fwrite(bytes.data(), 1, bytes.size(), file), bytes.size());
    std::fclose(file);
}

//! The next counter value that the state file holds (bytes 41..48).
uint64_t SavedNext(const fs::path& path)
{
    const auto bytes{ReadFile(path)};
    BOOST_REQUIRE_EQUAL(bytes.size(), 82U);
    return ReadLE64(bytes.data() + 41);
}

//! Checks a signature from the signer: valid, and stateful exactly when it reports a counter,
//! on the leaf that counter selects.
void CheckSignature(const shrincs::KeyPair& key, const shrincs::StatefulSigner::Signature& s, const std::vector<uint8_t>& msg)
{
    BOOST_REQUIRE(!s.sig.empty());
    BOOST_CHECK(shrincs::Verify(msg, s.sig, CTX, key.pubkey));
    if (s.counter) {
        const auto leaf{shrincs::SelectStatefulLeaf(key.seckey[64], key.seckey[65], *s.counter)};
        BOOST_REQUIRE(leaf);
        BOOST_CHECK_EQUAL(s.sig[0], leaf->second);
    } else {
        BOOST_CHECK_EQUAL(s.sig[0], shrincs::STATELESS_INDICATOR);
        BOOST_CHECK_EQUAL(s.sig.size(), shrincs::SL_SIGNATURE_SIZE);
    }
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(shrincs_signer_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(each_counter_once_then_stateless)
{
    // An unbalanced tree of depth 3 has four leaves: counters 0 to 3.
    const fs::path path{m_args.GetDataDirBase() / "state"};
    auto made{MustGenerate(path, shrincs::FXMSS_SHAPE_UNBALANCED, 3)};
    const auto key{made.key};
    {
        auto signer{std::move(made.signer)};
        for (uint64_t i{0}; i < 4; ++i) {
            BOOST_CHECK_EQUAL(*signer->NextCounter(), i);
            const auto s{signer->Sign(Message(i), CTX)};
            BOOST_CHECK_EQUAL(*s.counter, i);
            CheckSignature(key, s, Message(i));
        }
        // Used up: the fifth signature is stateless, and so is every one after it.
        BOOST_CHECK(!signer->NextCounter());
        BOOST_CHECK_EQUAL(signer->StatelessReason(), "the key's stateful leaves are used up");
        const auto s{signer->Sign(Message(4), CTX)};
        BOOST_CHECK(!s.counter);
        CheckSignature(key, s, Message(4));
    }
    // The used-up tree was saved before the last stateful signature.
    auto reopened{Must(shrincs::StatefulSigner::Open(path, key.seckey))};
    BOOST_CHECK(!reopened->NextCounter());
    BOOST_CHECK(!reopened->Sign(Message(5), CTX).counter);
}

BOOST_AUTO_TEST_CASE(saved_before_signing)
{
    const fs::path path{m_args.GetDataDirBase() / "state"};
    auto signer{MustGenerate(path, shrincs::FXMSS_SHAPE_BALANCED, 3).signer};
    BOOST_CHECK_EQUAL(SavedNext(path), 0U);
    uint64_t expected{1};
    int calls{0};
    signer->m_after_save_for_testing = [&] {
        // Before the signer signs with value n, the disk already holds n + 1.
        BOOST_CHECK_EQUAL(SavedNext(path), expected);
        ++calls;
    };
    for (; expected <= 5; ++expected) {
        const auto s{signer->Sign(Message(expected), CTX)};
        BOOST_CHECK_EQUAL(*s.counter, expected - 1);
    }
    BOOST_CHECK_EQUAL(calls, 5);
}

BOOST_AUTO_TEST_CASE(crash_after_save_skips_the_value)
{
    const fs::path path{m_args.GetDataDirBase() / "state"};
    auto made{MustGenerate(path, shrincs::FXMSS_SHAPE_UNBALANCED, 20)};
    const auto key{made.key};
    {
        auto signer{std::move(made.signer)};
        BOOST_CHECK_EQUAL(*signer->Sign(Message(0), CTX).counter, 0U);
        // A crash after the save and before the signature: the signer never returns it.
        signer->m_after_save_for_testing = [] { throw std::runtime_error("crash"); };
        BOOST_CHECK_THROW(signer->Sign(Message(1), CTX), std::runtime_error);
    }
    // After the restart, value 1 is gone for good: the next signature uses 2.
    auto signer{Must(shrincs::StatefulSigner::Open(path, key.seckey))};
    BOOST_CHECK_EQUAL(*signer->NextCounter(), 2U);
    const auto s{signer->Sign(Message(2), CTX)};
    BOOST_CHECK_EQUAL(*s.counter, 2U);
    CheckSignature(key, s, Message(2));
}

BOOST_AUTO_TEST_CASE(failed_save_signs_statelessly)
{
    const fs::path dir{m_args.GetDataDirBase() / "locked"};
    fs::create_directories(dir);
    const fs::path path{dir / "state"};
    auto made{MustGenerate(path, shrincs::FXMSS_SHAPE_UNBALANCED, 20)};
    const auto& key{made.key};
    auto& signer{made.signer};
    BOOST_CHECK_EQUAL(*signer->Sign(Message(0), CTX).counter, 0U);

    // A folder the signer cannot write to: it cannot save, so it must not sign statefully.
    fs::permissions(dir, fs::perms::owner_read | fs::perms::owner_exec, fs::perm_options::replace);
    const fs::path probe{dir / "probe"};
    if (FILE* file{fsbridge::fopen(probe, "wb")}) {
        std::fclose(file);
        fs::remove(probe);
        fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace);
        BOOST_TEST_MESSAGE("SKIPPED failed_save_signs_statelessly: this user can write to a read-only folder (root?).");
        return;
    }
    const auto s{signer->Sign(Message(1), CTX)};
    fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace);
    BOOST_CHECK(!s.counter);
    CheckSignature(key, s, Message(1));
    BOOST_CHECK_EQUAL(signer->StatelessReason(), "the state file cannot be written");
    BOOST_CHECK(!signer->NextCounter());
    BOOST_CHECK_EQUAL(SavedNext(path), 1U);
}

BOOST_AUTO_TEST_CASE(one_signer_per_state_file)
{
    const fs::path dir{m_args.GetDataDirBase()};
    const fs::path path{dir / "state"};
    auto made{MustGenerate(path, shrincs::FXMSS_SHAPE_UNBALANCED, 8)};
    const auto key{made.key};
    {
        auto first{std::move(made.signer)};
        BOOST_CHECK(!shrincs::StatefulSigner::Open(path, key.seckey));
        // Another name for the same file.
        BOOST_CHECK(!shrincs::StatefulSigner::Open(dir / "." / "state", key.seckey));
        BOOST_CHECK(!shrincs::StatefulSigner::Generate(path, shrincs::FXMSS_SHAPE_UNBALANCED, 8));
    }
    BOOST_CHECK(shrincs::StatefulSigner::Open(path, key.seckey));
}

BOOST_AUTO_TEST_CASE(generate_never_overwrites)
{
    const fs::path path{m_args.GetDataDirBase() / "state"};
    {
        auto made{MustGenerate(path, shrincs::FXMSS_SHAPE_UNBALANCED, 8)};
        BOOST_CHECK_EQUAL(*made.signer->Sign(Message(0), CTX).counter, 0U);
    }
    // A new key's state must never replace the state of a key that has signed.
    BOOST_CHECK(!shrincs::StatefulSigner::Generate(path, shrincs::FXMSS_SHAPE_UNBALANCED, 8));
    BOOST_CHECK_EQUAL(SavedNext(path), 1U);
}

BOOST_AUTO_TEST_CASE(untrusted_state_signs_statelessly)
{
    const fs::path dir{m_args.GetDataDirBase()};
    const fs::path path{dir / "state"};
    auto made{MustGenerate(path, shrincs::FXMSS_SHAPE_UNBALANCED, 8)};
    const auto key{made.key};
    BOOST_CHECK_EQUAL(*made.signer->Sign(Message(0), CTX).counter, 0U);
    made.signer.reset();
    const auto check_stateless = [&](const fs::path& file, const std::string& reason, bool sign = false) {
        auto signer{Must(shrincs::StatefulSigner::Open(file, key.seckey))};
        BOOST_CHECK_EQUAL(signer->StatelessReason(), reason);
        BOOST_CHECK(!signer->NextCounter());
        if (!sign) return;
        const auto s{signer->Sign(Message(9), CTX)};
        BOOST_CHECK(!s.counter);
        CheckSignature(key, s, Message(9));
    };

    // The key restored from a backup, without its state file.
    check_stateless(dir / "missing", "no state file", /*sign=*/true);

    const auto good{ReadFile(path)};
    for (size_t i{0}; i < good.size(); ++i) {
        auto bad{good};
        bad[i] ^= 0x01;
        WriteFile(path, bad);
        check_stateless(path, "the state file is corrupt");
    }
    WriteFile(path, std::vector<uint8_t>(good.begin(), good.end() - 1));
    check_stateless(path, "the state file is corrupt");
    WriteFile(path, {});
    check_stateless(path, "the state file is corrupt");
    WriteFile(path, good);

    // Another key's state: a signer must neither use nor change it.
    const fs::path other_path{dir / "other"};
    {
        auto other{MustGenerate(other_path, shrincs::FXMSS_SHAPE_UNBALANCED, 8)};
        BOOST_CHECK_EQUAL(*other.signer->Sign(Message(0), CTX).counter, 0U);
    }
    const auto other_state{ReadFile(other_path)};
    check_stateless(other_path, "the state file belongs to another key", /*sign=*/true);
    {
        auto signer{Must(shrincs::StatefulSigner::Open(other_path, key.seckey))};
        BOOST_CHECK(!signer->Retire());
        // No counter of its own to raise: it says so, and writes nothing.
        BOOST_CHECK(!signer->RaiseCounter(100));
    }
    BOOST_CHECK(ReadFile(other_path) == other_state);

    // A stale temporary file from a crash during a save changes nothing.
    WriteFile(dir / "state.new", std::vector<uint8_t>(82, 0xff));
    auto signer{Must(shrincs::StatefulSigner::Open(path, key.seckey))};
    BOOST_CHECK_EQUAL(*signer->NextCounter(), 1U);
    BOOST_CHECK_EQUAL(*signer->Sign(Message(1), CTX).counter, 1U);
}

BOOST_AUTO_TEST_CASE(counter_never_goes_down)
{
    const fs::path path{m_args.GetDataDirBase() / "state"};
    auto made{MustGenerate(path, shrincs::FXMSS_SHAPE_UNBALANCED, 10)};
    const auto& key{made.key};
    auto& signer{made.signer};
    BOOST_CHECK(signer->RaiseCounter(5));
    BOOST_CHECK_EQUAL(*signer->NextCounter(), 5U);
    BOOST_CHECK(signer->RaiseCounter(2));
    BOOST_CHECK_EQUAL(*signer->NextCounter(), 5U);
    BOOST_CHECK_EQUAL(SavedNext(path), 5U);
    BOOST_CHECK_EQUAL(*signer->Sign(Message(5), CTX).counter, 5U);
    // Past the last leaf (counter 10): the tree is used up, for good.
    BOOST_CHECK(signer->RaiseCounter(11));
    BOOST_CHECK(!signer->NextCounter());
    BOOST_CHECK(!signer->Sign(Message(6), CTX).counter);
    signer.reset();
    BOOST_CHECK(!(Must(shrincs::StatefulSigner::Open(path, key.seckey)))->NextCounter());
}

BOOST_AUTO_TEST_CASE(generate_makes_a_fresh_key_and_saves_its_state)
{
    // Each key comes from fresh randomness, and its state file holds counter 0 before the key
    // leaves Generate().
    const fs::path dir{m_args.GetDataDirBase()};
    auto a{MustGenerate(dir / "a", shrincs::FXMSS_SHAPE_UNBALANCED, 10)};
    auto b{MustGenerate(dir / "b", shrincs::FXMSS_SHAPE_UNBALANCED, 10)};
    BOOST_CHECK(a.key.pubkey != b.key.pubkey);
    BOOST_CHECK_EQUAL(SavedNext(dir / "a"), 0U);
    BOOST_CHECK_EQUAL(*a.signer->NextCounter(), 0U);
    // A key of the tree shape and depth asked for, whose public key matches its secret key.
    BOOST_CHECK_EQUAL(int{a.key.seckey[64]}, int{shrincs::FXMSS_SHAPE_UNBALANCED});
    BOOST_CHECK_EQUAL(int{a.key.seckey[65]}, 10);
    BOOST_CHECK(a.key.pubkey == shrincs::PubKeyFromSecKey(a.key.seckey));
    const auto s{a.signer->Sign(Message(0), CTX)};
    BOOST_CHECK_EQUAL(*s.counter, 0U);
    CheckSignature(a.key, s, Message(0));
    // No key for a tree shape the scheme does not have, and no state file either.
    BOOST_CHECK(!shrincs::StatefulSigner::Generate(dir / "c", /*shape=*/7, 3));
    BOOST_CHECK(!fs::exists(dir / "c"));
}

BOOST_AUTO_TEST_CASE(restored_key_signs_only_statelessly)
{
    // The draft: if correct state is not available, as after a restore from a backup, a signer
    // MUST sign only statelessly. Generate() cannot give an existing key a state file, so the
    // only signer for a restored key comes from Open(), which finds no state file.
    const fs::path dir{m_args.GetDataDirBase()};
    auto made{MustGenerate(dir / "state", shrincs::FXMSS_SHAPE_UNBALANCED, 10)};
    const auto key{made.key};
    for (uint64_t i{0}; i < 3; ++i) BOOST_CHECK_EQUAL(*made.signer->Sign(Message(i), CTX).counter, i);
    made.signer.reset();
    // The backup holds the secret key only, so on another device, or in another folder, the
    // key has no state file.
    const fs::path restored{dir / "restored"};
    auto signer{Must(shrincs::StatefulSigner::Open(restored, key.seckey))};
    BOOST_CHECK_EQUAL(signer->StatelessReason(), "no state file");
    BOOST_CHECK(!signer->NextCounter());
    BOOST_CHECK(!signer->RaiseCounter(3));
    for (uint64_t i{3}; i < 5; ++i) {
        const auto s{signer->Sign(Message(i), CTX)};
        BOOST_CHECK(!s.counter);
        CheckSignature(key, s, Message(i));
    }
    BOOST_CHECK(!fs::exists(restored));
}

BOOST_AUTO_TEST_CASE(raise_counter_needs_a_state)
{
    // With no state file there is no counter to raise: the signer says so and creates no file.
    const auto key{MustGenerate(m_args.GetDataDirBase() / "state", shrincs::FXMSS_SHAPE_UNBALANCED, 10).key};
    const fs::path path{m_args.GetDataDirBase() / "missing"};
    auto signer{Must(shrincs::StatefulSigner::Open(path, key.seckey))};
    BOOST_CHECK_EQUAL(signer->StatelessReason(), "no state file");
    BOOST_CHECK(!signer->RaiseCounter(5));
    BOOST_CHECK(!fs::exists(path));
    BOOST_CHECK(!signer->NextCounter());
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(one_signer_per_state_file_across_processes)
{
    // In another process only the lock file can stop a second signer: the check inside this
    // process does not reach it. So another process must not get the lock a signer holds.
    const fs::path path{m_args.GetDataDirBase() / "state"};
    const fs::path lock_file{path + ".lock"};
    // The exit code of a child process that tries to take the lock: 0 if it gets it.
    const auto child_takes_lock = [&] {
        const pid_t pid{fork()};
        BOOST_REQUIRE(pid >= 0);
        if (pid == 0) {
            fsbridge::FileLock lock{lock_file};
            _exit(lock.TryLock() ? 0 : 1);
        }
        int status{0};
        BOOST_REQUIRE_EQUAL(waitpid(pid, &status, 0), pid);
        BOOST_REQUIRE(WIFEXITED(status));
        return WEXITSTATUS(status);
    };
    auto signer{MustGenerate(path, shrincs::FXMSS_SHAPE_UNBALANCED, 8).signer};
    BOOST_CHECK_EQUAL(child_takes_lock(), 1);
    // Control: once the signer is gone, another process gets the same lock.
    signer.reset();
    BOOST_CHECK_EQUAL(child_takes_lock(), 0);
}
#endif

BOOST_AUTO_TEST_CASE(retire_is_permanent)
{
    const fs::path path{m_args.GetDataDirBase() / "state"};
    auto made{MustGenerate(path, shrincs::FXMSS_SHAPE_UNBALANCED, 10)};
    const auto key{made.key};
    {
        auto signer{std::move(made.signer)};
        BOOST_CHECK_EQUAL(*signer->Sign(Message(0), CTX).counter, 0U);
        BOOST_CHECK(signer->Retire());
        BOOST_CHECK(!signer->Sign(Message(1), CTX).counter);
        BOOST_CHECK(!signer->RaiseCounter(3));
        BOOST_CHECK(!signer->NextCounter());
    }
    auto signer{Must(shrincs::StatefulSigner::Open(path, key.seckey))};
    BOOST_CHECK_EQUAL(signer->StatelessReason(), "the key is retired");
    BOOST_CHECK(!signer->Sign(Message(2), CTX).counter);
}

BOOST_AUTO_TEST_CASE(depth_zero_key_signs_statelessly)
{
    // A depth-zero tree has no stateful leaf at all.
    auto made{MustGenerate(m_args.GetDataDirBase() / "state", shrincs::FXMSS_SHAPE_UNBALANCED, 0)};
    const auto& key{made.key};
    auto& signer{made.signer};
    BOOST_CHECK(!signer->NextCounter());
    const auto s{signer->Sign(Message(0), CTX)};
    BOOST_CHECK(!s.counter);
    CheckSignature(key, s, Message(0));
}

BOOST_AUTO_TEST_CASE(context_too_long)
{
    const fs::path path{m_args.GetDataDirBase() / "state"};
    auto signer{MustGenerate(path, shrincs::FXMSS_SHAPE_UNBALANCED, 8).signer};
    // No signature, and no counter value spent on it.
    BOOST_CHECK(signer->Sign(Message(0), std::vector<uint8_t>(256)).sig.empty());
    BOOST_CHECK_EQUAL(*signer->NextCounter(), 0U);
    BOOST_CHECK_EQUAL(SavedNext(path), 0U);
}

BOOST_AUTO_TEST_CASE(concurrent_sign_calls)
{
    auto made{MustGenerate(m_args.GetDataDirBase() / "state", shrincs::FXMSS_SHAPE_UNBALANCED, 40)};
    const auto& key{made.key};
    auto& signer{made.signer};
    constexpr int THREADS{4};
    constexpr int EACH{8};
    std::vector<std::vector<shrincs::StatefulSigner::Signature>> results(THREADS);
    std::vector<std::thread> threads;
    for (int t{0}; t < THREADS; ++t) {
        threads.emplace_back([&, t] {
            for (int i{0}; i < EACH; ++i) results[t].push_back(signer->Sign(Message(t * EACH + i), CTX));
        });
    }
    for (auto& thread : threads) thread.join();
    std::set<uint64_t> counters;
    for (int t{0}; t < THREADS; ++t) {
        for (int i{0}; i < EACH; ++i) {
            const auto& s{results[t][i]};
            BOOST_REQUIRE(s.counter);
            counters.insert(*s.counter);
            CheckSignature(key, s, Message(t * EACH + i));
        }
    }
    // 32 signatures, 32 different counter values: 0 to 31.
    BOOST_CHECK_EQUAL(counters.size(), size_t{THREADS * EACH});
    BOOST_CHECK_EQUAL(*counters.rbegin(), uint64_t{THREADS * EACH - 1});
}

BOOST_AUTO_TEST_SUITE_END()

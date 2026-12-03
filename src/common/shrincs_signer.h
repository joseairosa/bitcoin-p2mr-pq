// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COMMON_SHRINCS_SIGNER_H
#define BITCOIN_COMMON_SHRINCS_SIGNER_H

#include <crypto/shrincs.h>
#include <support/allocators/secure.h>
#include <sync.h>
#include <util/fs.h>
#include <util/result.h>

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace fsbridge {
class FileLock;
} // namespace fsbridge

namespace shrincs {

/**
 * A SHRINCS signer that keeps the stateful path's state counter in a file, and never signs
 * two messages with one counter value. It follows "On Managing State" in the SHRINCS draft,
 * except for the storage rule (see the last item below):
 *
 * - Only a key that Generate() made signs statefully. A key restored from a backup has no
 *   correct state, so its signer signs only statelessly, as the draft requires.
 * - Before it signs with a counter value, it writes the next value to the state file and
 *   waits for the disk to confirm the write. A crash at any point can skip counter values,
 *   but never reuse one.
 * - Before it signs with the last counter value the key's tree allows, it records that the
 *   tree is used up. From then on it signs statelessly.
 * - One signer at a time: it holds a lock on the state file for its whole life, against
 *   other processes and against other signers in this process. Calls to one signer's Sign()
 *   run one at a time.
 * - When the state file is missing, unreadable, corrupt or made for another key, or a write
 *   to it fails, the signer signs only statelessly. Retire() makes that permanent.
 * - The counter never goes down. RaiseCounter() can only move it up.
 *
 * What it cannot catch:
 * - A copy of the state file used again: an older copy put back, for example from a backup,
 *   a disk or virtual machine snapshot, or a cloud sync folder, or a copy on a second device.
 *   Never back up, restore or copy the state file. Back up the secret key only: Open() on a
 *   missing state file signs only statelessly.
 * - Two names for one state file that it cannot tell apart, such as a hard link or a bind
 *   mount. Each name gets its own lock, so two signers could use the file at once. On a file
 *   system that ignores letter case (the default on macOS and Windows), two spellings of one
 *   name, such as "State" and "state", can give two signers in one process.
 * - Any other change to the file behind its back. The draft asks for storage that is
 *   durable, rollback-resistant and protected against unauthorized change, such as a secure
 *   element or a TPM, and it calls a folder the user can reach unprotected storage. A plain
 *   file is not enough, so this class shows the draft's other rules only.
 *
 * This class is about state. The SHRINCS code it calls (crypto/shrincs.h) is not constant
 * time and does not wipe its own copies of secrets. Generate() does not wipe its own copy of
 * the new secret key, and the key it returns is the caller's to wipe. So this class is for
 * regtest and research only.
 */
class StatefulSigner
{
public:
    struct Signature {
        std::vector<uint8_t> sig;
        //! The state counter the signature used, or nullopt for a stateless signature.
        std::optional<uint64_t> counter;
    };

    /** A key that Generate() made, and its signer. */
    struct NewKey {
        std::unique_ptr<StatefulSigner> signer;
        //! Back up this secret key, never the state file. A restored key signs only statelessly.
        KeyPair key;
    };
    /** Makes a key from fresh randomness, writes its state file with counter 0, and only then
     *  returns the key and its signer. It is the only way to sign statefully: the draft allows
     *  the stateful path only with correct state, which only the signer that made the key has.
     *  Nothing gives an existing key a new state file. Fails if the file exists, if another
     *  signer holds it, or if no key has this tree shape and depth (see KeyGen()). */
    static util::Result<NewKey> Generate(const fs::path& state_file, uint8_t shape, uint8_t depth);
    /** Opens a key's state file. Fails only if another signer holds it. If the file is missing
     *  or its state cannot be trusted, the signer signs only statelessly (see
     *  StatelessReason()), and it never creates a state file. */
    static util::Result<std::unique_ptr<StatefulSigner>> Open(const fs::path& state_file, std::span<const uint8_t, SECKEY_SIZE> seckey);

    ~StatefulSigner();
    StatefulSigner(const StatefulSigner&) = delete;
    StatefulSigner& operator=(const StatefulSigner&) = delete;

    /** A stateful signature with the next counter value when the state allows one, else a
     *  stateless signature. An empty signature for a context over 255 bytes. */
    Signature Sign(std::span<const uint8_t> message, std::span<const uint8_t> ctx,
                   std::optional<std::array<uint8_t, HASH_SIZE>> opt_rand = std::nullopt) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Moves the counter up to at least `next`, for example past every counter value seen in
     *  published signatures. Never moves it down. False if the signer signs only statelessly,
     *  so that it has no counter to raise and saves nothing, or if the new state cannot be
     *  saved; the signer then signs only statelessly. */
    bool RaiseCounter(uint64_t next) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Marks this signer's state file retired, so that it never signs statefully again. It acts
     *  on this file only: if the key's state file has another name, that file stays as it is.
     *  False if that cannot be saved (the signer still signs only statelessly until it closes),
     *  or if the file holds another key's state. */
    bool Retire() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    //! The counter value the next stateful signature will use, or nullopt if the signer signs only statelessly.
    std::optional<uint64_t> NextCounter() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    //! Why the signer signs only statelessly, or an empty string.
    std::string StatelessReason() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    //! Test only: runs after Sign() has saved the next counter value and before it signs.
    std::function<void()> m_after_save_for_testing;

private:
    struct State {
        uint64_t next{0};
        bool exhausted{false};
        bool retired{false};
    };

    StatefulSigner(fs::path state_file, std::span<const uint8_t, SECKEY_SIZE> seckey, std::unique_ptr<fsbridge::FileLock> lock);
    static util::Result<std::unique_ptr<StatefulSigner>> Lock(const fs::path& state_file, std::span<const uint8_t, SECKEY_SIZE> seckey);
    std::span<const uint8_t, SECKEY_SIZE> SecKey() const { return std::span<const uint8_t, SECKEY_SIZE>{m_seckey.data(), SECKEY_SIZE}; }
    std::array<uint8_t, 32> Fingerprint() const;
    bool Save(const State& state) const;
    void Load() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);

    const fs::path m_state_file;
    const fs::path m_lock_key;
    std::vector<uint8_t, secure_allocator<uint8_t>> m_seckey;
    std::unique_ptr<fsbridge::FileLock> m_lock;

    mutable Mutex m_mutex;
    State m_state GUARDED_BY(m_mutex);
    //! Empty while the signer may sign statefully.
    std::string m_stateless_reason GUARDED_BY(m_mutex);
    //! Set when the file holds another key's state: then the signer never writes to it.
    bool m_foreign GUARDED_BY(m_mutex){false};
};

} // namespace shrincs

#endif // BITCOIN_COMMON_SHRINCS_SIGNER_H

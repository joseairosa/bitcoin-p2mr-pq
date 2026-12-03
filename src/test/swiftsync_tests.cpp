// Copyright (c) 2025-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <chain.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <swiftsync.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <util/check.h>
#include <validation.h>
#include <boost/test/unit_test.hpp>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <vector>

namespace {
Txid txid_1{Txid{"bd0f71c1d5e50589063e134fad22053cdae5ab2320db5bf5e540198b0b5a4e69"}};
Txid txid_2{Txid{"b4749f017444b051c44dfd2720e88f314ff94f3dd6d56d40ef65854fcd7fff6b"}};
Txid txid_3{Txid{"ee707be5201160e32c4fc715bec227d1aeea5940fb4295605e7373edce3b1a93"}};
COutPoint outpoint_1{COutPoint{txid_1, 2142}};
COutPoint outpoint_2{COutPoint{txid_2, 99328}};
COutPoint outpoint_3{COutPoint{txid_3, 5438584}};
// One byte worth of hints.
std::vector<bool> unspent_block_1{true, false, false, true, false, true, true, true};
// Between one and two bytes worth of hints.
std::vector<bool> unspent_block_2{true, false, false, true, false, true, true, true, true, false, true};
// Two bytes worth of hints.
std::vector<bool> unspent_block_3{true, false, false, true, false, true, true, true, true, false, true, true, true, true, true, true};
} // namespace

BOOST_FIXTURE_TEST_SUITE(swiftsync_tests, BasicTestingSetup);

BOOST_AUTO_TEST_CASE(swiftsync_aggregate_test)
{
    swiftsync::Aggregate agg{};
    agg.Create(outpoint_1);
    agg.Spend(outpoint_2);
    agg.Create(outpoint_3);
    BOOST_CHECK(!agg.IsBalanced());
    agg.Spend(outpoint_1);
    agg.Create(outpoint_2);
    agg.Spend(outpoint_3);
    BOOST_CHECK(agg.IsBalanced());
}

BOOST_AUTO_TEST_CASE(swiftsync_hintfile_test)
{
    const fs::path temppath = fsbridge::AbsPathJoin(gArgs.GetDataDirNet(), fs::u8path("test.hints"));
    {
        FILE* file{fsbridge::fopen(temppath, "wb")};
        AutoFile afile{file};
        swiftsync::HintsfileWriter writer{afile, 3};
        swiftsync::BlockHintsWriter block_one{};
        for (const bool hint : unspent_block_1) {
            if (hint) {
                block_one.PushHighBit();
            } else {
                block_one.PushLowBit();
            };
        }
        BOOST_CHECK(writer.WriteNextUnspents(block_one, 1));
        swiftsync::BlockHintsWriter block_three{};
        for (const bool hint : unspent_block_3) {
            if (hint) {
                block_three.PushHighBit();
            } else {
                block_three.PushLowBit();
            };
        }
        BOOST_CHECK(writer.WriteNextUnspents(block_three, 3));
        swiftsync::BlockHintsWriter block_two{};
        for (const bool hint : unspent_block_2) {
            if (hint) {
                block_two.PushHighBit();
            } else {
                block_two.PushLowBit();
            };
        }
        BOOST_CHECK(writer.WriteNextUnspents(block_two, 2));
    }
    FILE* file{fsbridge::fopen(temppath, "rb")};
    AutoFile afile{file};
    swiftsync::HintsfileReader reader{afile};
    BOOST_CHECK_EQUAL(reader.StopHeight(), 3);
    auto query_block_3 = reader.ReadBlock(3);
    for (const bool want : unspent_block_3) {
        BOOST_CHECK_EQUAL(want, query_block_3.IsCurrUnspent());
        query_block_3.Next();
    }
    auto query_block_1 = reader.ReadBlock(1);
    for (const bool want : unspent_block_1) {
        BOOST_CHECK_EQUAL(want, query_block_1.IsCurrUnspent());
        query_block_1.Next();
    }
    auto query_block_2 = reader.ReadBlock(2);
    for (const bool want : unspent_block_2) {
        BOOST_CHECK_EQUAL(want, query_block_2.IsCurrUnspent());
        query_block_2.Next();
    }
    BOOST_CHECK_THROW(reader.ReadBlock(0), std::out_of_range);
    BOOST_CHECK_THROW(reader.ReadBlock(4), std::out_of_range);
    const fs::path bogus_path = fsbridge::AbsPathJoin(gArgs.GetDataDirNet(), fs::u8path("bogus.hints"));
    // Unknown file version.
    {
        FILE* file{fsbridge::fopen(bogus_path, "wb")};
        AutoFile afile{file};
        afile << swiftsync::FILE_MAGIC;
        // Version not currently supported
        afile << 0x01;
        BOOST_CHECK_THROW(swiftsync::HintsfileReader{afile}, std::ios_base::failure);
    }
    // Magic does not match.
    {
        FILE* file{fsbridge::fopen(bogus_path, "wb")};
        AutoFile afile{file};
        afile.seek(0, SEEK_SET);
        afile << 0xFF;
        BOOST_CHECK_THROW(swiftsync::HintsfileReader{afile}, std::ios_base::failure);
    }
}

BOOST_FIXTURE_TEST_CASE(swiftsync_verifydb_undo_stop, TestChain100Setup)
{
    // SwiftSync leaves every block from height 1 to its hints height without undo data, and the coins
    // database records that height. The level 3 block check stops at those blocks only. It must report
    // undo data lost anywhere else, and every lost undo data on a database that SwiftSync did not build.
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    Chainstate& chainstate{chainman.ActiveChainstate()};
    // The check disconnects blocks from the coins on disk, so they must be at the tip.
    chainstate.ForceFlushStateToDisk();
    LOCK(::cs_main);
    const int tip{chainstate.m_chain.Height()};
    BOOST_REQUIRE_GE(tip, 20);
    std::vector<uint32_t> saved;
    for (int h{0}; h <= tip; ++h) saved.push_back(chainstate.m_chain[h]->nStatus);
    // Runs the check on the whole chain, then puts every block's flags back.
    const auto verify = [&]() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        const auto result{CVerifyDB{chainman.GetNotifications()}.VerifyDB(chainstate, chainman.GetConsensus(), chainstate.CoinsDB(), /*nCheckLevel=*/3, /*nCheckDepth=*/tip)};
        for (int h{0}; h <= tip; ++h) chainstate.m_chain[h]->nStatus = saved[h];
        return result;
    };
    // 10 blocks below the tip: the block that loses its undo data, and later the hints height.
    const int lost{tip - 10};
    const auto drop_undo = [&](int height) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { chainstate.m_chain[height]->nStatus &= ~BLOCK_HAVE_UNDO; };

    // Control: every block has its undo data.
    BOOST_CHECK(verify() == VerifyDBResult::SUCCESS);

    // No SwiftSync run built this database.
    BOOST_REQUIRE(!chainstate.CoinsDB().GetSwiftSyncHeight());
    // SwiftSync's shape, no undo data from height 1 up to that block: here that is lost undo data.
    for (int h{1}; h <= lost; ++h) drop_undo(h);
    BOOST_CHECK(verify() == VerifyDBResult::CORRUPTED_BLOCK_DB);
    // Two blocks lost their undo data, and block 1 still has its own.
    drop_undo(lost - 1);
    drop_undo(lost);
    BOOST_CHECK(verify() == VerifyDBResult::CORRUPTED_BLOCK_DB);
    // Only block 1 lost its undo data. Its parent, the genesis block, never has any.
    drop_undo(1);
    BOOST_CHECK(verify() == VerifyDBResult::CORRUPTED_BLOCK_DB);

    // A SwiftSync run with hints height `lost` built this database.
    chainstate.CoinsDB().WriteSwiftSyncHeight(static_cast<uint32_t>(lost));
    BOOST_REQUIRE(chainstate.CoinsDB().GetSwiftSyncHeight() == std::optional<uint32_t>{static_cast<uint32_t>(lost)});
    // SwiftSync's shape: the check stops at the hints height.
    for (int h{1}; h <= lost; ++h) drop_undo(h);
    BOOST_CHECK(verify() == VerifyDBResult::SKIPPED_MISSING_BLOCKS);
    // The block above the hints height lost its undo data too: SwiftSync did not leave it so.
    for (int h{1}; h <= lost + 1; ++h) drop_undo(h);
    BOOST_CHECK(verify() == VerifyDBResult::CORRUPTED_BLOCK_DB);
}

BOOST_AUTO_TEST_SUITE_END();

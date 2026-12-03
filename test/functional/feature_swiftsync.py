#!/usr/bin/env python3
# Copyright (c) 2025-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
""" Testing related to SwiftSync initial block download protocol.

This test creates a node that acts as a single source of truth for two other nodes.
It tests these properties:
- A correctly constructed hints file allows a new client to perform initial block download
- The input prefetcher fetches nothing for the blocks that SwiftSync connects
- The node restarts with a level 3 block check that reaches below the hints height
- Block reorganizations are handled by the new node online
- A hints file that does not match the chain makes a new client stop with an error, and the new client
  can recover with a `-reindex`
- A node stopped below the hints height refuses to start, with or without the hints file, and a `-reindex`
  runs SwiftSync again from genesis
- A node does not load a snapshot (`loadtxoutset`) while SwiftSync runs, and only then
- A node that crashed before its first flush of the coins, and starts again without the hints file, drops
  the record of the SwiftSync run, so a later restart below the hints height is not refused
"""
import re

from test_framework.address import ADDRESS_BCRT1_UNSPENDABLE
from test_framework.util import assert_equal, assert_raises_rpc_error, p2p_port
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.wallet import MiniWallet

BASE_BLOCKS = 200
NUM_SWIFTSYNC_BLOCKS = 100
NUM_ADDITIONAL_BLOCKS = 100
GOOD_FILE = "good.hints"
BAD_FILE = "bad.hints"

class SwiftSyncTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 5
        self.setup_clean_chain = True

    def setup_network(self):
        self.add_nodes(5)

    def run_test(self):
        full_node = self.nodes[0]
        sync_node = self.nodes[1]
        fail_node = self.nodes[2]
        stop_node = self.nodes[3]
        crash_node = self.nodes[4]
        self.start_node(0)
        mini_wallet = MiniWallet(full_node)
        ## Coinbase outputs are treated differently by the SwiftSync protocol as their inputs are ignored.
        ## To ensure the hash aggregate is working correctly, we also create non-coinbase transactions.
        self.log.info(f"Generating {BASE_BLOCKS} blocks to a source node")
        self.generate(mini_wallet, BASE_BLOCKS, sync_fun=self.no_op)
        self.log.info(f"Sending {NUM_SWIFTSYNC_BLOCKS} self transfers")
        for _ in range(NUM_SWIFTSYNC_BLOCKS):
            mini_wallet.send_self_transfer(from_node=full_node)
            self.generate(full_node, nblocks=1, sync_fun=self.no_op)
        self.log.info("Creating hints file")
        result = full_node.generatetxohints(GOOD_FILE)
        hints_path = result["path"]
        self.log.info(f"Created hints file at {hints_path}")
        assert_equal(full_node.getblockcount(), NUM_SWIFTSYNC_BLOCKS + BASE_BLOCKS)
        self.log.info(f"Generating {NUM_ADDITIONAL_BLOCKS} blocks with additional self transfers")
        for _ in range(NUM_ADDITIONAL_BLOCKS):
            mini_wallet.send_self_transfer(from_node=full_node)
            self.generate(full_node, nblocks=1, sync_fun=self.no_op)
        self.log.info("Starting a pruned node with a hints file and performing IBD")
        self.start_node(1, extra_args=["-prune=1", f"-utxohints={hints_path}"])
        assert_equal(sync_node.getblockcount(), 0)
        # A block template check connects the block to a copy of the coins, but SwiftSync's hints and
        # aggregate are the node's own. So before the hints height the node checks no template, and the
        # sync below still ends with a balanced aggregate.
        assert_raises_rpc_error(-1, "SwiftSync: the node cannot check a block template before the hints height",
                                self.generateblock, sync_node, ADDRESS_BCRT1_UNSPENDABLE, [], sync_fun=self.no_op)
        # SwiftSync reads no spent coins below the hints height, so the input prefetcher must not
        # fetch them: a fetch queue left unconsumed logs this warning (a debug build stops).
        # SwiftSync's own success line is the control that this is the right log.
        with sync_node.assert_debug_log(expected_msgs=["SwiftSync IBD succeeded."],
                                        unexpected_msgs=["input prevout prefetch queue was not fully consumed"]):
            self.connect_nodes(0, 1)
            self.log.info("Asserting sync is successful")
            self.sync_blocks([full_node, sync_node])
        assert_equal(full_node.getblockcount(), sync_node.getblockcount())
        self.log.info("Sync successful")
        hints_height = NUM_SWIFTSYNC_BLOCKS + BASE_BLOCKS
        self.log.info("Restarting the pruned node with a block check that reaches below the hints height")
        # SwiftSync writes no undo data up to the hints height, so the level 3 check cannot
        # disconnect those blocks. It must stop there, not report a corrupt block database.
        with sync_node.assert_debug_log(expected_msgs=[f"Block verification stopping at height {hints_height} (no undo data)"]):
            self.restart_node(1, extra_args=["-prune=1", "-checklevel=3", "-checkblocks=150"])
        assert_equal(full_node.getbestblockhash(), sync_node.getbestblockhash())
        self.log.info("Restart successful")
        # The restart closed the connection. Connect again, so the pruned node follows the reorg below.
        self.connect_nodes(0, 1)
        old_tip = sync_node.getbestblockhash()
        self.log.info("Creating a hints file from a stale block")
        self.nodes[0].invalidateblock(self.nodes[0].getbestblockhash())
        mini_wallet.send_self_transfer(from_node=full_node)
        self.generate(full_node, nblocks=1, sync_fun=self.no_op)
        result = full_node.generatetxohints(BAD_FILE)
        bad_hints_path = result["path"]
        self.log.info(f"Created defect hints file at {bad_hints_path}")
        self.log.info("Creating heavier chain")
        self.nodes[0].invalidateblock(self.nodes[0].getbestblockhash())
        mini_wallet.send_self_transfer(from_node=full_node)
        self.generate(full_node, nblocks=2, sync_fun=self.no_op)
        self.log.info("Asserting pruned node can reorganize")
        # The nodes are still connected. (v32.1's connect_nodes first waits until they are not.)
        self.sync_blocks([full_node, sync_node])
        assert_equal(full_node.getbestblockhash(), sync_node.getbestblockhash())
        # Its old tip left the active chain, so the node reorganized: it did not only add blocks.
        assert_equal(sync_node.getblockheader(old_tip)["confirmations"], -1)
        self.log.info("Reorganize successful")
        self.log.info("Syncing a third node to a bad hints file: it must stop with an error")
        # The bad file ends at the stale block. The block that replaced it holds other transactions,
        # so the hints stop matching there. SwiftSync cannot go on with hints that do not match, so the
        # node must stop, not stall on that block. Node 0 makes the connection, so nothing polls node 2
        # while it stops.
        stale_height = BASE_BLOCKS + NUM_SWIFTSYNC_BLOCKS + NUM_ADDITIONAL_BLOCKS
        replaced_block = full_node.getblockhash(stale_height)
        self.start_node(2, extra_args=["-prune=1", f"-utxohints={bad_hints_path}"])
        with fail_node.assert_debug_log(expected_msgs=[f"SwiftSync: the hints file does not match block {replaced_block} at height {stale_height}"]):
            full_node.addnode(f"127.0.0.1:{p2p_port(2)}", "onetry")
            fail_node.wait_until_stopped(expect_error=True, expected_stderr=re.compile("UTXO set check failed indicating a corrupt file"))
        self.log.info("Reindexing to test the new node can recover")
        self.start_node(2, extra_args=["-prune=1", "-reindex"])
        self.connect_nodes(0, 2)
        self.sync_blocks([full_node, fail_node])
        assert_equal(full_node.getbestblockhash(), fail_node.getbestblockhash())
        self.log.info("New node synced successfully")
        self.log.info("Stopping a fourth node below the hints height: it must not start again without -reindex")
        # Below the hints height, SwiftSync keeps only the coins that are still unspent at that height, and its
        # running total lives only in memory. After a restart, the node would check the next block without them,
        # so it must refuse to start. The blocks go in one at a time, so the node stops at a known height.
        stop_height = BASE_BLOCKS + NUM_SWIFTSYNC_BLOCKS // 5
        self.start_node(3, extra_args=["-prune=1", f"-utxohints={hints_path}"])
        for height in range(1, stop_height + 1):
            stop_node.submitblock(full_node.getblock(full_node.getblockhash(height), 0))
        assert_equal(stop_node.getblockcount(), stop_height)
        self.log.info("Refusing a snapshot while SwiftSync runs")
        # The snapshot would make this chainstate check it in the background, with only the coins that are still
        # unspent at the hints height, so the check would call a good snapshot invalid. The refusal comes before
        # any check of the snapshot itself, so a snapshot of the full node's tip shows it.
        snapshot_path = full_node.dumptxoutset(str(full_node.datadir_path / "swiftsync.snapshot"), "latest")["path"]
        assert_raises_rpc_error(-32603, f"Unable to load UTXO snapshot: Cannot load a snapshot while SwiftSync is running. Load it after the node reaches the hints height {hints_height}",
                                stop_node.loadtxoutset, snapshot_path)
        assert_equal(stop_node.getblockcount(), stop_height)
        self.stop_node(3)
        # A load failure that a reindex can fix prints its message without "Error: ", then asks for the reindex.
        refusal = f"SwiftSync stopped at height {stop_height}, before its hints height {hints_height}, so the coins database is incomplete. Please restart with -reindex"
        stop_node.assert_start_raises_init_error(extra_args=["-prune=1", f"-utxohints={hints_path}"],
                                                 expected_msg=refusal, match=ErrorMatch.PARTIAL_REGEX)
        # The coins database records the run, so the node refuses without the hints file as well.
        stop_node.assert_start_raises_init_error(extra_args=["-prune=1"], expected_msg=refusal, match=ErrorMatch.PARTIAL_REGEX)
        self.log.info("Reindexing: SwiftSync runs again from genesis and completes")
        with stop_node.assert_debug_log(expected_msgs=["SwiftSync IBD succeeded."]):
            self.start_node(3, extra_args=["-prune=1", f"-utxohints={hints_path}", "-reindex"])
            self.connect_nodes(0, 3)
            self.sync_blocks([full_node, stop_node])
        assert_equal(full_node.getbestblockhash(), stop_node.getbestblockhash())
        self.log.info("Reindexed node synced successfully")
        # SwiftSync is complete, so the refusal is gone: v32.1's own check of the snapshot answers.
        assert_raises_rpc_error(-32603, "assumeutxo block hash in snapshot metadata not recognized", stop_node.loadtxoutset, snapshot_path)

        self.log.info("A crash before the first flush of the coins: a restart without the hints file drops the record")
        # The record reaches the disk at genesis, and the coins only at the first flush. After a crash between the
        # two, the coins database is empty again. A start without the hints file then stores every coin, so it must
        # drop the old record, or a later restart below the old hints height would be refused.
        self.start_node(4, extra_args=["-prune=1", f"-utxohints={hints_path}"])
        self.wait_until(lambda: crash_node.getblockcount() == 0)
        crash_node.kill_process()
        self.start_node(4, extra_args=["-prune=1"])
        crash_height = 20
        for height in range(1, crash_height + 1):
            crash_node.submitblock(full_node.getblock(full_node.getblockhash(height), 0))
        assert_equal(crash_node.getblockcount(), crash_height)
        self.restart_node(4, extra_args=["-prune=1"])
        assert_equal(crash_node.getblockcount(), crash_height)
        self.log.info("Restarted the crashed node below the hints height")

if __name__ == '__main__':
    SwiftSyncTest(__file__).main()

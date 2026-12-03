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
- A faulty hints file is recognized by a new client and the new client can recover with a `-reindex`
"""
from test_framework.util import assert_equal
from test_framework.test_framework import BitcoinTestFramework
from test_framework.wallet import MiniWallet

BASE_BLOCKS = 200
NUM_SWIFTSYNC_BLOCKS = 100
NUM_ADDITIONAL_BLOCKS = 100
GOOD_FILE = "good.hints"
BAD_FILE = "bad.hints"

class SwiftSyncTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True

    def setup_network(self):
        self.add_nodes(3)

    def run_test(self):
        full_node = self.nodes[0]
        sync_node = self.nodes[1]
        fail_node = self.nodes[2]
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
        self.connect_nodes(0, 1)
        self.sync_blocks([full_node, sync_node])
        assert_equal(full_node.getbestblockhash(), sync_node.getbestblockhash())
        self.log.info("Reorganize successful")
        self.log.info("Syncing a third node to a bad hints file and waiting for crash")
        try:
            self.start_node(2, extra_args=["-prune=1", f"-utxohints={bad_hints_path}"])
            self.connect_nodes(0, 2)
            self.sync_blocks([full_node, fail_node])
            raise AssertionError("Syncing with a stale or faulty hints file should not be possible.")
        except Exception:
            self.wait_for_node_exit(2, timeout=5)
        self.log.info("Reindexing to test the new node can recover")
        self.start_node(2, extra_args=["-prune=1", "-reindex"])
        self.connect_nodes(0, 2)
        self.sync_blocks([full_node, fail_node])
        assert_equal(full_node.getbestblockhash(), fail_node.getbestblockhash())
        self.log.info("New node synced successfully")

if __name__ == '__main__':
    SwiftSyncTest(__file__).main()

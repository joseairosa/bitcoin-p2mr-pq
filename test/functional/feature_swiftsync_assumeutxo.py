#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that a node does not load an assumeutxo snapshot while SwiftSync runs.

Below its hints height, SwiftSync stores only the coins that are still unspent at that height. A snapshot would make
that chainstate check the snapshot in the background, and its coins could not match the snapshot's: the node would
call a good snapshot invalid and shut down.

The chain is feature_assumeutxo.py's, so regtest's assumeutxo data knows its snapshot at height 299. The test checks:
- A node in SwiftSync, below its hints height, refuses that snapshot, and keeps its one chainstate
- The node then completes SwiftSync, with the same coins as the full node
- After SwiftSync, the node answers loadtxoutset with v32.1's own checks
"""
import shutil

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

START_HEIGHT = 199
SNAPSHOT_BASE_HEIGHT = 299
# The block hash of regtest's assumeutxo data for height 299 (kernel/chainparams.cpp).
SNAPSHOT_BASE_HASH = "0c552ced4721c249a389eb9b08cb8da261cd46f0e7b5f9d064d48f3113406853"
HINTS_HEIGHT = 350
FINAL_HEIGHT = 360
SWIFTSYNC_STOP_HEIGHT = 220


class SwiftSyncAssumeutxoTest(BitcoinTestFramework):
    def set_test_params(self):
        """Use the pregenerated, deterministic chain up to height 199, as feature_assumeutxo.py does."""
        self.num_nodes = 2
        self.rpc_timeout = 120

    def setup_network(self):
        """Start only the full node. The SwiftSync node starts later, from genesis."""
        self.add_nodes(self.num_nodes)
        self.start_node(0)

    def build_snapshot_chain(self, node):
        """Build feature_assumeutxo.py's blocks 200 to 299, the chain that regtest's assumeutxo data knows."""
        mini_wallet = MiniWallet(node)
        node.setmocktime(node.getblockheader(node.getbestblockhash())['time'])
        assert_equal(node.getblockcount(), START_HEIGHT)
        for i in range(100):
            if i % 3 == 0:
                mini_wallet.send_self_transfer(from_node=node)
            self.generate(node, nblocks=1, sync_fun=self.no_op)
            if i == 4:
                # feature_assumeutxo.py makes a stale block here. It leaves the chain as it is, and the same steps
                # keep the same blocks.
                temp_invalid = node.getbestblockhash()
                node.invalidateblock(temp_invalid)
                stale_hash = self.generateblock(node, output="raw(aaaa)", transactions=[], sync_fun=self.no_op)["hash"]
                node.invalidateblock(stale_hash)
                node.reconsiderblock(temp_invalid)
        assert_equal(node.getblockhash(SNAPSHOT_BASE_HEIGHT), SNAPSHOT_BASE_HASH)
        return mini_wallet

    def run_test(self):
        full_node = self.nodes[0]
        swiftsync_node = self.nodes[1]

        self.log.info(f"Building feature_assumeutxo.py's chain to the snapshot height {SNAPSHOT_BASE_HEIGHT}")
        mini_wallet = self.build_snapshot_chain(full_node)
        snapshot_path = full_node.dumptxoutset("utxos.dat", "latest")["path"]

        self.log.info(f"Spending coins of the snapshot up to the hints height {HINTS_HEIGHT}")
        # SwiftSync stores only the coins that are still unspent at the hints height. These spends take coins that the
        # snapshot holds, so the SwiftSync node's coins at the snapshot height differ from the snapshot's.
        for _ in range(HINTS_HEIGHT - SNAPSHOT_BASE_HEIGHT):
            mini_wallet.send_self_transfer(from_node=full_node)
            self.generate(full_node, nblocks=1, sync_fun=self.no_op)
        hints_path = full_node.generatetxohints("snapshot.hints")["path"]
        self.generate(full_node, nblocks=FINAL_HEIGHT - HINTS_HEIGHT, sync_fun=self.no_op)

        self.log.info(f"Starting a SwiftSync node from genesis, with hints for height {HINTS_HEIGHT}")
        # The node's data directory holds a copy of the cached chain, and SwiftSync runs only from genesis.
        shutil.rmtree(swiftsync_node.chain_path)
        self.start_node(1, extra_args=["-prune=1", f"-utxohints={hints_path}"])
        # loadtxoutset needs the header of the snapshot's base block. The blocks go in one at a time, so SwiftSync
        # stops at a known height.
        for height in range(1, FINAL_HEIGHT + 1):
            swiftsync_node.submitheader(full_node.getblockheader(full_node.getblockhash(height), False))
        for height in range(1, SWIFTSYNC_STOP_HEIGHT + 1):
            swiftsync_node.submitblock(full_node.getblock(full_node.getblockhash(height), 0))
        assert_equal(swiftsync_node.getblockcount(), SWIFTSYNC_STOP_HEIGHT)
        self.log.info(f"The SwiftSync node is at height {SWIFTSYNC_STOP_HEIGHT}, below its hints height")

        self.log.info("Refusing the snapshot while SwiftSync runs")
        assert_raises_rpc_error(-32603, f"Unable to load UTXO snapshot: Cannot load a snapshot while SwiftSync is running. Load it after the node reaches the hints height {HINTS_HEIGHT}",
                                swiftsync_node.loadtxoutset, snapshot_path)
        chainstates = swiftsync_node.getchainstates()["chainstates"]
        assert_equal(len(chainstates), 1)
        assert_equal(chainstates[0]["blocks"], SWIFTSYNC_STOP_HEIGHT)
        assert "snapshot_blockhash" not in chainstates[0]

        self.log.info("Completing SwiftSync: the node must hold the same coins as the full node")
        with swiftsync_node.assert_debug_log(expected_msgs=["SwiftSync IBD succeeded."]):
            self.connect_nodes(1, 0)
            self.sync_blocks()
        assert_equal(swiftsync_node.getblockcount(), FINAL_HEIGHT)
        assert_equal(swiftsync_node.gettxoutsetinfo()["hash_serialized_3"], full_node.gettxoutsetinfo()["hash_serialized_3"])
        self.log.info("SwiftSync completed with the full coin set")

        self.log.info("After SwiftSync, v32.1's own checks answer loadtxoutset")
        assert_raises_rpc_error(-32603, "Unable to load UTXO snapshot: Population failed: Work does not exceed active chainstate.",
                                swiftsync_node.loadtxoutset, snapshot_path)


if __name__ == '__main__':
    SwiftSyncAssumeutxoTest(__file__).main()

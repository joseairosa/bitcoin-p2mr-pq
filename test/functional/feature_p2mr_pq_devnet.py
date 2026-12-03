#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A four-node regtest devnet for the P2MR and leaf version 0xc2 prototype (doc/p2mr-pq.md).

Nodes 0, 1 and 2 run this branch with both deployments active from ACTIVATION_HEIGHT. Node 3
has not upgraded: it runs stock Bitcoin Core v32.1 when the previous-releases folder holds
v32.1/bin/bitcoind, else this branch without activation heights, which applies v32.1's rules to
these outputs. The nodes form a line: 3 - 2 - 1 - 0.

1. Addresses: one Schnorr key and one script tree as P2PKH, P2WPKH, P2TR and P2MR addresses.
   P2MR addresses start with bc1z (bcrt1z on regtest). Every node decodes them, the old one too.
2. The old node pays to the P2MR address. The payments relay and confirm on every node.
3. After activation the upgraded nodes relay and mine spends through each leaf of that one
   address: hybrid Schnorr + SHRINCS, SHRINCS alone (stateful and stateless), 2 of 3 keys across
   both algorithms, and Schnorr in leaf version 0xc0. Each spend reveals only its own leaf. The
   old node refuses the spends in its mempool, accepts the block, and all nodes share one tip.
   The Schnorr spend shows why an address is only as safe as its weakest leaf: its control block
   is rebuilt from the 2 of 3 spend alone, so only the Schnorr private key is missing, and a
   quantum computer can compute that from the public key the 2 of 3 spend shows.
4. A soft-fork split: the old node mines a block with an invalid SHRINCS signature. The upgraded
   nodes reject it and extend the valid chain, and the old node moves to that chain. All four
   nodes end on one tip, and the coins the invalid block tried to take are still unspent.

-whitelist=noban keeps the nodes connected after the invalid block, as the old node's other
honest peers would on a real network. The keys are fixed, so the addresses this test prints
match the examples in README.md. Their private keys are public: never pay real coins to them.
"""
from collections import namedtuple
import hashlib
import os
import pathlib
import time

from test_framework.address import key_to_p2pkh, key_to_p2wpkh, output_key_to_p2tr, program_to_witness
from test_framework.key import ECKey, TaggedHash, compute_xonly_pubkey, sign_schnorr
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, ser_string
from test_framework.script import (
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    LEAF_VERSION_TAPSCRIPT_PQ,
    OP_2,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_NUMEQUAL,
    PQ_ALGO_BIP340,
    PQ_ALGO_SHRINCS,
    SIGHASH_DEFAULT,
    TaprootSignatureHash,
    p2mr_construct,
    p2mr_control_block,
    taproot_construct,
)
from test_framework.shrincs import FXMSS_SHAPE_UNBALANCED, Err, shrincs_keygen, shrincs_sign, shrincs_verify
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

ACTIVATION_HEIGHT = 110
OLD_RELEASE = "v32.1"
OLD_VERSION = 320100
SHRINCS_CTX = b"bitcoin-tx"
AMOUNT = 1_000_000
FEE = 50_000  # sent with maxfeerate=0, and enough for the 5777-byte stateless signature

Keys = namedtuple("Keys", "ec_secret,ec_pubkey,ec_xonly,pq1_sk,pq1_pk,pq2_sk,pq2_pk")
Utxo = namedtuple("Utxo", "outpoint,txout")


def devnet_keys():
    """Fixed keys, derived from public strings: for tests and examples only."""
    ec_secret = hashlib.sha256(b"P2MR devnet: Schnorr key").digest()
    ec_key = ECKey()
    ec_key.set(ec_secret, True)
    assert ec_key.is_valid
    ec_xonly = compute_xonly_pubkey(ec_secret)[0]
    pq = []
    for seed in (bytes(range(48)), bytes(range(48, 96))):
        # Unbalanced stateful tree of depth 2: states 0, 1 and 2 sign statefully.
        key = shrincs_keygen(seed, bytes([FXMSS_SHAPE_UNBALANCED, 2]))
        assert not isinstance(key, Err)
        pq.append(key)
    return Keys(ec_secret, ec_key.get_pubkey().get_bytes(), ec_xonly, pq[0][0], pq[0][1], pq[1][0], pq[1][1])


def devnet_scripts(keys):
    """The leaves of the devnet address: one key per algorithm flag, combined four ways."""
    ec = bytes([PQ_ALGO_BIP340]) + keys.ec_xonly
    pq1 = bytes([PQ_ALGO_SHRINCS]) + keys.pq1_pk
    pq2 = bytes([PQ_ALGO_SHRINCS]) + keys.pq2_pk
    return [
        ("hybrid", CScript([ec, OP_CHECKSIGVERIFY, pq1, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_PQ),
        ("shrincs", CScript([pq1, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_PQ),
        ("2of3", CScript([ec, OP_CHECKSIG, pq1, OP_CHECKSIGADD, pq2, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL]), LEAF_VERSION_TAPSCRIPT_PQ),
        ("schnorr", CScript([keys.ec_xonly, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT),
    ]


def rebuild_schnorr_leaf(spend_2of3):
    """What anyone learns from one spend through the 2of3 leaf: the Schnorr key in its script, and
    in its control block the hash of its sibling, the schnorr leaf, and of the tree's other half.
    That is every public part of a spend through the schnorr leaf. Returns its script and control
    block. Only the Schnorr private key is missing, and Shor's algorithm computes it from the key."""
    script, control = spend_2of3.wit.vtxinwit[0].scriptWitness.stack[-2:]
    assert_equal(script[:2], bytes([33, PQ_ALGO_BIP340]))  # a 33-byte push of the 0x02-flagged key
    schnorr_script = CScript([script[2:34], OP_CHECKSIG])
    schnorr_leaf_hash = TaggedHash("TapLeaf", bytes([LEAF_VERSION_TAPSCRIPT]) + ser_string(schnorr_script))
    assert_equal(control[1:33], schnorr_leaf_hash)  # the first hash of the 2of3 path is the schnorr leaf
    leaf_2of3_hash = TaggedHash("TapLeaf", bytes([control[0] & 0xfe]) + ser_string(script))
    return schnorr_script, bytes([LEAF_VERSION_TAPSCRIPT | 1]) + leaf_2of3_hash + control[33:]


def address_table(keys, main):
    """(type, address, what the address holds) for one key and one script tree."""
    scripts = devnet_scripts(keys)
    p2tr_key_only = taproot_construct(keys.ec_xonly)
    p2tr_tree = taproot_construct(keys.ec_xonly, scripts)
    p2mr = p2mr_construct(scripts)
    return [
        ("P2PKH, legacy (today)", key_to_p2pkh(keys.ec_pubkey, main), "20-byte hash of the public key"),
        ("P2WPKH, SegWit v0 (today)", key_to_p2wpkh(keys.ec_pubkey, main), "20-byte hash of the public key"),
        ("P2TR, Taproot key path (today)", output_key_to_p2tr(p2tr_key_only.output_pubkey, main), "a 32-byte public key (the tweaked key)"),
        ("P2TR, same key + same script tree (today)", output_key_to_p2tr(p2tr_tree.output_pubkey, main), "a 32-byte public key that also commits to the tree"),
        ("P2MR, same script tree (after)", program_to_witness(2, p2mr.merkle_root, main), "the 32-byte Merkle root of the scripts: no public key"),
    ]


class P2MRPQDevnetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 4
        self.setup_clean_chain = True
        self.noban_tx_relay = True
        upgraded = [f"-testactivationheight=p2mr@{ACTIVATION_HEIGHT}", f"-testactivationheight=pqsig@{ACTIVATION_HEIGHT}"]
        self.extra_args = [upgraded, upgraded, upgraded, []]

    def setup_nodes(self):
        self.old_binary = os.path.join(self.options.previous_releases_path, OLD_RELEASE, "bin", "bitcoind")
        self.old_is_stock = os.path.isfile(self.old_binary)
        versions = [None, None, None, OLD_VERSION if self.old_is_stock else None]
        self.add_nodes(self.num_nodes, self.extra_args, versions=versions)
        self.start_nodes()

    def fund(self, from_node):
        res = self.wallet.send_to(from_node=from_node, scriptPubKey=self.tree.scriptPubKey, amount=AMOUNT)
        return Utxo(COutPoint(int(res["txid"], 16), res["sent_vout"]), res["tx"].vout[res["sent_vout"]])

    def spend(self, utxo, leaf_name, sign, control=None):
        """A transaction spending utxo through one leaf. sign(sighash_for) returns the witness items
        below the script, where sighash_for(key_version) is the signature hash for that key flag.
        control, if given, replaces the control block built from the tree."""
        leaf = self.tree.leaves[leaf_name]
        tx = CTransaction()
        tx.vin = [CTxIn(utxo.outpoint)]
        tx.vout = [CTxOut(utxo.txout.nValue - FEE, self.wallet.get_output_script())]
        tx.wit.vtxinwit = [CTxInWitness()]

        def sighash_for(key_version):
            return TaprootSignatureHash(tx, [utxo.txout], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=leaf.script,
                                        leaf_ver=leaf.version, codeseparator_pos=0xffffffff, key_ver=key_version)
        tx.wit.vtxinwit[0].scriptWitness.stack = sign(sighash_for) + [bytes(leaf.script), control or p2mr_control_block(leaf)]
        return tx

    def sign_ec(self, sighash_for, key_version):
        return sign_schnorr(self.keys.ec_secret, sighash_for(key_version))

    def sign_pq(self, sighash_for, sk, pk, state):
        msg = sighash_for(PQ_ALGO_SHRINCS)
        sig = shrincs_sign(msg, SHRINCS_CTX, sk, state, None)
        assert not isinstance(sig, Err)
        assert shrincs_verify(msg, sig, SHRINCS_CTX, pk)
        return sig

    def mempool_result(self, node, tx):
        return node.testmempoolaccept([tx.serialize().hex()], maxfeerate=0)[0]

    def log_tips(self, label):
        for i, node in enumerate(self.nodes):
            role = "stock v32.1, not upgraded" if (i == 3 and self.old_is_stock) else ("this branch, no activation heights" if i == 3 else "this branch, upgraded")
            self.log.info(f"DEVNET {label}: node {i} ({role}) tip {node.getblockcount()} {node.getbestblockhash()}")

    def run_test(self):
        old = self.nodes[3]
        upgraded = self.nodes[:3]
        if self.old_is_stock:
            digest = hashlib.sha256(pathlib.Path(self.old_binary).read_bytes()).hexdigest()
            self.log.info(f"DEVNET node 3 runs stock Bitcoin Core {OLD_RELEASE}: {self.old_binary} sha256 {digest}")
        else:
            self.log.info(f"DEVNET node 3 runs this branch without activation heights ({self.old_binary} not found)")
        for i, node in enumerate(self.nodes):
            self.log.info(f"DEVNET node {i}: {node.getnetworkinfo()['subversion']}, {node.getconnectioncount()} peers")

        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 101)
        start = time.time()
        self.keys = devnet_keys()
        self.log.info(f"Two SHRINCS keys made by the reference code in {time.time() - start:.1f}s")
        self.tree = p2mr_construct(devnet_scripts(self.keys))

        self.log.info("1. Addresses: the same key and script tree, today and after the soft fork")
        for main in (True, False):
            for kind, address, holds in address_table(self.keys, main):
                self.log.info(f"ADDRESS {'mainnet' if main else 'regtest'} | {kind} | {address} | {holds}")
        main_rows, test_rows = address_table(self.keys, True), address_table(self.keys, False)
        for (_, a, _), prefix in zip(main_rows, ["1", "bc1q", "bc1p", "bc1p", "bc1z"]):
            assert a.startswith(prefix), (a, prefix)
        for (_, a, _), prefix in zip(test_rows, ["m", "bcrt1q", "bcrt1p", "bcrt1p", "bcrt1z"]):
            assert a.startswith(prefix) or (prefix == "m" and a.startswith("n")), (a, prefix)
        p2mr_address = test_rows[4][1]
        assert_equal(len(main_rows[4][1]), len(main_rows[2][1]))  # P2MR and P2TR addresses have the same length
        root = self.tree.merkle_root.hex()
        for i, node in enumerate(self.nodes):
            info = node.validateaddress(p2mr_address)
            assert_equal((info["isvalid"], info["iswitness"], info["witness_version"], info["witness_program"]), (True, True, 2, root))
            assert_equal(info["scriptPubKey"], self.tree.scriptPubKey.hex())
            decoded = node.decodescript(self.tree.scriptPubKey.hex())
            assert_equal((decoded["type"], decoded["address"]), ("witness_unknown", p2mr_address))
            self.log.info(f"DEVNET node {i} decodes {p2mr_address}: witness version 2, program = Merkle root {root[:16]}...")
        # A P2TR address holds a public key; a P2MR address holds no key at all.
        p2tr_program = old.validateaddress(test_rows[2][1])["witness_program"]
        assert_equal(p2tr_program, taproot_construct(self.keys.ec_xonly).output_pubkey.hex())
        assert self.keys.ec_xonly.hex() not in root and self.keys.pq1_pk.hex() not in root

        self.log.info("2. The old node pays to the P2MR address; every node confirms the payments")
        names = ["hybrid", "shrincs", "stateless", "2of3", "schnorr", "bad"]
        utxos = {name: self.fund(old) for name in names}
        self.sync_mempools()
        for node in self.nodes:
            assert_equal(len(node.getrawmempool()), len(names))
        block = self.generate(self.nodes[1], 1)[0]
        for node in self.nodes:
            txids = node.getblock(block)["tx"]
            assert all(f"{u.outpoint.hash:064x}" in txids for u in utxos.values())

        self.generate(self.nodes[0], ACTIVATION_HEIGHT - 1 - self.nodes[0].getblockcount())
        for node in upgraded:
            info = node.getdeploymentinfo()["deployments"]
            assert_equal((info["p2mr"]["active"], info["pqsig"]["active"]), (True, True))
        deployments = old.getdeploymentinfo()["deployments"]
        assert "p2mr" not in deployments and "pqsig" not in deployments
        self.log.info(f"DEVNET tip {ACTIVATION_HEIGHT - 1}: P2MR and leaf version 0xc2 rules apply from block {ACTIVATION_HEIGHT} on nodes 0-2; node 3 does not know them")

        self.log.info("3. Spends through each leaf of the one address relay between upgraded nodes")
        k = self.keys
        spend_2of3 = self.spend(utxos["2of3"], "2of3", lambda h: [
            self.sign_pq(h, k.pq2_sk, k.pq2_pk, 0), b"", self.sign_ec(h, PQ_ALGO_BIP340)])
        # The weakest leaf: the 2 of 3 spend alone gives the schnorr leaf's script and control block.
        schnorr_script, schnorr_control = rebuild_schnorr_leaf(spend_2of3)
        assert_equal(schnorr_script, self.tree.leaves["schnorr"].script)
        assert_equal(schnorr_control, p2mr_control_block(self.tree.leaves["schnorr"]))
        self.log.info("DEVNET weakest leaf: the 2 of 3 spend shows the Schnorr key and the schnorr leaf's whole path; the Schnorr spend below uses the path rebuilt from it")
        spends = {
            "hybrid Schnorr + SHRINCS (stateful)": self.spend(utxos["hybrid"], "hybrid", lambda h: [
                self.sign_pq(h, k.pq1_sk, k.pq1_pk, 0), self.sign_ec(h, PQ_ALGO_BIP340)]),
            "SHRINCS alone (stateful)": self.spend(utxos["shrincs"], "shrincs", lambda h: [
                self.sign_pq(h, k.pq1_sk, k.pq1_pk, 1)]),
            "SHRINCS alone (stateless, after a seed restore)": self.spend(utxos["stateless"], "shrincs", lambda h: [
                self.sign_pq(h, k.pq1_sk, k.pq1_pk, None)]),
            "2 of 3: Schnorr + second SHRINCS key": spend_2of3,
            "Schnorr in leaf version 0xc0, path rebuilt from the 2 of 3 spend": self.spend(utxos["schnorr"], "schnorr", lambda h: [
                self.sign_ec(h, 0)], control=schnorr_control),
        }
        leaf_of = dict(zip(spends, ["hybrid", "shrincs", "shrincs", "2of3", "schnorr"]))
        # Keys a spend through each leaf never shows: the other leaves stay hidden behind the Merkle path.
        hidden_keys = {"hybrid": [k.pq2_pk], "shrincs": [k.ec_xonly, k.pq2_pk], "2of3": [], "schnorr": [k.pq1_pk, k.pq2_pk]}
        for label, tx in spends.items():
            raw = tx.serialize()
            witness = tx.wit.vtxinwit[0].scriptWitness.stack
            self.log.info(f"DEVNET spend | {label} | weight {tx.get_weight()}, vsize {tx.get_vsize()} | witness items {[len(item) for item in witness]}")
            # The witness reveals one leaf script and a control block of 1 + 32 * 2 bytes (four leaves, depth 2).
            assert_equal(witness[-2], bytes(self.tree.leaves[leaf_of[label]].script))
            assert_equal(len(witness[-1]), 65)
            for key in hidden_keys[leaf_of[label]]:
                assert key not in raw
            assert_equal(self.mempool_result(old, tx)["reject-reason"], "bad-txns-nonstandard-inputs")
            self.nodes[0].sendrawtransaction(tx.serialize().hex(), 0)
        self.sync_mempools(upgraded)
        assert_equal(len(old.getrawmempool()), 0)
        self.log.info("DEVNET nodes 0-2 relayed all 5 spends; node 3 refused them in its mempool (non-standard for it)")
        block = self.generate(self.nodes[2], 1, sync_fun=self.no_op)[0]
        self.sync_blocks()
        for node in self.nodes:
            txids = node.getblock(block)["tx"]
            assert all(tx.txid_hex in txids for tx in spends.values())
        self.sync_all()
        self.log_tips("after the spends block")

        self.log.info("4. Soft-fork split: the old node mines a block with an invalid SHRINCS signature")
        bad = self.spend(utxos["bad"], "shrincs", lambda h: [self.sign_pq(h, k.pq1_sk, k.pq1_pk, 2)])
        stack = bad.wit.vtxinwit[0].scriptWitness.stack
        stack[0] = stack[0][:100] + bytes([stack[0][100] ^ 1]) + stack[0][101:]
        assert_equal(self.mempool_result(self.nodes[0], bad)["reject-reason"], "mempool-script-verify-flag-failed (Invalid SHRINCS signature)")
        honest_tip = self.nodes[0].getbestblockhash()
        bad_block = self.generateblock(old, output=self.wallet.get_address(), transactions=[bad.serialize().hex()], sync_fun=self.no_op)["hash"]
        assert_equal(old.getbestblockhash(), bad_block)
        self.wait_until(lambda: any(t["hash"] == bad_block and t["status"] == "invalid" for t in self.nodes[2].getchaintips()))
        for node in upgraded:
            assert_equal(node.getbestblockhash(), honest_tip)
        self.log.info(f"DEVNET node 3 accepted its block {bad_block[:16]}...; node 2 marked it invalid; nodes 0-2 stay on {honest_tip[:16]}...")

        self.log.info("Upgraded miners extend the valid chain; the old node follows it")
        self.generate(self.nodes[1], 2, sync_fun=self.no_op)
        self.sync_blocks()
        assert any(t["hash"] == bad_block and t["status"] == "valid-fork" for t in old.getchaintips())
        for node in self.nodes:
            assert node.gettxout(f"{utxos['bad'].outpoint.hash:064x}", utxos["bad"].outpoint.n) is not None
        self.sync_all()
        self.log.info("DEVNET node 3 reorganised onto the valid chain; the output the invalid block spent is unspent on all 4 nodes")
        self.log_tips("final")
        tips = {node.getbestblockhash() for node in self.nodes}
        assert_equal(len(tips), 1)


if __name__ == '__main__':
    P2MRPQDevnetTest(__file__).main()

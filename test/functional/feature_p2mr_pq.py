#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the regtest-only P2MR (BIP 360) and leaf version 0xc2 prototype (doc/p2mr-pq.md).

The node runs with -testactivationheight=p2mr@150 and -testactivationheight=pqsig@160.

- Before height 150 a P2MR output is anyone-can-spend, as for any unknown witness version:
  the mempool refuses P2MR spends, and blocks may hold any spend of one.
- From height 150 blocks enforce the P2MR rules, and the mempool accepts valid P2MR spends of
  leaf version 0xc0. Leaf version 0xc2 stays non-standard until pqsig activates.
- From height 160 the mempool and blocks accept leaf version 0xc2: BIP340, stateful and
  stateless SHRINCS, and a hybrid leaf that needs both. The reference SHRINCS code
  (test_framework/shrincs.py) makes the signatures, so the node's C++ verifier is checked
  against it.
- Policy refuses depth-zero leaves, unknown algorithm flags and annexes. Blocks may hold them.
  The depth-zero leaf names a SHRINCS key, and its spend carries no signature at all.
- A reused SHRINCS state lets anyone forge. The owner signs a payment and three fee bumps with
  one state. From those four public signatures alone, the test forges a fifth that pays someone
  else. The node accepts the forged replacement and mines it.
"""
from collections import namedtuple
import hashlib
import time

from test_framework.key import compute_xonly_pubkey, generate_privkey, sign_schnorr
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import (
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    LEAF_VERSION_TAPSCRIPT_PQ,
    OP_0,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    PQ_ALGO_BIP340,
    PQ_ALGO_SHRINCS,
    SIGHASH_DEFAULT,
    TaprootSignatureHash,
    p2mr_construct,
    p2mr_control_block,
)
from test_framework.shrincs import (
    FXMSS_HEIGHT,
    FXMSS_INDEX_BITS,
    FXMSS_SHAPE_UNBALANCED,
    H_msg_sf,
    WOTS_C_CHAIN_BITS,
    WOTS_C_CHAIN_COUNT,
    WOTS_C_CHAINS_SIZE,
    WOTS_C_CONSTANT_SUM,
    Err,
    WotsCGrind,
    ceildiv,
    shrincs_keygen,
    shrincs_sign,
    shrincs_verify,
    wots_c_chain_iter,
    wots_c_map_digest,
    zeros,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

P2MR_HEIGHT = 150
PQSIG_HEIGHT = 160
SHRINCS_CTX = b"bitcoin-tx"
AMOUNT = 1_000_000
FEE = 50_000  # sent with maxfeerate=0, and enough for the 5777-byte stateless signature
ALGO_UNKNOWN = 0x03
ATTACKER_SCRIPT = CScript([OP_0, bytes([0xaa] * 20)])
# The forgery from four signatures on one state needs about 2^18 grinds (median). This bound
# stops the test long before the merge run's time limit if that estimate is wrong.
MAX_FORGE_GRINDS = 2**26

Utxo = namedtuple("Utxo", "outpoint,txout")


def flip_bit(data, pos):
    return data[:pos] + bytes([data[pos] ^ 1]) + data[pos + 1:]


def forge_after_state_reuse(pubkey, signed, message):
    """Forge a stateful SHRINCS signature on message from signatures that reused one state.

    signed holds (signature, message) pairs made with one key and one state counter. The forger
    uses only public data: the public key, those signatures and the messages they sign.

    A stateful signature is a WOTS+C one-time signature. It shows each of its 32 hash chains at the
    position its digest picks, and anyone can hash a chain forward from there. Messages signed with
    one state show every chain from the lowest position any of them picked. So the forger grinds
    randomizers R and counters until every digit of the new message is at or above that lowest
    position and the digits sum to WOTS_C_CONSTANT_SUM, as the verifier requires. The leaf index
    and the authentication path are those of the reused state.

    Returns (signature, number of grinds).
    """
    pk_seed, sl_root, sf_root = pubkey[:16], pubkey[16:32], pubkey[32:48]
    first = signed[0][0]
    leaf_height = first[0]
    index_size = ceildiv(min(FXMSS_HEIGHT - leaf_height, FXMSS_INDEX_BITS), 8)
    index_bytes = first[17:17 + index_size]
    leaf_index = int.from_bytes(index_bytes)
    chains_at = 17 + index_size + 2  # after the indicator, R, the leaf index and the counter
    path_at = chains_at + WOTS_C_CHAINS_SIZE

    def bound(msg):
        return bytes([0, len(SHRINCS_CTX)]) + SHRINCS_CTX + sl_root + msg

    lows = [2**WOTS_C_CHAIN_BITS] * WOTS_C_CHAIN_COUNT
    nodes = [b""] * WOTS_C_CHAIN_COUNT
    for sig, msg in signed:
        # The same leaf and authentication path: these signatures share one state.
        assert_equal((sig[0], sig[17:17 + index_size], sig[path_at:]), (leaf_height, index_bytes, first[path_at:]))
        digest = H_msg_sf(sig[1:17], pk_seed, sf_root, leaf_height, leaf_index, bound(msg))
        digits = wots_c_map_digest(pk_seed, digest, leaf_height, leaf_index, int.from_bytes(sig[chains_at - 2:chains_at]))
        assert digits is not None
        for i, d in enumerate(digits):
            if d < lows[i]:
                lows[i], nodes[i] = d, sig[chains_at + 16 * i:chains_at + 16 * (i + 1)]

    # Byte j of a grind holds digits 2j (high nibble) and 2j+1 (low nibble), as base_2b reads them.
    reachable = [bytes((b >> 4) >= lows[2 * j] and (b & 15) >= lows[2 * j + 1] for b in range(256)) for j in range(16)]
    nibble_sum = [(b >> 4) + (b & 15) for b in range(256)]
    adrs = WotsCGrind(leaf_height, leaf_index).to_bytes()[:10]
    counters = [c.to_bytes(2) for c in range(2**16)]
    grinds = 0
    attempt = 0
    while True:
        r = hashlib.sha256(b"forger" + attempt.to_bytes(8)).digest()[:16]
        attempt += 1
        digest = H_msg_sf(r, pk_seed, sf_root, leaf_height, leaf_index, bound(message))
        midstate = hashlib.sha256(pk_seed + zeros(48) + adrs + digest + zeros(8))  # H_grind without the counter
        for counter, counter_bytes in enumerate(counters):
            h = midstate.copy()
            h.update(counter_bytes)
            hashed = h.digest()[:16]
            if all(reachable[j][b] for j, b in enumerate(hashed)) and sum(nibble_sum[b] for b in hashed) == WOTS_C_CONSTANT_SUM:
                digits = wots_c_map_digest(pk_seed, digest, leaf_height, leaf_index, counter)  # the reference's own check
                assert digits is not None
                chains = b"".join(wots_c_chain_iter(nodes[i], lows[i], digits[i], pk_seed, leaf_height, leaf_index, i)
                                  for i in range(WOTS_C_CHAIN_COUNT))
                return bytes([leaf_height]) + r + index_bytes + counter_bytes + chains + first[path_at:], grinds + counter + 1
        grinds += len(counters)
        assert grinds < MAX_FORGE_GRINDS, f"no forgery after {grinds} grinds"


class P2MRPQTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            f"-testactivationheight=p2mr@{P2MR_HEIGHT}",
            f"-testactivationheight=pqsig@{PQSIG_HEIGHT}",
        ]]

    def make_keys(self):
        self.ec_priv = generate_privkey()
        self.ec_xonly = compute_xonly_pubkey(self.ec_priv)[0]
        start = time.time()
        # Unbalanced stateful tree of depth 2: state counters 0, 1 and 2 sign statefully.
        key = shrincs_keygen(bytes(range(48)), bytes([FXMSS_SHAPE_UNBALANCED, 2]))
        assert not isinstance(key, Err)
        self.pq_sk, self.pq_pk = key
        self.log.info(f"SHRINCS key made by the reference code in {time.time() - start:.1f}s")

    def build_tree(self):
        ec_key = bytes([PQ_ALGO_BIP340]) + self.ec_xonly
        pq_key = bytes([PQ_ALGO_SHRINCS]) + self.pq_pk
        self.tree = p2mr_construct([
            ("c0", CScript([self.ec_xonly, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT),
            ("ec", CScript([ec_key, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_PQ),
            ("pq", CScript([pq_key, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_PQ),
            ("hybrid", CScript([ec_key, OP_CHECKSIGVERIFY, pq_key, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_PQ),
            ("unknown", CScript([bytes([ALGO_UNKNOWN]) + bytes(32), OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_PQ),
        ])
        # A tree of one leaf puts it at depth zero: BIP 360 spends it without running the script, so
        # its SHRINCS key protects nothing. Anyone who has seen the script can spend the coins.
        self.depth0_tree = p2mr_construct([("only", CScript([pq_key, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT_PQ)])
        assert_equal(p2mr_control_block(self.depth0_tree.leaves["only"]), bytes([LEAF_VERSION_TAPSCRIPT_PQ | 1]))

    def fund(self, script_pubkey):
        res = self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=script_pubkey, amount=AMOUNT)
        return Utxo(COutPoint(int(res["txid"], 16), res["sent_vout"]), res["tx"].vout[res["sent_vout"]])

    def spend(self, utxo, leaf_name=None, *, tree=None, sign=None, witness=None, annex=None, fee=FEE, dest=None):
        """A transaction spending utxo. sign(sighash_for) returns the witness items below the
        script, where sighash_for(key_version) is the signature hash for that key flag."""
        tree = tree or self.tree
        tx = CTransaction()
        tx.vin = [CTxIn(utxo.outpoint)]
        tx.vout = [CTxOut(utxo.txout.nValue - fee, dest if dest is not None else self.wallet.get_output_script())]
        tx.wit.vtxinwit = [CTxInWitness()]
        if witness is None:
            leaf = tree.leaves[leaf_name]

            def sighash_for(key_version):
                return self.leaf_sighash(tx, utxo, leaf, key_version, annex)
            items = sign(sighash_for) if sign else []
            witness = items + [bytes(leaf.script), p2mr_control_block(leaf)] + ([annex] if annex is not None else [])
        tx.wit.vtxinwit[0].scriptWitness.stack = witness
        return tx

    @staticmethod
    def leaf_sighash(tx, utxo, leaf, key_version, annex=None):
        # 0xffffffff: no OP_CODESEPARATOR was executed (as feature_taproot.py passes it).
        return TaprootSignatureHash(tx, [utxo.txout], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=leaf.script,
                                    leaf_ver=leaf.version, codeseparator_pos=0xffffffff, annex=annex, key_ver=key_version)

    def sign_ec(self, sighash_for, key_version):
        return sign_schnorr(self.ec_priv, sighash_for(key_version))

    def sign_pq(self, sighash_for, state):
        msg = sighash_for(PQ_ALGO_SHRINCS)
        sig = shrincs_sign(msg, SHRINCS_CTX, self.pq_sk, state, None)
        assert not isinstance(sig, Err)
        assert shrincs_verify(msg, sig, SHRINCS_CTX, self.pq_pk)
        return sig

    def check_mempool(self, tx, reason=None):
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex()], maxfeerate=0)[0]
        if reason is None:
            assert_equal(res["allowed"], True)
        else:
            assert_equal(res["allowed"], False)
            assert_equal(res["reject-reason"], reason)

    def mine_to_tip(self, height):
        node = self.nodes[0]
        self.generate(node, height - node.getblockcount())
        assert_equal(node.getblockcount(), height)

    def mine_block_with(self, txs):
        return self.generateblock(self.nodes[0], output=self.wallet.get_address(), transactions=[tx.serialize().hex() for tx in txs])["hash"]

    def check_block_rejected(self, tx, reason):
        node = self.nodes[0]
        tip = node.getbestblockhash()
        assert_raises_rpc_error(-25, f"TestBlockValidity failed: {reason}", self.generateblock, node,
                                output=self.wallet.get_address(), transactions=[tx.serialize().hex()], sync_fun=self.no_op)
        assert_equal(node.getbestblockhash(), tip)

    def check_deployments(self, p2mr_active, pqsig_active):
        info = self.nodes[0].getdeploymentinfo()["deployments"]
        assert_equal(info["p2mr"], {"type": "buried", "active": p2mr_active, "height": P2MR_HEIGHT})
        assert_equal(info["pqsig"], {"type": "buried", "active": pqsig_active, "height": PQSIG_HEIGHT})

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 101)
        self.make_keys()
        self.build_tree()

        self.log.info("Fund P2MR outputs before activation (creating them is standard)")
        names = ["pre", "garbage", "bad149", "bad150", "early", "stateful", "stateless", "hybrid", "tampered", "unknown", "annex", "reuse"]
        utxos = {name: self.fund(self.tree.scriptPubKey) for name in names}
        utxos["depth0"] = self.fund(self.depth0_tree.scriptPubKey)
        self.generate(node, 1)
        assert_equal(node.getblockcount(), 102)
        self.check_deployments(p2mr_active=False, pqsig_active=False)

        def sign_c0(sighash_for):
            return [self.sign_ec(sighash_for, 0)]

        def sign_c0_bad(sighash_for):
            return [flip_bit(self.sign_ec(sighash_for, 0), 0)]

        tx_pre = self.spend(utxos["pre"], "c0", sign=sign_c0)

        self.log.info("Before activation the mempool refuses P2MR spends")
        self.check_mempool(tx_pre, "bad-txns-nonstandard-inputs")

        self.log.info("Before activation a block may spend a P2MR output with any witness")
        self.mine_block_with([self.spend(utxos["garbage"], witness=[b"garbage"])])

        self.mine_to_tip(P2MR_HEIGHT - 2)
        self.log.info("At tip 148 the mempool still refuses P2MR spends, and block 149 may hold a bad signature")
        self.check_mempool(tx_pre, "bad-txns-nonstandard-inputs")
        self.mine_block_with([self.spend(utxos["bad149"], "c0", sign=sign_c0_bad)])
        assert_equal(node.getblockcount(), P2MR_HEIGHT - 1)
        self.check_deployments(p2mr_active=True, pqsig_active=False)

        self.log.info("Block 150 enforces P2MR: a bad signature makes it invalid")
        self.check_block_rejected(self.spend(utxos["bad150"], "c0", sign=sign_c0_bad), "block-script-verify-flag-failed (Invalid Schnorr signature)")

        self.log.info("The mempool accepts a valid 0xc0 P2MR spend from tip 149")
        node.sendrawtransaction(tx_pre.serialize().hex(), 0)

        self.log.info("Leaf version 0xc2 is still non-standard until pqsig activates")
        tx_early = self.spend(utxos["early"], "ec", sign=lambda sighash_for: [self.sign_ec(sighash_for, PQ_ALGO_BIP340)])
        self.check_mempool(tx_early, "bad-witness-nonstandard")
        block150 = self.generate(node, 1)[0]
        assert tx_pre.txid_hex in node.getblock(block150)["tx"]

        self.mine_to_tip(PQSIG_HEIGHT - 1)
        self.check_deployments(p2mr_active=True, pqsig_active=True)

        self.log.info("From tip 159 the mempool accepts leaf version 0xc2: BIP340, the same transaction as before")
        accepted = {"0xc2 BIP340": tx_early}
        self.check_mempool(tx_early)

        self.log.info("SHRINCS stateful signature (548 bytes) from the reference code")
        tx_stateful = self.spend(utxos["stateful"], "pq", sign=lambda sighash_for: [self.sign_pq(sighash_for, 0)])
        assert_equal(len(tx_stateful.wit.vtxinwit[0].scriptWitness.stack[0]), 548)
        accepted["0xc2 SHRINCS stateful"] = tx_stateful

        self.log.info("SHRINCS stateless signature (5777 bytes) from the reference code")
        start = time.time()
        tx_stateless = self.spend(utxos["stateless"], "pq", sign=lambda sighash_for: [self.sign_pq(sighash_for, None)])
        self.log.info(f"Stateless signature made in {time.time() - start:.1f}s")
        assert_equal(len(tx_stateless.wit.vtxinwit[0].scriptWitness.stack[0]), 5777)
        accepted["0xc2 SHRINCS stateless"] = tx_stateless

        self.log.info("Hybrid leaf: a BIP340 and a SHRINCS signature in one spend")
        tx_hybrid = self.spend(utxos["hybrid"], "hybrid",
                               sign=lambda sighash_for: [self.sign_pq(sighash_for, 1), self.sign_ec(sighash_for, PQ_ALGO_BIP340)])
        accepted["0xc2 hybrid BIP340 + SHRINCS stateful"] = tx_hybrid
        sizes = {"0xc0 BIP340": tx_pre} | accepted
        for label, tx in sizes.items():
            witness = tx.wit.vtxinwit[0].scriptWitness.stack
            self.log.info(f"Spend size, {label}: weight {tx.get_weight()}, vsize {tx.get_vsize()}, witness items {[len(item) for item in witness]}")
        for tx in accepted.values():
            self.check_mempool(tx)
            node.sendrawtransaction(tx.serialize().hex(), 0)

        self.log.info("A changed SHRINCS signature fails in the mempool and in a block")
        tx_tampered = self.spend(utxos["tampered"], "pq", sign=lambda sighash_for: [flip_bit(self.sign_pq(sighash_for, 2), 100)])
        self.check_mempool(tx_tampered, "mempool-script-verify-flag-failed (Invalid SHRINCS signature)")
        self.check_block_rejected(tx_tampered, "block-script-verify-flag-failed (Invalid SHRINCS signature)")

        self.log.info("Policy refuses unknown algorithm flags, annexes and depth-zero leaves")
        tx_unknown = self.spend(utxos["unknown"], "unknown", sign=lambda sighash_for: [b"\x01"])
        self.check_mempool(tx_unknown, "mempool-script-verify-flag-failed (Public key version reserved for soft-fork upgrades)")
        tx_annex = self.spend(utxos["annex"], "ec", annex=b"\x50\x01", sign=lambda sighash_for: [self.sign_ec(sighash_for, PQ_ALGO_BIP340)])
        self.check_mempool(tx_annex, "bad-witness-nonstandard")
        tx_depth0 = self.spend(utxos["depth0"], "only", tree=self.depth0_tree)
        self.check_mempool(tx_depth0, "mempool-script-verify-flag-failed (P2MR depth-zero leaf spends need no signature, so they are non-standard)")

        self.log.info("Block 160 may hold them: they follow the consensus rules")
        # The depth-zero spend is only the script and the 1-byte control block: no signature,
        # although its leaf names a SHRINCS key.
        assert_equal([len(item) for item in tx_depth0.wit.vtxinwit[0].scriptWitness.stack], [len(self.depth0_tree.leaves["only"].script), 1])
        self.mine_block_with([tx_unknown, tx_annex, tx_depth0])
        assert_equal(node.getblockcount(), PQSIG_HEIGHT)

        self.log.info("Block 161 confirms the mempool's 0xc2 spends")
        block161 = self.generate(node, 1)[0]
        assert_equal(node.getrawmempool(), [])
        block_txids = node.getblock(block161)["tx"]
        for tx in accepted.values():
            assert tx.txid_hex in block_txids

        self.log.info("A reused SHRINCS state lets anyone forge: the owner signs a payment and three fee bumps with state 2")
        bumps = []
        for n in range(4):
            tx = self.spend(utxos["reuse"], "pq", fee=FEE + 10_000 * n, sign=lambda sighash_for: [self.sign_pq(sighash_for, 2)])
            node.sendrawtransaction(tx.serialize().hex(), 0)  # each fee bump replaces the one before
            bumps.append(tx)
        assert_equal(node.getrawmempool(), [bumps[-1].txid_hex])
        # All an attacker needs: the four public signatures and the transactions they sign.
        leaf = self.tree.leaves["pq"]
        public = [(tx.wit.vtxinwit[0].scriptWitness.stack[0], self.leaf_sighash(tx, utxos["reuse"], leaf, PQ_ALGO_SHRINCS)) for tx in bumps]
        forged = {}

        def forge(sighash_for):
            forged["sig"], forged["grinds"] = forge_after_state_reuse(self.pq_pk, public, sighash_for(PQ_ALGO_SHRINCS))
            return [forged["sig"]]
        start = time.time()
        tx_theft = self.spend(utxos["reuse"], "pq", fee=FEE + 40_000, dest=ATTACKER_SCRIPT, sign=forge)
        self.log.info(f"FORGERY made after {forged['grinds']} grinds in {time.time() - start:.1f}s, from 4 public signatures on one state")
        assert forged["sig"] not in [sig for sig, _ in public]
        assert shrincs_verify(self.leaf_sighash(tx_theft, utxos["reuse"], leaf, PQ_ALGO_SHRINCS), forged["sig"], SHRINCS_CTX, self.pq_pk)
        node.sendrawtransaction(tx_theft.serialize().hex(), 0)  # the forgery replaces the owner's last fee bump
        assert_equal(node.getrawmempool(), [tx_theft.txid_hex])
        block_theft = self.generate(node, 1)[0]
        assert tx_theft.txid_hex in node.getblock(block_theft)["tx"]
        assert_equal(node.getrawtransaction(tx_theft.txid_hex, True, block_theft)["vout"][0]["scriptPubKey"]["hex"], ATTACKER_SCRIPT.hex())

        self.log.info("Without -testactivationheight the deployments never activate and stay hidden")
        self.restart_node(0, extra_args=[])
        assert_equal(node.getblockcount(), PQSIG_HEIGHT + 2)
        deployments = node.getdeploymentinfo()["deployments"]
        assert "p2mr" not in deployments and "pqsig" not in deployments


if __name__ == '__main__':
    P2MRPQTest(__file__).main()

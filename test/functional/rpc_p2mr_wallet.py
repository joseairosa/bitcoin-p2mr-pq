#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test mr() descriptors and P2MR PSBTs through the node's RPCs (doc/p2mr-wallet/).

The node runs no wallet: descriptors and PSBTs go through getdescriptorinfo, deriveaddresses,
createpsbt, converttopsbt, utxoupdatepsbt, descriptorprocesspsbt, combinepsbt, analyzepsbt,
finalizepsbt and decodepsbt. The expected values come from src/test/data/p2mr_descriptors.json,
which the Python reference (test_framework/p2mr_wallet.py) wrote. Python makes no SHRINCS key
here: it signs and checks signatures with the keys of the vectors.

- Each regtest vector gives the reference's public form, checksum and address. The mainnet
  vector's sprv keys are refused on regtest, and its public form gives the same script.
- Invalid descriptors are refused, and no error quotes a secret key.
- Each regtest vector with secret keys is funded and spent. Python checks every signature of
  each witness, and that the node used the leaf with the smallest witness it could sign.
- Two signers of a 2-of-3 SHRINCS leaf sign separate copies, and combinepsbt joins them. The
  PSBT also describes its mr() output.
- The hybrid leaf (BIP 340 and SHRINCS) is used when the SHRINCS backup key is not available.
- An external signer (Python) adds a stateful SHRINCS signature as PSBT_IN_PQ_SCRIPT_SIG, and
  the node finalizes it. A changed signature never finalizes, and neither do forged control
  blocks.
- SIGHASH_ALL sets the PSBT's sighash field and adds a hashtype byte to each signature.
"""
from collections import namedtuple
from decimal import Decimal
import json
import os
import re

from test_framework.authproxy import JSONRPCException
from test_framework.descriptors import descsum_create
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    tx_from_hex,
)
from test_framework.p2mr_wallet import (
    FLAG_SHRINCS,
    PSBT_IN_PQ_SCRIPT_SIG,
    SHRINCS_PUBKEY_SIZE,
    SHRINCS_STATELESS_SIG_SIZE,
    element_size,
    leaf_sighash,
    shrincs_sig_size,
    sign_shrincs,
    verify_leaf_signature,
)
from test_framework.psbt import PSBT, PSBT_IN_TAP_LEAF_SCRIPT
from test_framework.script import CScript, CScriptNum, LEAF_VERSION_TAPSCRIPT_PQ
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error
from test_framework.wallet import MiniWallet
from test_framework.wallet_util import generate_keypair

P2MR_HEIGHT = 150
PQSIG_HEIGHT = 160
AMOUNT = 1_000_000
FEE = 50_000
SCHNORR_SIG_SIZE = 64
LEAF_FUNCS = ("pk", "multi_a", "sortedmulti_a")
PUNCTUATION = ("(", ")", "{", "}", ",")
# An error quotes a secret key if it holds any 16 characters of it in a row.
QUOTE_WINDOW = 16

Utxo = namedtuple("Utxo", "txid,vout,txout")


def desc_tokens(text):
    """A descriptor without its checksum, cut into punctuation, function names, thresholds and keys."""
    return [token for token in re.split(r"([(){},])", text.split("#")[0]) if token]


def is_key(token):
    return token not in PUNCTUATION and token != "mr" and token not in LEAF_FUNCS and not token.isdigit()


def key_body(token):
    """The key of a key expression, without its origin and its derivation steps."""
    return token.split("]")[-1].split("/")[0]


def is_shrincs_public(token):
    body = key_body(token)
    return len(body) == 2 * SHRINCS_PUBKEY_SIZE and all(c in "0123456789abcdef" for c in body)


def mix(vec, private_keys):
    """The vector's descriptor with the private form of the keys at the positions in private_keys,
    and the public form of every other key."""
    public, private = desc_tokens(vec["public"]), desc_tokens(vec["private"])
    assert_equal(len(public), len(private))
    out, position = [], 0
    for pub, prv in zip(public, private):
        if is_key(pub):
            out.append(prv if position in private_keys else pub)
            position += 1
        else:
            assert_equal(pub, prv)
            out.append(pub)
    return descsum_create("".join(out))


def leaf_specs(vec):
    """Each leaf of the vector, in order: its threshold and its keys. A key is (position in the
    descriptor, whether it is a SHRINCS key, whether the private descriptor has its secret)."""
    public, private = desc_tokens(vec["public"]), desc_tokens(vec["private"] or vec["public"])
    specs, position, i = [], 0, 0
    while i < len(public):
        if public[i] in LEAF_FUNCS:
            func = public[i]
            assert_equal(public[i + 1], "(")
            i += 2
            threshold = 1
            if func != "pk":
                threshold = int(public[i])
                i += 2  # the threshold and its comma
            keys = []
            while public[i] != ")":
                if public[i] != ",":
                    keys.append((position, is_shrincs_public(public[i]), private[i] != public[i]))
                    position += 1
                i += 1
            specs.append((threshold, keys))
        i += 1
    assert_equal(len(specs), len(vec["leaves"]))
    return specs


def smallest_witness(vec):
    """Bytes of the smallest witness the private descriptor can sign (each item with its length
    prefix): the leaf the node must use. SHRINCS keys sign statelessly."""
    best = None
    for (threshold, keys), leaf in zip(leaf_specs(vec), vec["leaves"]):
        sizes = sorted(element_size(SHRINCS_STATELESS_SIG_SIZE if shrincs else SCHNORR_SIG_SIZE)
                       for _, shrincs, secret in keys if secret)
        if len(sizes) < threshold:
            continue
        size = (sum(sizes[:threshold]) + (len(keys) - threshold) * element_size(0) +
                element_size(len(leaf["script"]) // 2) + element_size(len(leaf["control_block"]) // 2))
        best = size if best is None else min(best, size)
    return best


def leaf_keys(script):
    """The keys of a pk(), multi_a() or sortedmulti_a() leaf script, in script order, and its
    threshold."""
    ops = list(CScript(script))
    keys = [op for op in ops if isinstance(op, bytes) and len(op) in (32, 33, 1 + SHRINCS_PUBKEY_SIZE)]
    if len(ops) == 2:  # <key> OP_CHECKSIG
        return keys, 1
    threshold = ops[-2]  # <key> OP_CHECKSIG <key> OP_CHECKSIGADD ... <threshold> OP_NUMEQUAL
    return keys, threshold if isinstance(threshold, int) else CScriptNum.decode(threshold)


def witness_stack(tx):
    return tx.wit.vtxinwit[0].scriptWitness.stack


def quotes(message, secret):
    return any(secret[i:i + QUOTE_WINDOW] in message for i in range(len(secret) - QUOTE_WINDOW + 1))


def with_input_fields(base64, fields):
    """The PSBT with these raw fields set in input 0 (a None value removes the field)."""
    psbt = PSBT.from_base64(base64)
    for key, value in fields.items():
        if value is None:
            del psbt.i[0].map[key]
        else:
            psbt.i[0].map[key] = value
    return psbt.to_base64()


class P2MRWalletRPCTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            f"-testactivationheight=p2mr@{P2MR_HEIGHT}",
            f"-testactivationheight=pqsig@{PQSIG_HEIGHT}",
        ]]

    def vector(self, comment):
        found = [vec for vec in self.valid if vec["comment"].startswith(comment)]
        assert_equal(len(found), 1)
        return found[0]

    def rpc_error(self, code, method, *args):
        """Call an RPC that must fail with this code, and return its message."""
        try:
            method(*args)
        except JSONRPCException as e:
            assert_equal(e.error["code"], code)
            return e.error["message"]
        raise AssertionError("the call did not fail")

    def fund(self, script_pubkeys):
        """One confirmed output of AMOUNT for each script."""
        utxos = []
        for n, script_pubkey in enumerate(script_pubkeys):
            script = bytes.fromhex(script_pubkey)
            res = self.wallet.send_to(from_node=self.node, scriptPubKey=script, amount=AMOUNT)
            utxos.append(Utxo(res["txid"], res["sent_vout"], CTxOut(AMOUNT, script)))
            if n % 10 == 9:
                self.generate(self.node, 1)
        self.generate(self.node, 1)
        return utxos

    def new_psbt(self, utxo, address=None):
        """A PSBT that spends utxo to address, less FEE."""
        address = address or self.wallet.get_address()
        return self.node.createpsbt([{"txid": utxo.txid, "vout": utxo.vout}],
                                    [{address: Decimal(utxo.txout.nValue - FEE) / COIN}])

    def mine(self, txids):
        block = self.node.getblock(self.generate(self.node, 1)[0])
        assert set(txids) <= set(block["tx"])

    def check_updated_input(self, vec, inp):
        """utxoupdatepsbt with the public descriptor gives the output's leaves and the origins of
        its SHRINCS keys, and no Taproot key path data."""
        assert_equal(inp["witness_utxo"]["scriptPubKey"]["hex"], vec["script_pubkey"])
        for field in ("taproot_internal_key", "taproot_merkle_root", "taproot_key_path_sig",
                      "pq_script_path_sigs", "final_scriptwitness"):
            assert field not in inp, field
        leaves = {}
        for leaf in vec["leaves"]:
            leaves.setdefault((leaf["script"], leaf["leaf_version"]), set()).add(leaf["control_block"])
        assert_equal({(s["script"], s["leaf_ver"]): set(s["control_blocks"]) for s in inp["taproot_scripts"]}, leaves)
        expected = {}
        for key in vec["shrincs_keys"]:
            flagged = bytes([FLAG_SHRINCS]) + bytes.fromhex(key["pubkey"])
            hashes = {leaf["leaf_hash"] for leaf in vec["leaves"] if flagged in leaf_keys(bytes.fromhex(leaf["script"]))[0]}
            expected[key["pubkey"]] = ("shrincs", key["fingerprint"], key["path"], hashes)
        got = {d["pubkey"]: (d["algorithm"], d["master_fingerprint"], d["path"], set(d["leaf_hashes"]))
               for d in inp.get("pq_key_derivations", [])}
        assert_equal(got, expected)

    def check_witness(self, vec, tx, spent_outputs):
        """Check input 0's witness against the vector: a leaf of its tree with its control block,
        and exactly the leaf's threshold of valid signatures. Returns the leaf and the witness
        bytes (each item with its length prefix)."""
        stack = witness_stack(tx)
        script, control_block = stack[-2], stack[-1]
        found = [leaf for leaf in vec["leaves"] if leaf["script"] == script.hex() and leaf["control_block"] == control_block.hex()]
        assert_equal(len(found), 1)
        keys, threshold = leaf_keys(script)
        sigs = stack[:-2]
        assert_equal(len(sigs), len(keys))
        signed = 0
        for i, key in enumerate(keys):
            # The first key's signature is the top stack item, so the last witness item.
            sig = sigs[len(keys) - 1 - i]
            if sig:
                assert verify_leaf_signature(key, found[0]["leaf_version"], sig, tx, spent_outputs, 0, script)
                signed += 1
        assert_equal(signed, threshold)
        size = sum(element_size(len(item)) for item in stack)
        assert size <= vec["max_sat_weight"]
        assert len(stack) <= vec["max_sat_elems"]
        return found[0], size

    def run_test(self):
        self.node = self.nodes[0]
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, 200)  # past PQSIG_HEIGHT, with mature coins
        path = os.path.join(self.config["environment"]["SRCDIR"], "src", "test", "data", "p2mr_descriptors.json")
        with open(path, encoding="utf8") as f:
            vectors = json.load(f)
        self.valid = vectors["valid"]

        self.test_descriptors()
        self.test_descriptor_errors(vectors["invalid"])
        self.test_spends()
        change = self.test_two_signers()
        self.test_hybrid_leaf(change)
        self.test_external_signer()
        self.test_sighash_all()

    def test_descriptors(self):
        self.log.info("getdescriptorinfo and deriveaddresses agree with the Python reference")
        checked = 0
        for vec in self.valid:
            if vec["chain"] != "regtest":
                continue
            info = self.node.getdescriptorinfo(vec["desc"])
            assert_equal(info["descriptor"], vec["public"])
            assert_equal(info["checksum"], descsum_create(vec["desc"].split("#")[0])[-8:])
            assert_equal(info["isrange"], False)
            assert_equal(info["issolvable"], True)
            assert_equal(info["hasprivatekeys"], bool(vec["private"]))
            assert_equal(self.node.getdescriptorinfo(vec["public"])["descriptor"], vec["public"])
            assert_equal(self.node.deriveaddresses(vec["public"]), [vec["address"]])
            address = self.node.validateaddress(vec["address"])
            assert_equal(address["scriptPubKey"], vec["script_pubkey"])
            assert_equal(address["witness_version"], 2)
            checked += 1
        assert_greater_than(checked, 10)

        self.log.info("Keys of another network are refused, and the public form gives the same script")
        checked = 0
        for vec in self.valid:
            if vec["chain"] != "main":
                continue
            secrets = [key_body(t) for t in desc_tokens(vec["desc"]) if is_key(t) and key_body(t).startswith("sprv")]
            assert secrets
            message = self.rpc_error(-5, self.node.getdescriptorinfo, vec["desc"])
            assert "another network" in message, message
            assert not any(quotes(message, secret) for secret in secrets), message
            program = bytes.fromhex(vec["script_pubkey"])[2:]
            assert_equal(self.node.deriveaddresses(vec["public"]), [encode_segwit_address("bcrt", 2, program)])
            checked += 1
        assert_equal(checked, 1)

    def test_descriptor_errors(self, invalid):
        self.log.info("Invalid descriptors are refused, and no error quotes a secret key")
        checked = 0
        for vec in invalid:
            if vec["chain"] != "regtest":
                continue
            for method in (self.node.getdescriptorinfo, self.node.deriveaddresses):
                message = self.rpc_error(-5, method, vec["desc"])
                assert message
                assert not any(quotes(message, secret) for secret in vec["secrets"]), message
            checked += 1
        assert_greater_than(checked, 20)
        # The PSBT RPCs read descriptors with the same parser.
        vec = next(v for v in invalid if v["chain"] == "regtest" and v["secrets"])
        psbt = self.node.createpsbt([{"txid": "00" * 32, "vout": 0}], [{self.wallet.get_address(): 1}])
        message = self.rpc_error(-5, self.node.descriptorprocesspsbt, psbt, [vec["desc"]])
        assert not any(quotes(message, secret) for secret in vec["secrets"]), message

    def test_spends(self):
        self.log.info("Spend each regtest vector with secret keys: the node signs the leaf with the smallest witness")
        vectors = [vec for vec in self.valid if vec["chain"] == "regtest" and vec["private"]]
        utxos = self.fund([vec["script_pubkey"] for vec in vectors])
        txids = []
        for vec, utxo in zip(vectors, utxos):
            self.log.debug(vec["comment"])
            psbt = self.node.utxoupdatepsbt(self.new_psbt(utxo), [vec["public"]])
            self.check_updated_input(vec, self.node.decodepsbt(psbt)["inputs"][0])
            signed = self.node.descriptorprocesspsbt(psbt=psbt, descriptors=[vec["private"]])
            assert signed["complete"], vec["comment"]
            tx = tx_from_hex(signed["hex"])
            _, size = self.check_witness(vec, tx, [utxo.txout])
            assert_equal(size, smallest_witness(vec))
            txids.append(self.node.sendrawtransaction(signed["hex"]))
        assert_greater_than(len(txids), 10)
        self.mine(txids)

    def test_two_signers(self):
        self.log.info("Two signers of a 2-of-3 SHRINCS leaf sign separate copies, and combinepsbt joins them")
        vec = self.vector("2 of 3 SHRINCS keys")
        change = self.vector("hybrid AND")
        [utxo] = self.fund([vec["script_pubkey"]])
        psbt = self.node.utxoupdatepsbt(self.new_psbt(utxo, change["address"]), [vec["public"], change["public"]])

        # The output to the hybrid descriptor is described too: its tree and its SHRINCS keys. The
        # node writes the tree depth first from right to left, as it does for Taproot
        # (TaprootBuilder::GetTreeTuples), and the vector lists it from left to right.
        out = self.node.decodepsbt(psbt)["outputs"][0]
        assert_equal([(t["depth"], t["leaf_ver"], t["script"]) for t in out["taproot_tree"]],
                     [(leaf["depth"], leaf["leaf_version"], leaf["script"]) for leaf in reversed(change["leaves"])])
        assert "taproot_internal_key" not in out
        assert_equal({d["pubkey"] for d in out["pq_key_derivations"]}, {k["pubkey"] for k in change["shrincs_keys"]})

        multi = [keys for threshold, keys in leaf_specs(vec) if threshold == 2]
        assert_equal(len(multi), 1)
        pubkeys = [key_body(t) for t in desc_tokens(vec["public"]) if is_key(t)]
        signers = [multi[0][0][0], multi[0][2][0]]  # the first and the third key of the leaf
        copies = []
        for signer in signers:
            res = self.node.descriptorprocesspsbt(psbt=psbt, descriptors=[mix(vec, {signer})])
            assert not res["complete"]
            sigs = self.node.decodepsbt(res["psbt"])["inputs"][0]["pq_script_path_sigs"]
            assert_equal([s["pubkey"] for s in sigs], [pubkeys[signer]])
            assert_equal(len(sigs[0]["sig"]) // 2, SHRINCS_STATELESS_SIG_SIZE)
            assert not self.node.finalizepsbt(res["psbt"])["complete"]
            copies.append(res["psbt"])
        combined = self.node.combinepsbt(copies)
        assert_equal(len(self.node.decodepsbt(combined)["inputs"][0]["pq_script_path_sigs"]), 2)
        assert_equal(self.node.analyzepsbt(combined)["next"], "finalizer")
        final = self.node.finalizepsbt(combined)
        assert final["complete"]
        tx = tx_from_hex(final["hex"])
        self.check_witness(vec, tx, [utxo.txout])
        # The third key's signature, an empty item for the second key, the first key's signature.
        assert_equal([len(item) for item in witness_stack(tx)[:3]], [SHRINCS_STATELESS_SIG_SIZE, 0, SHRINCS_STATELESS_SIG_SIZE])
        txid = self.node.sendrawtransaction(final["hex"])
        self.mine([txid])
        return Utxo(txid, 0, CTxOut(utxo.txout.nValue - FEE, bytes.fromhex(change["script_pubkey"])))

    def test_hybrid_leaf(self, utxo):
        self.log.info("Without the SHRINCS backup key, the signer uses the hybrid leaf: a BIP 340 and a SHRINCS signature")
        vec = self.vector("hybrid AND")
        specs = leaf_specs(vec)
        backup = {position for threshold, keys in specs if len(keys) == 1 for position, _, _ in keys}
        everything = {position for _, keys in specs for position, _, _ in keys}
        assert_equal(len(backup), 1)
        psbt = self.node.utxoupdatepsbt(self.new_psbt(utxo), [vec["public"]])
        res = self.node.descriptorprocesspsbt(psbt=psbt, descriptors=[mix(vec, everything - backup)])
        assert res["complete"]
        tx = tx_from_hex(res["hex"])
        leaf, _ = self.check_witness(vec, tx, [utxo.txout])
        assert_equal(leaf["leaf_version"], LEAF_VERSION_TAPSCRIPT_PQ)
        assert_equal(sorted(len(item) for item in witness_stack(tx)[:-2]), [SCHNORR_SIG_SIZE, SHRINCS_STATELESS_SIG_SIZE])
        self.mine([self.node.sendrawtransaction(res["hex"])])

    def test_external_signer(self):
        self.log.info("An external signer adds a stateful SHRINCS signature, and the node finalizes it")
        vec = self.vector("two SHRINCS keys, private form")
        [utxo] = self.fund([vec["script_pubkey"]])
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(utxo.txid, 16), utxo.vout), b"", 0xfffffffd)]
        destination = bytes.fromhex(self.node.validateaddress(self.wallet.get_address())["scriptPubKey"])
        tx.vout = [CTxOut(AMOUNT - FEE, destination)]
        tx.nLockTime = 0
        psbt = self.node.utxoupdatepsbt(self.node.converttopsbt(tx.serialize().hex()), [vec["public"]])

        key = vec["shrincs_keys"][0]
        flagged = bytes([FLAG_SHRINCS]) + bytes.fromhex(key["pubkey"])
        leaf = next(leaf for leaf in vec["leaves"] if flagged in leaf_keys(bytes.fromhex(leaf["script"]))[0])
        sighash = leaf_sighash(tx, [utxo.txout], 0, bytes.fromhex(leaf["script"]), LEAF_VERSION_TAPSCRIPT_PQ, FLAG_SHRINCS)
        sig = sign_shrincs(sighash, bytes.fromhex(key["seckey"]), 0)
        assert_equal(len(sig), shrincs_sig_size(sig[0]))
        assert_greater_than(SHRINCS_STATELESS_SIG_SIZE, len(sig))
        sig_key = bytes([PSBT_IN_PQ_SCRIPT_SIG]) + flagged + bytes.fromhex(leaf["leaf_hash"])

        self.log.info("A PQ signature of the wrong size is refused when the PSBT is read")
        assert_raises_rpc_error(-22, "Input PQ script signature has the wrong size",
                                self.node.decodepsbt, with_input_fields(psbt, {sig_key: sig[:-1]}))
        assert_raises_rpc_error(-22, "Input PQ script signature has a SIGHASH_DEFAULT hashtype byte",
                                self.node.decodepsbt, with_input_fields(psbt, {sig_key: sig + b"\x00"}))

        self.log.info("A changed signature is kept in the PSBT, but never finalizes")
        changed = bytearray(sig)
        changed[len(changed) // 2] ^= 1
        changed_psbt = with_input_fields(psbt, {sig_key: bytes(changed)})
        assert_equal(self.node.decodepsbt(changed_psbt)["inputs"][0]["pq_script_path_sigs"][0]["sig"], changed.hex())
        assert not self.node.finalizepsbt(changed_psbt)["complete"]

        signed = with_input_fields(psbt, {sig_key: sig})
        assert_equal(self.node.decodepsbt(signed)["inputs"][0]["pq_script_path_sigs"],
                     [{"algorithm": "shrincs", "pubkey": key["pubkey"], "leaf_hash": leaf["leaf_hash"], "sig": sig.hex()}])
        analysis = self.node.analyzepsbt(signed)
        assert_equal(analysis["next"], "finalizer")
        assert_equal(analysis["fee"], Decimal(FEE) / COIN)
        final = self.node.finalizepsbt(signed)
        assert final["complete"]
        final_tx = tx_from_hex(final["hex"])
        assert_equal(witness_stack(final_tx)[0], sig)
        self.check_witness(vec, final_tx, [utxo.txout])

        self.log.info("analyzepsbt sizes an unsigned P2MR input with a stateless SHRINCS signature, the largest kind")
        estimate = self.node.analyzepsbt(psbt)
        # Bitcoin Core lists only ECDSA keys as missing signatures (CreateSig() in
        # src/script/sign.cpp). So it names the updater as the next role for an input that lacks only
        # Schnorr or SHRINCS signatures, in Taproot as in P2MR. The Taproot check is below.
        assert_equal(estimate["next"], "updater")
        assert_equal(estimate["fee"], Decimal(FEE) / COIN)
        # The final witness with a stateless signature in place of the stateful one. Both leaves of
        # this vector are pk() leaves of 51 bytes at depth 1, so either leaf gives this size.
        weight = self.node.decoderawtransaction(final["hex"])["weight"]
        weight += element_size(SHRINCS_STATELESS_SIG_SIZE) - element_size(len(sig))
        assert_equal(estimate["estimated_vsize"], (weight + 3) // 4)
        # Once the signature is in, Bitcoin Core v32.1 gives no size estimate. Its estimate pass
        # checks the input again without the spent outputs, which a BIP 341 signature hash needs (the
        # Schnorr and SHRINCS checks in src/script/interpreter.cpp), and then takes it as unsigned.
        assert "estimated_vsize" not in analysis

        self.log.info("A Taproot input gives the same analysis")
        tr_wif, _ = generate_keypair(wif=True)
        tr_private = descsum_create(f"tr({tr_wif})")
        tr_public = self.node.getdescriptorinfo(tr_private)["descriptor"]
        [tr_utxo] = self.fund([self.node.validateaddress(self.node.deriveaddresses(tr_public)[0])["scriptPubKey"]])
        tr_psbt = self.node.utxoupdatepsbt(self.new_psbt(tr_utxo), [tr_public])
        tr_estimate = self.node.analyzepsbt(tr_psbt)
        assert_equal(tr_estimate["next"], "updater")
        assert "estimated_vsize" in tr_estimate
        tr_signed = self.node.descriptorprocesspsbt(psbt=tr_psbt, descriptors=[tr_private], finalize=False)
        assert not tr_signed["complete"]
        tr_analysis = self.node.analyzepsbt(tr_signed["psbt"])
        assert_equal(tr_analysis["next"], "finalizer")
        assert "estimated_vsize" not in tr_analysis

        self.log.info("Forged control blocks from an updater are never used")
        forged = PSBT.from_base64(signed)
        entries = {}
        for field in list(forged.i[0].map):
            if isinstance(field, bytes) and field[0] == PSBT_IN_TAP_LEAF_SCRIPT:
                control_block = bytearray(field[1:])
                control_block[1] ^= 1  # a sibling hash
                entries[bytes([PSBT_IN_TAP_LEAF_SCRIPT]) + bytes(control_block)] = forged.i[0].map.pop(field)
        assert_equal(len(entries), len(vec["leaves"]))
        forged.i[0].map.update(entries)
        forged_psbt = forged.to_base64()
        assert not self.node.finalizepsbt(forged_psbt)["complete"]
        # A signer with the descriptor uses its own control blocks, and the external signature.
        res = self.node.descriptorprocesspsbt(psbt=forged_psbt, descriptors=[vec["private"]])
        assert res["complete"]
        assert_equal(res["hex"], final["hex"])
        self.mine([self.node.sendrawtransaction(final["hex"])])

    def test_sighash_all(self):
        self.log.info("SIGHASH_ALL is written to the PSBT, and each SHRINCS signature carries the hashtype byte")
        vec = self.vector("two SHRINCS keys, private form")
        [utxo] = self.fund([vec["script_pubkey"]])
        psbt = self.node.utxoupdatepsbt(self.new_psbt(utxo), [vec["public"]])
        res = self.node.descriptorprocesspsbt(psbt=psbt, descriptors=[vec["private"]], sighashtype="ALL", finalize=False)
        assert not res["complete"]
        inp = self.node.decodepsbt(res["psbt"])["inputs"][0]
        assert_equal(inp["sighash"], "ALL")
        # The signer signs with every key it has, in every leaf.
        assert_equal(len(inp["pq_script_path_sigs"]), len(vec["shrincs_keys"]))
        for sig in inp["pq_script_path_sigs"]:
            assert_equal(len(sig["sig"]) // 2, SHRINCS_STATELESS_SIG_SIZE + 1)
            assert sig["sig"].endswith("01")
        assert_raises_rpc_error(-22, "Specified sighash value does not match value stored in PSBT",
                                self.node.descriptorprocesspsbt, res["psbt"], [vec["private"]], "NONE")
        final = self.node.finalizepsbt(res["psbt"])
        assert final["complete"]
        tx = tx_from_hex(final["hex"])
        self.check_witness(vec, tx, [utxo.txout])
        assert_equal(witness_stack(tx)[0][-1], 1)
        self.mine([self.node.sendrawtransaction(final["hex"])])


if __name__ == '__main__':
    P2MRWalletRPCTest(__file__).main()

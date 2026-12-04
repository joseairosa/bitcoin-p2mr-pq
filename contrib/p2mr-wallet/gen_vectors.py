#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test vectors for the P2MR wallet drafts in doc/p2mr-wallet/.

Writes three files from test/functional/test_framework/p2mr_wallet.py, which follows the
drafts and shares no code with the C++:

    src/test/data/shrincs_derivation.json   (shrincs-derivation.md)
    src/test/data/p2mr_descriptors.json     (mr-descriptors.md)
    src/test/data/p2mr_psbt.json            (p2mr-psbt.md)

Run it from the repository root, with no node:

    python3 contrib/p2mr-wallet/gen_vectors.py

SHRINCS key generation in Python takes seconds per key, so a run takes a few minutes. It
checks every signature it writes, and it checks that each finished witness spends its output
under the Python signature rules.
"""

import base64
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "test", "functional"))

from test_framework import p2mr_wallet as w  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, sha256  # noqa: E402
from test_framework.psbt import (  # noqa: E402
    PSBT,
    PSBTMap,
    PSBT_GLOBAL_UNSIGNED_TX,
    PSBT_IN_SIGHASH_TYPE,
    PSBT_IN_WITNESS_UTXO,
    PSBT_OUT_TAP_TREE,
)
from test_framework.wallet_util import bytes_to_wif  # noqa: E402

PSBT_IN_TAP_SCRIPT_SIG = 0x14
PSBT_IN_TAP_LEAF_SCRIPT = 0x15
PSBT_IN_TAP_BIP32_DERIVATION = 0x16
PSBT_OUT_TAP_BIP32_DERIVATION = 0x07

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src", "test", "data")

# Seeds. The first is BIP 39's first English vector ("abandon" x 11, "about", passphrase
# "TREZOR"); the other two are the seeds of BIP 32's test vectors 1 and 2.
TREZOR_SEED = w.bip39_seed("abandon " * 11 + "about", "TREZOR")
assert TREZOR_SEED.hex() == ("c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e534955"
                             "31f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04")
SEED_1 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
SEED_2 = bytes.fromhex("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2"
                       "9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542")
SEEDS = [("BIP 39 vector 1 with passphrase TREZOR", TREZOR_SEED), ("BIP 32 vector 1", SEED_1),
         ("BIP 32 vector 2", SEED_2)]
H = w.hardened_path


def path_text(path):
    return "m" + w.format_path(path)


def write_json(name, obj):
    with open(os.path.join(DATA_DIR, name), "w", encoding="utf8") as f:
        json.dump(obj, f, indent=1)
        f.write("\n")
    print(f"wrote src/test/data/{name}")


def skey(seed_index, path, mainnet=False, **kwargs):
    """The ShrincsKey that the master node of seed `seed_index` and `path` give."""
    return w.shrincs_key(w.ShrincsNode.from_seed(SEEDS[seed_index][1]), path, mainnet, **kwargs)


def keypair(seed_index, path):
    return w.ShrincsNode.from_seed(SEEDS[seed_index][1]).derive(path).keypair()


def ec_key(n):
    secret = sha256(b"p2mr wallet vectors ec key " + bytes([n]))
    return w.EcKey.from_secret(secret, bytes_to_wif(secret))


# ---------------------------------------------------------------------------------------------
# shrincs_derivation.json

DERIVATION_PATHS = [[], H(0), H(360), H(360, 1), H(360, 1, 0), H(360, 1, 0, 0), H(360, 1, 0, 0, 0),
                    H(360, 1, 0, 0, 1), H(360, 0, 0, 0, 0), H(2147483647), H(0, 2147483647, 1)]
KEYGEN_PATHS = [(0, H(360, 1, 0, 0, 0)), (0, H(360, 1, 0, 0, 1)), (0, H(360, 1, 0, 0, 2)),
                (0, H(360, 1, 0, 1, 0)), (0, H(360, 1, 1, 0, 0)), (1, []), (1, H(360, 0, 0, 0, 0)),
                (2, H(360, 1, 0, 0, 0))]


def node_json(node, path):
    return {"path": path_text(path), "depth": node.depth, "child_number": node.child_number,
            "parent_fingerprint": node.parent_fingerprint.hex(), "k": node.k.hex(), "c": node.c.hex(),
            "fingerprint": node.fingerprint().hex(), "sprv": node.to_string(True),
            "tspr": node.to_string(False), "keygen_seed": node.keygen_seed().hex()}


def b58(payload):
    return w.base58check_encode(payload)


def derivation_vectors():
    seeds = []
    for i, (label, seed) in enumerate(SEEDS):
        master = w.ShrincsNode.from_seed(seed)
        nodes = [node_json(master.derive(path), path) for path in DERIVATION_PATHS]
        keys = []
        for seed_index, path in KEYGEN_PATHS:
            if seed_index != i:
                continue
            seckey, pubkey = keypair(i, path)
            assert len(seckey) == 82 and len(pubkey) == 48 and seckey[64:66] == w.KEY_STRUCTURE
            keys.append({"path": path_text(path), "keygen_seed": master.derive(path).keygen_seed().hex(),
                         "pubkey": pubkey.hex(), "seckey": seckey.hex()})
        seeds.append({"comment": label, "seed": seed.hex(), "nodes": nodes, "keys": keys})

    # Decoders must reject each of these, on the chain given.
    node = w.ShrincsNode.from_seed(TREZOR_SEED).derive(H(360, 1))
    good = node.serialize(False)
    tspr = node.to_string(False)
    flipped = tspr[:-1] + ("2" if tspr[-1] != "2" else "3")
    master = w.ShrincsNode.from_seed(TREZOR_SEED).serialize(False)
    from test_framework.extendedkey import ExtendedPrivateKey
    xprv = ExtendedPrivateKey.from_seed(SEED_1).to_string(mainnet=True)
    invalid = [
        {"comment": "checksum", "chain": "test", "ext": flipped},
        {"comment": "mainnet key on a test chain", "chain": "test", "ext": node.to_string(True)},
        {"comment": "test key on mainnet", "chain": "main", "ext": tspr},
        {"comment": "77-byte payload", "chain": "test", "ext": b58(good[:77])},
        {"comment": "79-byte payload", "chain": "test", "ext": b58(good + b"\x00")},
        {"comment": "pad byte not 0x00", "chain": "test", "ext": b58(good[:45] + b"\x01" + good[46:])},
        {"comment": "depth 0 with a parent fingerprint", "chain": "test",
         "ext": b58(master[:5] + b"\x00\x00\x00\x01" + master[9:])},
        {"comment": "depth 0 with a child number", "chain": "test",
         "ext": b58(master[:9] + (0x80000000).to_bytes(4, "big") + master[13:])},
        {"comment": "unhardened child number", "chain": "test",
         "ext": b58(good[:9] + (5).to_bytes(4, "big") + good[13:])},
        {"comment": "BIP 32 xprv", "chain": "main", "ext": xprv},
        {"comment": "empty", "chain": "test", "ext": ""},
    ]
    for item in invalid:
        mainnet = item["chain"] == "main"
        try:
            w.ShrincsNode.from_string(item["ext"], mainnet)
        except ValueError:
            continue
        raise AssertionError(item["comment"])
    return {"comment": "SHRINCS key derivation, doc/p2mr-wallet/shrincs-derivation.md. Made by "
                       "contrib/p2mr-wallet/gen_vectors.py from test/functional/test_framework/p2mr_wallet.py.",
            "structure": w.KEY_STRUCTURE.hex(), "valid": seeds,
            "invalid_seed_lengths": [0, 15, 65], "invalid_ext": invalid}


# ---------------------------------------------------------------------------------------------
# p2mr_descriptors.json

def descriptor_cases():
    """(comment, private, MrDescriptor): the C++ parses desc.text(private, written=True) and must
    match the rest."""
    trezor = w.ShrincsNode.from_seed(TREZOR_SEED)
    S = [skey(0, H(360, 1, 0, 0, i)) for i in range(3)]
    S_change = skey(0, H(360, 1, 0, 1, 0))
    S_acct1 = skey(0, H(360, 1, 1, 0, 0))
    S_v2 = skey(2, H(360, 1, 0, 0, 0))
    S_main_root = skey(1, [], mainnet=True)
    S_main = skey(1, H(360, 0, 0, 0, 0), mainnet=True)
    E = [ec_key(i) for i in range(4)]
    L = w.Leaf
    cases = []

    def add(comment, tree, *, private=True, mainnet=False):
        cases.append((comment, private, w.MrDescriptor(tree, mainnet)))

    add("two SHRINCS keys, private form", (L("pk", [S[0]]), L("pk", [S[1]])))
    add("two SHRINCS keys, public form", (L("pk", [S[0].public_only()]), L("pk", [S[1].public_only()])), private=False)
    add("hybrid AND of a BIP 340 key and a SHRINCS key, with a SHRINCS backup leaf",
        (L("multi_a", [E[0], S[0]], 2), L("pk", [S[1]])))
    add("2 of 3 SHRINCS keys, with a change-path backup key",
        (L("multi_a", [S[0], S[1], S[2]], 2), L("pk", [S_change])))
    add("sortedmulti_a across both algorithms", (L("sortedmulti_a", [E[1], S[1], E[0]], 2), L("pk", [S[2]])))
    add("0xc0 leaves next to 0xc2 leaves",
        (L("pk", [E[0]]), (L("pk", [S[0]]), L("multi_a", [E[1], E[2]], 1))))
    add("all-BIP 340 tree is all 0xc0", (L("pk", [E[0]]), L("multi_a", [E[1], E[2], E[3]], 2)))
    s0_apostrophe = skey(0, H(360, 1, 0, 0, 0), apostrophe=True)
    add("apostrophe hardened markers stay", (L("pk", [s0_apostrophe]), L("pk", [S[1]])))
    account = trezor.derive(H(360, 1, 0))
    s_origin = w.shrincs_key(account, H(0, 0), False, origin=(trezor.fingerprint(), H(360, 1, 0), False))
    add("explicit origin before an account-level tspr", (L("pk", [s_origin]), L("pk", [S[1]])))
    s_bare = w.shrincs_key(account, H(0, 0), False)
    add("account-level tspr without an origin", (L("pk", [s_bare]), L("pk", [S[1]])))
    # Typed with both markers: the key is written back with the marker of its last step.
    s_mixed_h = w.shrincs_key(account, H(0, 0), False, origin=(trezor.fingerprint(), H(360, 1, 0), True))
    s_mixed_a = w.shrincs_key(account, H(0, 1), False, apostrophe=True,
                              origin=(trezor.fingerprint(), H(360, 1, 0), False))
    assert s_mixed_h.written and s_mixed_a.written
    add("mixed hardened markers: the last step's marker wins", (L("pk", [s_mixed_h]), L("pk", [s_mixed_a])))
    add("mainnet sprv keys, one of them the master node itself", (L("pk", [S_main]), L("pk", [S_main_root])),
        mainnet=True)
    add("a 0xc2 script over 252 bytes",
        (L("multi_a", [S[0], S[1], S[2], S_change, S_acct1, S_v2.public_only()], 3), L("pk", [S_main.public_only()])))
    add("depth 4 tree",
        (L("pk", [S[0]]), (L("pk", [S[1]]), (L("pk", [E[0]]), (L("pk", [E[1]]), L("pk", [S[2]]))))))
    add("a leaf twice", (L("pk", [S[0]]), (L("pk", [S[1]]), L("pk", [S[0]]))))
    add("public and private keys mixed", (L("multi_a", [S[0].public_only(), S[1], E[2]], 2), L("pk", [S_v2])))
    return cases


def descriptor_vectors():
    out = []
    for comment, private, desc in descriptor_cases():
        text = desc.text(private, written=True)
        has_private = private and any(key.private is not None for key in desc.keys())
        weight, elems = desc.max_satisfaction()
        leaves = [{"depth": item["depth"], "leaf_version": item["version"], "script": item["script"].hex(),
                   "leaf_hash": item["leaf_hash"].hex(), "control_block": item["control_block"].hex()}
                  for item in desc.leaves()]
        shrincs = {}
        for key in desc.keys():
            if isinstance(key, w.ShrincsKey):
                shrincs[key.pubkey.hex()] = {"pubkey": key.pubkey.hex(), "fingerprint": key.fingerprint.hex(),
                                             "path": path_text(key.path),
                                             "seckey": key.seckey.hex() if (private and key.private is not None) else None}
        out.append({"comment": comment, "chain": "main" if desc.mainnet else "regtest", "desc": text,
                    "public": desc.public(), "private": w.descsum_create(desc.text(True)) if has_private else None,
                    "script_pubkey": desc.script_pubkey().hex(), "address": desc.address(),
                    "leaves": leaves, "max_sat_weight": weight, "max_sat_elems": elems,
                    "shrincs_keys": list(shrincs.values())})
    return {"comment": "mr() descriptors, doc/p2mr-wallet/mr-descriptors.md. Made by contrib/p2mr-wallet/gen_vectors.py "
                       "from test/functional/test_framework/p2mr_wallet.py. Every parser must refuse each invalid "
                       "descriptor on its chain, and its error must not quote any of the listed secrets.",
            "valid": out, "invalid": invalid_descriptor_vectors()}


def invalid_descriptor_vectors():
    """Descriptors that break one rule of mr-descriptors.md each, with a valid checksum."""
    trezor = w.ShrincsNode.from_seed(TREZOR_SEED)
    tspr = trezor.to_string(False)
    sprv = trezor.to_string(True)
    S = [skey(0, H(360, 1, 0, 0, i)) for i in range(2)]
    s0, s1 = S[0].private, S[1].private
    p0 = S[0].pubkey.hex()
    fp = trezor.fingerprint().hex()
    x0, x1 = ec_key(0).public, ec_key(1).public
    deep = trezor.derive(H(*range(250)))
    assert deep.depth == 250
    deep_tspr = deep.to_string(False)
    cases = [
        ("one leaf: BIP 360 does not run the script of a depth-0 leaf", f"mr(pk({s0}))"),
        ("no leaves", "mr()"),
        ("a branch with one leaf", f"mr({{pk({s0})}})"),
        ("an unhardened step after a SHRINCS key", f"mr({{pk({tspr}/360h/1),pk({s1})}})"),
        ("an unhardened step in the origin of a SHRINCS public key", f"mr({{pk([{fp}/360/1h]{p0}),pk({s1})}})"),
        ("a ranged SHRINCS key", f"mr({{pk({tspr}/360h/*h),pk({s1})}})"),
        ("an unhardened ranged SHRINCS key", f"mr({{pk({tspr}/360h/*),pk({s1})}})"),
        ("a multipath SHRINCS key", f"mr({{pk({tspr}/360h/<0h;1h>),pk({s1})}})"),
        ("a derivation step after a SHRINCS public key", f"mr({{pk({p0}/0h),pk({s1})}})"),
        ("a derivation past depth 255", f"mr({{pk({deep_tspr}/0h/1h/2h/3h/4h/5h),pk({s1})}})"),
        ("a SHRINCS key twice in one leaf", f"mr({{multi_a(1,{s0},{s0}),pk({s1})}})"),
        ("a SHRINCS key twice in one leaf, once as its public key", f"mr({{multi_a(1,{s0},{p0}),pk({s1})}})"),
        ("a SHRINCS key in a miniscript leaf", f"mr({{and_v(v:pk({s0}),older(10)),pk({s1})}})"),
        ("a SHRINCS key in pkh() of an mr() leaf", f"mr({{pkh({s0}),pk({s1})}})"),
        ("a SHRINCS key in a tr() leaf", f"tr({x0},pk({s0}))"),
        ("a SHRINCS key as the tr() internal key", f"tr({s0})"),
        ("a SHRINCS key in wsh()", f"wsh(pk({s0}))"),
        ("a SHRINCS key in wpkh()", f"wpkh({s0})"),
        ("a SHRINCS public key at the top level", f"pk({p0})"),
        ("mr() inside sh()", f"sh(mr({{pk({s0}),pk({s1})}}))"),
        ("mr() inside wsh()", f"wsh(mr({{pk({s0}),pk({s1})}}))"),
        ("musig() in an mr() leaf", f"mr({{pk(musig({x0},{x1})),pk({s1})}})"),
        ("multi() in an mr() leaf", f"mr({{multi(1,{x0}),pk({s1})}})"),
        ("a multi_a threshold of 0", f"mr({{multi_a(0,{s0},{x0}),pk({s1})}})"),
        ("a multi_a threshold over the number of keys", f"mr({{multi_a(3,{s0},{x0}),pk({s1})}})"),
        ("space before a SHRINCS key", f"mr({{pk( {s0}),pk({s1})}})"),
        ("a branch more than 128 levels deep", "mr(" + f"{{pk({x0})," * 129 + f"pk({x1})" + "}" * 129 + ")"),
        # Errors that quote part of the descriptor.
        ("an unknown function around a SHRINCS key", f"mr({{foo({s0}),pk({s1})}})"),
        ("a SHRINCS extended private key alone", tspr),
        ("a typo before a SHRINCS key", f"mr({{pk(X{s0}),pk({s1})}})"),
        ("a SHRINCS key as the multi_a threshold", f"mr({{multi_a({tspr},{s0}),pk({s1})}})"),
        ("a SHRINCS key in a key origin", f"mr({{pk({p0}),pk([{fp}/{tspr}]{p0})}})"),
    ]
    # The extended private keys, without their derivation steps.
    ext_strings = {k.split("/")[0] for k in (s0, s1, tspr, deep_tspr)}
    out = []
    for comment, text in cases:
        out.append({"comment": comment, "chain": "regtest", "desc": w.descsum_create(text),
                    "secrets": sorted(k for k in ext_strings if k in text)})
    out.append({"comment": "a mainnet sprv on a test network", "chain": "regtest",
                "desc": w.descsum_create(f"mr({{pk({sprv}/360h),pk({s1})}})"), "secrets": sorted([sprv, s1.split("/")[0]])})
    out.append({"comment": "a test network tspr on mainnet", "chain": "main",
                "desc": w.descsum_create(f"mr({{pk({tspr}/360h),pk({tspr}/361h)}})"), "secrets": [tspr]})
    return out


# ---------------------------------------------------------------------------------------------
# p2mr_psbt.json

PREVOUT = COutPoint(int.from_bytes(sha256(b"p2mr psbt vectors prevout"), "little"), 1)
SPENT_AMOUNT = 100_000_000


def spending_tx(out_spk):
    tx = CTransaction()
    tx.version = 2
    tx.vin = [CTxIn(PREVOUT, b"", 0xfffffffd)]
    tx.vout = [CTxOut(SPENT_AMOUNT - 10_000, out_spk)]
    tx.nLockTime = 0
    return tx


def sorted_cbs(cbs):
    return sorted(cbs, key=lambda b: (len(b), b))


def input_map(utxo, desc, *, sighash=None, tap_sigs=None, pq_sigs=None, tap_derivs=None, pq_derivs=None,
              unknown=None, leaf_scripts=None):
    m = {PSBT_IN_WITNESS_UTXO: utxo.serialize()}
    if sighash is not None:
        m[PSBT_IN_SIGHASH_TYPE] = sighash.to_bytes(4, "little")
    for (xonly, leaf_hash), sig in sorted((tap_sigs or {}).items()):
        m[bytes([PSBT_IN_TAP_SCRIPT_SIG]) + xonly + leaf_hash] = sig
    if leaf_scripts is None:
        leaf_scripts = {}
        for item in desc.leaves():
            leaf_scripts.setdefault((item["script"], item["version"]), set()).add(item["control_block"])
    for (script, version), cbs in sorted(leaf_scripts.items()):
        for cb in sorted_cbs(cbs):
            m[bytes([PSBT_IN_TAP_LEAF_SCRIPT]) + cb] = script + bytes([version])
    for xonly, (hashes, fp, path) in sorted((tap_derivs or {}).items()):
        m[bytes([PSBT_IN_TAP_BIP32_DERIVATION]) + xonly] = w.derivation_value(sorted(hashes), fp, path)
    for (fkey, leaf_hash), sig in sorted((pq_sigs or {}).items()):
        m[bytes([w.PSBT_IN_PQ_SCRIPT_SIG]) + fkey + leaf_hash] = sig
    for fkey, (hashes, fp, path) in sorted((pq_derivs or {}).items()):
        m[bytes([w.PSBT_IN_PQ_KEY_DERIVATION]) + fkey] = w.derivation_value(sorted(hashes), fp, path)
    for key, value in sorted((unknown or {}).items()):
        m[key] = value
    return PSBTMap(m)


def output_map(desc=None, *, pq_derivs=None, tap_derivs=None):
    m = {}
    if desc is not None:
        m[PSBT_OUT_TAP_TREE] = w.tap_tree_value(desc)
    for xonly, (hashes, fp, path) in sorted((tap_derivs or {}).items()):
        m[bytes([PSBT_OUT_TAP_BIP32_DERIVATION]) + xonly] = w.derivation_value(sorted(hashes), fp, path)
    for fkey, (hashes, fp, path) in sorted((pq_derivs or {}).items()):
        m[bytes([w.PSBT_OUT_PQ_KEY_DERIVATION]) + fkey] = w.derivation_value(sorted(hashes), fp, path)
    return PSBTMap(m)


def pq_derivations(desc):
    """PSBT_*_PQ_KEY_DERIVATION entries for each SHRINCS key: flagged key -> (leaf hashes, fp, path)."""
    out = {}
    for item in desc.leaves():
        leaf = item["leaf"]
        for key in leaf.keys:
            if isinstance(key, w.ShrincsKey):
                fkey = leaf.script_key(key)
                hashes = out.get(fkey, (set(), key.fingerprint, key.path))[0]
                hashes.add(item["leaf_hash"])
                out[fkey] = (hashes, key.fingerprint, key.path)
    return out


def make_psbt(tx, inputs, outputs):
    psbt = PSBT()
    psbt.g = PSBTMap({PSBT_GLOBAL_UNSIGNED_TX: tx.serialize()})
    psbt.i = inputs
    psbt.o = outputs
    return base64.b64encode(psbt.serialize()).decode()


def map_json(m):
    return {(k if isinstance(k, bytes) else bytes([k])).hex(): v.hex() for k, v in m.map.items()}


def check_witness(witness, desc, item, tx, spent):
    """The witness spends the output under the Python rules: right root, valid signatures."""
    leaf = item["leaf"]
    *sats, script, control_block = witness
    assert script == leaf.script() and control_block == item["control_block"]
    assert control_block[0] == leaf.version | 1
    assert w.root_from_control_block(leaf.leaf_hash(), control_block) == desc.merkle_root()
    keys = leaf.script_keys()
    sats = list(reversed(sats))  # top of the stack first, as the script reads them
    assert len(sats) == len(keys)
    good = 0
    for key, sig in zip(keys, sats):
        if sig:
            assert w.verify_leaf_signature(key, leaf.version, sig, tx, spent, 0, script)
            good += 1
    assert good == leaf.threshold


def psbt_vectors():
    S = [skey(0, H(360, 1, 0, 0, i)) for i in range(3)]
    S_change = skey(0, H(360, 1, 0, 1, 0))
    S_acct1 = skey(0, H(360, 1, 1, 0, 0))
    E = [ec_key(i) for i in range(4)]
    L = w.Leaf
    change = w.MrDescriptor((L("pk", [S_change]), L("pk", [S_acct1])))
    valid, invalid = [], []

    def spend(desc, comment, *, sign=(), sighash=None, out_desc=change, extra_unknown=None, leaf_scripts=None,
              expect_leaf=None):
        """sign: (leaf index, script key, state counter or None for BIP 340) to sign with."""
        tx = spending_tx(out_desc.script_pubkey())
        utxo = CTxOut(SPENT_AMOUNT, desc.script_pubkey())
        spent = [utxo]
        leaves = desc.leaves()
        pq_sigs, tap_sigs, by_leaf = {}, {}, {}
        for leaf_index, script_key, state in sign:
            item = leaves[leaf_index]
            leaf = item["leaf"]
            hash_type = sighash or 0
            if script_key[0] == w.FLAG_SHRINCS and leaf.version == w.LEAF_VERSION_TAPSCRIPT_PQ:
                key = leaf.key_for(script_key)
                sighash_msg = w.leaf_sighash(tx, spent, 0, item["script"], leaf.version, w.FLAG_SHRINCS, hash_type)
                sig = w.sign_shrincs(sighash_msg, key.seckey, state, hash_type)
                pq_sigs[(script_key, item["leaf_hash"])] = sig
            else:
                key = leaf.key_for(script_key)
                key_version = 0 if leaf.version == w.LEAF_VERSION_TAPSCRIPT else w.FLAG_BIP340
                sighash_msg = w.leaf_sighash(tx, spent, 0, item["script"], leaf.version, key_version, hash_type)
                sig = w.sign_bip340(sighash_msg, key.seckey, hash_type)
                tap_sigs[(key.xonly, item["leaf_hash"])] = sig
            by_leaf.setdefault(leaf_index, {})[script_key] = sig
        # The finalizer's choice: the smallest witness over leaves it can complete.
        best = None
        for leaf_index, sigs in by_leaf.items():
            item = leaves[leaf_index]
            witness = item["leaf"].witness(sigs, item["control_block"])
            if witness is not None and (best is None or w.witness_size(witness) < w.witness_size(best[1])):
                best = (leaf_index, witness)
        if expect_leaf is not None:
            assert best is not None and best[0] == expect_leaf
        if best is not None:
            check_witness(best[1], desc, leaves[best[0]], tx, spent)
        tap_derivs = {}
        for item in leaves:
            for key in item["leaf"].keys:
                if isinstance(key, w.EcKey):
                    entry = tap_derivs.setdefault(key.xonly, (set(), bytes.fromhex("0badf00d"), H(86, 1, 0, 0, 0)))
                    entry[0].add(item["leaf_hash"])
        inp = input_map(utxo, desc, sighash=sighash, tap_sigs=tap_sigs, pq_sigs=pq_sigs, tap_derivs=tap_derivs,
                        pq_derivs=pq_derivations(desc), unknown=extra_unknown, leaf_scripts=leaf_scripts)
        out = output_map(out_desc, pq_derivs=pq_derivations(out_desc))
        valid.append({"comment": comment, "psbt": make_psbt(tx, [inp], [out]),
                      "spent_outputs": [{"amount": SPENT_AMOUNT, "script_pubkey": utxo.scriptPubKey.hex()}],
                      "input_fields": map_json(inp), "output_fields": map_json(out),
                      "final_witness": [x.hex() for x in best[1]] if best is not None else None})
        return tx, utxo, inp, out

    two = w.MrDescriptor((L("pk", [S[0]]), L("pk", [S[1]])))
    k0 = two.leaves()[0]["leaf"].script_key(S[0])
    k1 = two.leaves()[1]["leaf"].script_key(S[1])
    spend(two, "P2MR input and output, no signatures yet")
    spend(two, "one stateful SHRINCS signature completes leaf 0", sign=[(0, k0, 0)], expect_leaf=0)
    spend(two, "signatures in both leaves: the smaller witness wins (state 0 is 548 bytes, state 5 is 628)",
          sign=[(1, k1, 5), (0, k0, 0)], expect_leaf=0)
    spend(two, "SIGHASH_ALL: the signature carries a hashtype byte", sign=[(0, k0, 1)], sighash=1, expect_leaf=0)

    multi = w.MrDescriptor((L("multi_a", [S[0], S[1], S[2]], 2), L("pk", [S_change])))
    mk = multi.leaves()[0]["leaf"].script_keys()
    spend(multi, "2 of 3 SHRINCS keys: one signature is not enough", sign=[(0, mk[1], 3)])
    spend(multi, "2 of 3 SHRINCS keys: keys 1 and 3 sign, key 2 gets an empty element",
          sign=[(0, mk[0], 1), (0, mk[2], 0)], expect_leaf=0)
    spend(multi, "2 of 3 with three signatures: the two smallest are used",
          sign=[(0, mk[0], 4), (0, mk[1], 0), (0, mk[2], 2)], expect_leaf=0)

    hybrid = w.MrDescriptor((L("multi_a", [E[0], S[0]], 2), L("pk", [S[1]])))
    hk = hybrid.leaves()[0]["leaf"].script_keys()
    spend(hybrid, "hybrid AND: a BIP 340 signature with key version 2, and a SHRINCS signature",
          sign=[(0, hk[0], None), (0, hk[1], 0)], expect_leaf=0)

    mixed = w.MrDescriptor((L("pk", [E[1]]), L("pk", [S[2]])))
    spend(mixed, "a 0xc0 leaf of a P2MR output, signed with key version 0",
          sign=[(0, mixed.leaves()[0]["leaf"].script_key(E[1]), None)], expect_leaf=0)

    unknown_flag = {bytes([w.PSBT_IN_PQ_SCRIPT_SIG, 0x03]) + bytes(48) + bytes(32): b"\x01\x02",
                    bytes([w.PSBT_IN_PQ_KEY_DERIVATION, 0x7f]) + bytes(20): bytes([0]) + bytes(4)}
    spend(two, "entries with flags this version does not know are kept as unknown fields", extra_unknown=unknown_flag)

    bad_root = dict()
    for item in two.leaves():
        bad_root.setdefault((item["script"], item["version"]), set()).add(item["control_block"])
    junk = bytes([0xc3]) + sha256(b"not on the path")
    bad_root[(two.leaves()[0]["script"], two.leaves()[0]["version"])].add(junk)
    spend(two, "a control block that does not commit to the output is ignored", sign=[(0, k0, 2)],
          leaf_scripts=bad_root, expect_leaf=0)

    # Invalid PSBTs: each takes the first valid vector's input map and breaks one field.
    base_tx, base_utxo, base_in, base_out = spend(two, "base for the invalid vectors", sign=[(0, k0, 6)])
    valid.pop()
    leaf0 = two.leaves()[0]["leaf_hash"]
    sig = base_in.map[bytes([w.PSBT_IN_PQ_SCRIPT_SIG]) + k0 + leaf0]

    def broken(comment, error, *, drop=(), add=None, out_add=None):
        inp = PSBTMap({k: v for k, v in base_in.map.items() if k not in drop})
        for key, value in (add or {}).items():
            inp.map[key] = value
        out = PSBTMap(dict(base_out.map))
        for key, value in (out_add or {}).items():
            out.map[key] = value
        invalid.append({"comment": comment, "psbt": make_psbt(base_tx, [inp], [out]), "error": error})

    sig_key = bytes([w.PSBT_IN_PQ_SCRIPT_SIG]) + k0 + leaf0
    deriv_key = bytes([w.PSBT_IN_PQ_KEY_DERIVATION]) + k0
    deriv = base_in.map[deriv_key]
    broken("script signature key one byte short", "Size of key was not 82 for the type Input PQ Script Signature",
           drop=[sig_key], add={sig_key[:-1]: sig})
    broken("script signature key one byte long", "Size of key was not 82 for the type Input PQ Script Signature",
           drop=[sig_key], add={sig_key + b"\x00": sig})
    broken("BIP 340 flag in a PQ field", "PQ fields do not take BIP 340 keys",
           drop=[sig_key], add={bytes([w.PSBT_IN_PQ_SCRIPT_SIG, w.FLAG_BIP340]) + bytes(48) + leaf0: sig})
    broken("signature one byte short of its size", "Input PQ script signature has the wrong size",
           drop=[sig_key], add={sig_key: sig[:-1]})
    broken("signature two bytes over its size", "Input PQ script signature has the wrong size",
           drop=[sig_key], add={sig_key: sig + b"\x01\x01"})
    broken("empty signature", "Input PQ script signature has the wrong size", drop=[sig_key], add={sig_key: b""})
    broken("SIGHASH_DEFAULT written as a hashtype byte", "Input PQ script signature has a SIGHASH_DEFAULT hashtype byte",
           drop=[sig_key], add={sig_key: sig + b"\x00"})
    broken("derivation key without its last byte", "Size of key was not 50 for the type Input PQ Key Derivation",
           drop=[deriv_key], add={deriv_key[:-1]: deriv})
    broken("BIP 340 flag in a derivation field", "PQ fields do not take BIP 340 keys",
           drop=[deriv_key], add={bytes([w.PSBT_IN_PQ_KEY_DERIVATION, w.FLAG_BIP340]) + bytes(48): deriv})
    broken("derivation path cut inside a step", "Invalid length for HD key path",
           drop=[deriv_key], add={deriv_key: deriv[:-1]})
    hashes, fp, path = w.parse_derivation_value(deriv)
    broken("unhardened step in a SHRINCS derivation", "PQ key derivation path must use hardened steps only",
           drop=[deriv_key], add={deriv_key: w.derivation_value(hashes, fp, path[:-1] + [5])})
    out_key = bytes([w.PSBT_OUT_PQ_KEY_DERIVATION]) + change.leaves()[0]["leaf"].script_key(S_change)
    broken("output derivation key with an extra byte", "Size of key was not 50 for the type Output PQ Key Derivation",
           out_add={out_key + b"\x00": base_out.map[out_key]})
    broken("unhardened step in an output SHRINCS derivation", "PQ key derivation path must use hardened steps only",
           out_add={out_key: w.derivation_value([], fp, [1])})
    raw = base64.b64decode(make_psbt(base_tx, [base_in], [base_out]))
    entry = w.ser_compact_size(len(sig_key)) + sig_key + w.ser_compact_size(len(sig)) + sig
    at = raw.index(entry)
    invalid.append({"comment": "the same PQ script signature key twice",
                    "psbt": base64.b64encode(raw[:at] + entry + raw[at:]).decode(),
                    "error": "Duplicate Key, input key"})
    short = bytes([w.PSBT_IN_PQ_SCRIPT_SIG])
    broken("PQ script signature key with no flag byte", "Size of key was not 82 for the type Input PQ Script Signature",
           add={short: sig})
    return {"comment": "PSBT fields for P2MR and SHRINCS, doc/p2mr-wallet/p2mr-psbt.md. Made by "
                       "contrib/p2mr-wallet/gen_vectors.py from test/functional/test_framework/p2mr_wallet.py. "
                       "Each finished witness was checked against the Python signature rules.",
            "valid": valid, "invalid": invalid}


def main():
    write_json("shrincs_derivation.json", derivation_vectors())
    write_json("p2mr_descriptors.json", descriptor_vectors())
    write_json("p2mr_psbt.json", psbt_vectors())


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Extra SHRINCS vectors for the P2MR/leaf 0xc2 prototype, made with the reference code.

Makes src/test/data/shrincs_vectors.json (the test data stores it as compact JSON with
this "source" line: "SHRINCS/shrincs-bip impl/shrincs.py at <commit>, via
contrib/p2mr-pq/gen_shrincs_vectors.py"). To rebuild it:

    git clone https://github.com/SHRINCS/shrincs-bip && cd shrincs-bip
    git checkout ab78e53e09736576adc53a76a0e6aa0efbc8b6b7
    python3 gen_test_vectors.py   # writes test_vectors/*.csv, which this script checks against
    python3 /path/to/gen_shrincs_vectors.py vectors.json

It must run from the shrincs-bip repo root (it imports impl.shrincs) and takes about a
minute. It writes one JSON file with three lists:
  keygen:            the 6 official keygen inputs (same inputs as gen_test_vectors.py)
  valid:             official signature inputs plus Bitcoin-context ones (ctx b"bitcoin-tx",
                     32-byte messages, deep UXMSS leaves, every BXMSS corner, hedged stateless)
  invalid:           mutations of valid signatures; the reference must reject each one
Every valid vector is checked with shrincs_verify before it is written, and every
invalid vector must make shrincs_verify return False.
"""
import csv
import json
import sys
from binascii import hexlify, unhexlify
from typing import Any

from impl import shrincs as s  # type: ignore[import-not-found]  # run from the shrincs-bip root


def h(b):
    return hexlify(b).decode()


def keygen(seed_label, balanced, depth):
    structure = bytes([s.FXMSS_SHAPE_BALANCED if balanced else s.FXMSS_SHAPE_UNBALANCED, depth])
    derived = s.sha256(seed_label + b"1") + s.sha256(seed_label + b"2")
    kp = s.shrincs_keygen(derived[:48], structure)
    assert not isinstance(kp, s.Err), (seed_label, kp)
    return derived[:48], structure, kp[0], kp[1]


def main(out_path):
    keygen_out: list[dict[str, Any]] = []
    valid_out: list[dict[str, Any]] = []
    invalid_out: list[dict[str, Any]] = []
    out: dict[str, Any] = {"source": "SHRINCS/shrincs-bip impl/shrincs.py", "keygen": keygen_out, "valid": valid_out, "invalid": invalid_out}

    keys = {}
    for label, balanced, depth in [
        (b"bxmss-5", True, 5), (b"bxmss-8", True, 8), (b"uxmss-5", False, 5),
        (b"uxmss-6", False, 6), (b"uxmss-8", False, 8), (b"uxmss-255", False, 255),
        (b"bpqc-uxmss-31", False, 31), (b"bpqc-uxmss-0", False, 0),
    ]:
        seed, structure, sk, pk = keygen(label, balanced, depth)
        keys[label] = (sk, pk)
        keygen_out.append({"label": label.decode(), "seed": h(seed), "structure": h(structure),
                              "seckey": h(sk), "pubkey": h(pk)})
        print("keygen", label.decode(), h(pk), flush=True)

    official_sk_u6 = unhexlify(
        "9808b8a20a3985fe718939c9346d8965d46620508f040f53774de8070795a061"
        "759a6b5e090187b5ec68cd47e03b7339b001fdf281e15e0cdf8f43c54ebc8a96"
        "000608aaad9493ab2c607c3c3addfa746b6b")
    official_sk_b5 = unhexlify(
        "659f1db58b8e2d879fc3915ba778c93b62262cbc144bf4707d0705780ba2e2e8"
        "fd88bc133af444b91aa77bcd01bd27dda8750154f486a3e00a563d51d96729ad"
        "0105d5dab9e1d2e67006791e40f0a8e5f1a9")

    msg32 = s.sha256(b"bitcoinpqc sighash 1")
    ctx = b"bitcoin-tx"
    sign_inputs = [
        # The 4 official signature vectors.
        ("official uxmss-6 leaf 0", official_sk_u6, b"hello", b"", 0, None),
        ("official uxmss-6 leaf 2", official_sk_u6, b"hello", b"", 2, None),
        ("official bxmss-5 leaf 22", official_sk_b5, b"hello", b"", 22, None),
        ("official stateless", official_sk_u6, b"hello", b"", None, None),
        # Bitcoin context: 32-byte sighash, ctx "bitcoin-tx".
        ("btc uxmss-31 state 0 (depth 1)", keys[b"bpqc-uxmss-31"][0], msg32, ctx, 0, None),
        ("btc uxmss-31 state 30 (depth 31, index 1)", keys[b"bpqc-uxmss-31"][0], msg32, ctx, 30, None),
        ("btc uxmss-31 state 31 (depth 31, index 0)", keys[b"bpqc-uxmss-31"][0], msg32, ctx, 31, None),
        ("btc uxmss-255 state 62 (depth 63)", keys[b"uxmss-255"][0], msg32, ctx, 62, None),
        ("btc uxmss-255 state 63 (depth 64)", keys[b"uxmss-255"][0], msg32, ctx, 63, None),
        ("btc uxmss-255 state 64 (depth 65)", keys[b"uxmss-255"][0], msg32, ctx, 64, None),
        ("btc uxmss-255 state 254 (depth 255, index 1)", keys[b"uxmss-255"][0], msg32, ctx, 254, None),
        ("btc uxmss-255 state 255 (depth 255, index 0)", keys[b"uxmss-255"][0], msg32, ctx, 255, None),
        ("btc bxmss-5 leaf 0", keys[b"bxmss-5"][0], msg32, ctx, 0, None),
        ("btc bxmss-5 leaf 31", keys[b"bxmss-5"][0], msg32, ctx, 31, None),
        ("btc bxmss-8 leaf 170", keys[b"bxmss-8"][0], msg32, ctx, 170, None),
        ("btc stateless deterministic", keys[b"bpqc-uxmss-31"][0], msg32, ctx, None, None),
        ("btc stateless hedged", keys[b"bpqc-uxmss-31"][0], msg32, ctx, None, bytes([0xAB]) * 16),
        ("btc depth-0 key signs stateless", keys[b"bpqc-uxmss-0"][0], msg32, ctx, 0, None),
        ("max ctx 255 bytes", keys[b"uxmss-5"][0], msg32, bytes(range(255)), 1, None),
        ("empty message", keys[b"uxmss-5"][0], b"", ctx, 2, None),
    ]
    valid = {}
    for name, sk, msg, c, ctr, rand in sign_inputs:
        sig = s.shrincs_sign(msg, c, sk, ctr, rand)
        assert not isinstance(sig, s.Err), (name, sig)
        pk = s.shrincs_pubkey_from_seckey(sk)
        assert s.shrincs_verify(msg, sig, c, pk), name
        valid[name] = (pk, msg, c, sig)
        valid_out.append({"name": name, "seckey": h(sk), "pubkey": h(pk), "message": h(msg), "ctx": h(c),
                             "state_ctr": ctr, "opt_rand": "" if rand is None else h(rand), "signature": h(sig)})
        print("valid", name, len(sig), flush=True)

    def bad(name, pk, msg, c, sig):
        assert not s.shrincs_verify(msg, sig, c, pk), name
        invalid_out.append({"name": name, "pubkey": h(pk), "message": h(msg), "ctx": h(c), "signature": h(sig)})
        print("invalid", name, len(sig), flush=True)

    def flip(b, i, mask=0x01):
        b = bytearray(b)
        b[i] ^= mask
        return bytes(b)

    pk, msg, c, sig = valid["btc uxmss-31 state 0 (depth 1)"]
    # Stateful layout: [indicator 1][R 16][index 1..8][counter 2][32 chains x 16][auth 16 x depth]
    bad("sf empty signature", pk, msg, c, b"")
    bad("sf flip R", pk, msg, c, flip(sig, 1))
    bad("sf flip leaf index (1 -> 0)", pk, msg, c, flip(sig, 17))
    bad("sf leaf index out of range (depth 1 index 2)", pk, msg, c, sig[:17] + bytes([2]) + sig[18:])
    bad("sf flip counter high byte", pk, msg, c, flip(sig, 18, 0x80))
    bad("sf flip counter low byte", pk, msg, c, flip(sig, 19))
    bad("sf flip first chain", pk, msg, c, flip(sig, 20))
    bad("sf flip last chain", pk, msg, c, flip(sig, 20 + 31 * 16 + 15))
    bad("sf flip auth node", pk, msg, c, flip(sig, len(sig) - 1))
    bad("sf truncated by 1", pk, msg, c, sig[:-1])
    bad("sf extended by 1", pk, msg, c, sig + b"\x00")
    bad("sf extended by 16", pk, msg, c, sig + bytes(16))
    bad("sf indicator 253 (claims depth 2)", pk, msg, c, bytes([253]) + sig[1:])
    bad("sf indicator 255 (claims stateless)", pk, msg, c, bytes([255]) + sig[1:])
    bad("sf wrong message", pk, s.sha256(b"other"), c, sig)
    bad("sf wrong ctx (empty)", pk, msg, b"", sig)
    bad("sf wrong ctx (one more byte)", pk, msg, c + b"\x00", sig)
    bad("sf wrong pubkey pk_seed", flip(pk, 0), msg, c, sig)
    bad("sf wrong pubkey sl_root", flip(pk, 16), msg, c, sig)
    bad("sf wrong pubkey sf_root", flip(pk, 32), msg, c, sig)
    bad("sf pubkey 47 bytes", pk[:47], msg, c, sig)
    bad("sf only the indicator", pk, msg, c, sig[:1])

    pk, msg, c, sig = valid["btc uxmss-255 state 255 (depth 255, index 0)"]
    bad("deep flip 8-byte index top byte", pk, msg, c, flip(sig, 17, 0x80))
    bad("deep flip last auth node", pk, msg, c, flip(sig, len(sig) - 16))
    bad("deep truncated by 16", pk, msg, c, sig[:-16])

    pk, msg, c, sig = valid["btc uxmss-31 state 30 (depth 31, index 1)"]
    bad("index 2^31 at depth 31 is out of range", pk, msg, c, sig[:17] + bytes([0x80, 0, 0, 1]) + sig[21:])

    pk, msg, c, sig = valid["btc stateless deterministic"]
    # Stateless layout: [255][R 16][FORS 10 x (16 + 13 x 16)][hypertree 5 x (35 x 16 + 9 x 16)]
    bad("sl flip R", pk, msg, c, flip(sig, 1))
    bad("sl flip FORS secret", pk, msg, c, flip(sig, 17))
    bad("sl flip FORS auth", pk, msg, c, flip(sig, 17 + 16 * 14 * 9 + 16 * 13 + 15))
    bad("sl flip hypertree WOTS", pk, msg, c, flip(sig, 17 + 2240))
    bad("sl flip top-layer auth", pk, msg, c, flip(sig, len(sig) - 1))
    bad("sl truncated by 1", pk, msg, c, sig[:-1])
    bad("sl extended by 1", pk, msg, c, sig + b"\x01")
    bad("sl indicator 254", pk, msg, c, bytes([254]) + sig[1:])
    bad("sl wrong message", pk, s.sha256(b"other"), c, sig)
    bad("sl wrong ctx", pk, msg, b"bitcoin-tX", sig)
    bad("sl wrong sf_root binding", flip(pk, 47), msg, c, sig)

    # Cross-check against the official CSV files that gen_test_vectors.py wrote (their
    # fingerprints are checked against the committed .fp files by the job script).
    with open("test_vectors/keygen.csv") as fh:
        rows = list(csv.DictReader(fh))
    official_keys = {(r["seed"], r["structure"]): (r["seckey"], r["pubkey"]) for r in rows}
    matched = 0
    for k in keygen_out:
        if (k["seed"], k["structure"]) in official_keys:
            assert official_keys[(k["seed"], k["structure"])] == (k["seckey"], k["pubkey"]), k["label"]
            matched += 1
    assert matched == len(rows) == 6, matched
    with open("test_vectors/signatures_valid.csv") as fh:
        rows = list(csv.DictReader(fh))
    official_sigs = [r["signature"] for r in rows]
    mine = [v["signature"] for v in valid_out if v["name"].startswith("official ")]
    assert official_sigs == mine, "official signature vectors differ"
    print("official vectors match:", matched, "keys,", len(mine), "signatures")

    with open(out_path, "w") as fh:
        json.dump(out, fh, indent=1)
        fh.write("\n")
    print("wrote", out_path, len(out["keygen"]), len(out["valid"]), len(out["invalid"]))


if __name__ == "__main__":
    main(sys.argv[1])

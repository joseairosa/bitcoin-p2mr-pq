#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Differential test of the C++ SHRINCS port against the SHRINCS reference code.

The C++ port is src/crypto/shrincs.cpp. The reference is the vendored
test/functional/test_framework/shrincs.py: below its marker line it is the SHRINCS
authors' impl/shrincs.py at ab78e53e09736576adc53a76a0e6aa0efbc8b6b7, byte for byte.
--reference takes another copy, such as impl/shrincs.py in a shrincs-bip checkout.

The script compiles the C++ port, with plain C++ SHA-256, into a small shared library
(shrincs_c.cpp is its C interface) and calls it through ctypes. Then it compares the two:

  select   the same stateful leaf for every shape and depth and many counters, and the
           same signature length for every indicator byte
  keygen   the same secret and public keys from the same seed and tree structure, and
           the same refusals of unknown shapes and too-deep balanced trees
  sign     byte-identical deterministic signatures: stateful at the first, middle and last
           leaves of unbalanced and balanced trees, and stateless, with and without opt_rand
  verify   for as long as --seconds allows, in every job: a fresh C++ signature, which both
           must accept, then mutations of it, on which both must agree. The mutations flip
           a bit in every field (R, leaf index, grind counter, chains, authentication path;
           for stateless signatures R, FORS and each hypertree layer), set the indicator
           byte to other values, with and without a matching length, set unused high bits
           of the leaf index, cut or extend the signature, and change the message, the
           context and each part of the public key. Random signatures of the length their
           indicator byte implies, and of random lengths, come with them.

The reference does not check that a context is at most 255 bytes: it raises an exception.
The C++ port rejects such a context, so that pair counts as agreement. Any other
disagreement, or a valid signature that either side rejects, is printed with its inputs in
hex and saved to disagreements.jsonl in --out, and the exit code is 1.

Usage, from the repository root:

    python3 contrib/p2mr-pq/shrincs-diff/shrincs_diff.py --seconds 60 --jobs 8

It needs Python 3.11 or newer, and a C++20 compiler (CXX, default c++) unless --lib names a
library built before. The reference is slow: a stateless signature takes it seconds, and the
verify phase spends most of its time in the reference's verifier.
"""

import argparse
import ctypes
import hashlib
import importlib.util
import json
import multiprocessing
import os
import random
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
UNBALANCED, BALANCED = 0, 1
STATELESS_INDICATOR = 255
SL_SIGNATURE_SIZE = 5777
CTX_BITCOIN = b"bitcoin-tx"
MAX_RECORDED = 20  # disagreements each job keeps

_lib: Any = None
_ref: Any = None


def build_library(out_dir: Path) -> Path:
    lib = out_dir / "libshrincs_diff.so"
    src = REPO / "src"
    cmd = [*os.environ.get("CXX", "c++").split(), "-O2", "-std=c++20", "-fPIC", "-shared",
           "-DDISABLE_OPTIMIZED_SHA256", f"-I{src}", str(Path(__file__).with_name("shrincs_c.cpp")),
           str(src / "crypto" / "shrincs.cpp"), str(src / "crypto" / "sha256.cpp"),
           str(src / "crypto" / "hmac_sha256.cpp"), str(src / "support" / "cleanse.cpp"), "-o", str(lib)]
    subprocess.run(cmd, check=True)
    return lib


def load(lib_path: str, ref_path: str) -> None:
    """Load the library and the reference (in every job)."""
    global _lib, _ref
    lib = ctypes.CDLL(lib_path)
    P, N, U8P = ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint8)
    lib.shrincs_c_verify.argtypes = [P, N, P, N, P, N, P, N]
    lib.shrincs_c_verify.restype = ctypes.c_int
    lib.shrincs_c_keygen.argtypes = [P, ctypes.c_uint8, ctypes.c_uint8, U8P, U8P]
    lib.shrincs_c_keygen.restype = ctypes.c_int
    lib.shrincs_c_sign.argtypes = [P, N, P, N, P, ctypes.c_int, ctypes.c_uint64, P, U8P, N]
    lib.shrincs_c_sign.restype = N
    lib.shrincs_c_select_leaf.argtypes = [ctypes.c_uint8, ctypes.c_uint8, ctypes.c_int, ctypes.c_uint64,
                                          ctypes.POINTER(ctypes.c_uint64), U8P]
    lib.shrincs_c_select_leaf.restype = ctypes.c_int
    lib.shrincs_c_signature_size.argtypes = [ctypes.c_uint8]
    lib.shrincs_c_signature_size.restype = N
    spec = importlib.util.spec_from_file_location("shrincs_reference", ref_path)
    assert spec is not None and spec.loader is not None
    ref = importlib.util.module_from_spec(spec)
    sys.modules["shrincs_reference"] = ref
    spec.loader.exec_module(ref)
    _lib, _ref = lib, ref


# The C++ port.

def c_verify(msg: bytes, sig: bytes, ctx: bytes, pk: bytes) -> bool:
    return _lib.shrincs_c_verify(msg, len(msg), sig, len(sig), ctx, len(ctx), pk, len(pk)) == 1


def c_keygen(seed: bytes, shape: int, depth: int):
    sk, pk = (ctypes.c_uint8 * 82)(), (ctypes.c_uint8 * 48)()
    if not _lib.shrincs_c_keygen(seed, shape, depth, sk, pk):
        return None
    return bytes(sk), bytes(pk)


def c_sign(msg: bytes, ctx: bytes, sk: bytes, state, rand):
    buf = (ctypes.c_uint8 * 8192)()
    n = _lib.shrincs_c_sign(msg, len(msg), ctx, len(ctx), sk, state is not None, state or 0, rand, buf, len(buf))
    return bytes(buf[:n]) if n else None


def c_select(shape: int, depth: int, state):
    index, height = ctypes.c_uint64(), ctypes.c_uint8()
    if not _lib.shrincs_c_select_leaf(shape, depth, state is not None, state or 0, ctypes.byref(index), ctypes.byref(height)):
        return None
    return (index.value, height.value)


# The reference.

def py_verify(msg: bytes, sig: bytes, ctx: bytes, pk: bytes):
    try:
        return bool(_ref.shrincs_verify(msg, sig, ctx, pk))
    except Exception as e:  # the reference does not check every precondition
        return f"exception {type(e).__name__}"


def py_signature_size(indicator: int) -> int:
    if indicator == STATELESS_INDICATOR:
        return _ref.SHRINCS_SL_SIGNATURE_SIZE
    depth = 255 - indicator
    return 1 + 16 + (min(depth, 64) + 7) // 8 + 2 + 512 + 16 * depth


def seed_for(label: str) -> bytes:
    return (hashlib.sha256(label.encode() + b"1").digest() + hashlib.sha256(label.encode() + b"2").digest())[:48]


def record(kind: str, **fields) -> dict[str, Any]:
    return {"kind": kind, **{k: (v.hex() if isinstance(v, bytes) else v) for k, v in fields.items()}}


# Phases.

def phase_select():
    """Leaf selection and signature sizes: small enough to run in the main process."""
    cases, bad = 0, []
    for indicator in range(256):
        cases += 1
        if _lib.shrincs_c_signature_size(indicator) != py_signature_size(indicator):
            bad.append(record("signature-size", indicator=indicator, cpp=_lib.shrincs_c_signature_size(indicator),
                              py=py_signature_size(indicator)))
    for shape in (UNBALANCED, BALANCED):
        for depth in range(256):
            if shape == BALANCED and depth > _ref.BXMSS_MAX_DEPTH:
                continue  # the reference asserts a valid structure; the C++ side is checked below
            counters = {0, 1, 2, depth - 1, depth, depth + 1, 2**63, 2**64 - 1}
            if depth < 64:
                counters |= {2**depth - 1, 2**depth, 2**depth + 1}
            for state in sorted(c for c in counters if 0 <= c < 2**64) + [None]:
                cases += 1
                cpp, py = c_select(shape, depth, state), _ref.shrincs_sf_leaf_select(bytes([shape, depth]), state)
                if cpp != (tuple(py) if py is not None else None):
                    bad.append(record("select", shape=shape, depth=depth, state=state, cpp=cpp, py=py))
    # Structures the reference refuses to handle: the C++ port must select no leaf.
    for shape, depth in [(2, 1), (255, 8)] + [(BALANCED, d) for d in (65, 100, 255)]:
        for state in (0, 1, None):
            cases += 1
            if c_select(shape, depth, state) is not None:
                bad.append(record("select-invalid", shape=shape, depth=depth, state=state))
    return {"phase": "select", "cases": cases, "bad": bad}


KEYGEN_CASES = [(UNBALANCED, d) for d in (0, 1, 2, 8, 255)] + [(BALANCED, d) for d in (0, 1, 5, 10)]
KEYGEN_REFUSED = [(2, 5), (255, 0), (BALANCED, 65), (BALANCED, 255)]


def task_keygen(case):
    shape, depth = case
    seed = seed_for(f"keygen {shape} {depth}")
    cpp = c_keygen(seed, shape, depth)
    py = _ref.shrincs_keygen(seed, bytes([shape, depth]))
    refused = isinstance(py, _ref.Err)
    if (cpp is None) != refused or (cpp is not None and cpp != tuple(py)):
        return [record("keygen", shape=shape, depth=depth, seed=seed, cpp=[x.hex() for x in cpp] if cpp else None,
                       py=None if refused else [x.hex() for x in py])]
    return []


SIGN_CASES = [(shape, depth, state, None) for shape, depth, states in [
    (UNBALANCED, 1, [0, 1]), (UNBALANCED, 8, [0, 3, 7, 8, 9]), (UNBALANCED, 255, [0, 254, 255]),
    (BALANCED, 1, [0, 1, 2]), (BALANCED, 5, [0, 17, 31]), (BALANCED, 8, [0, 200, 255]),
    (UNBALANCED, 0, [0]),  # a depth-zero tree selects no leaf, so these sign statelessly
] for state in states] + [(UNBALANCED, 8, None, None), (UNBALANCED, 8, None, bytes(range(16))), (BALANCED, 5, None, None)]
SIGN_INPUTS = [(bytes(range(32)), CTX_BITCOIN), (b"", b""), (bytes(100), bytes(range(255)))]


def task_sign(i_case):
    i, (shape, depth, state, rand) = i_case
    msg, ctx = SIGN_INPUTS[i % len(SIGN_INPUTS)]
    sk, _ = c_keygen(seed_for(f"sign {shape} {depth}"), shape, depth)
    cpp = c_sign(msg, ctx, sk, state, rand)
    py = _ref.shrincs_sign(msg, ctx, sk, state, rand)
    if isinstance(py, _ref.Err) or cpp != py:
        return [record("sign", shape=shape, depth=depth, state=state, rand=rand, msg=msg, ctx=ctx,
                       cpp=cpp, py=None if isinstance(py, _ref.Err) else py)]
    return []


VERIFY_STRUCTURES = [(UNBALANCED, d) for d in (0, 1, 2, 3, 8, 31, 64, 65, 200, 255)] + [(BALANCED, d) for d in (1, 2, 3, 4, 6)]


def random_message(rng) -> bytes:
    r = rng.random()
    return rng.randbytes(32) if r < 0.7 else b"" if r < 0.8 else rng.randbytes(rng.randrange(1, 201))


def random_ctx(rng) -> bytes:
    r = rng.random()
    if r < 0.4:
        return CTX_BITCOIN
    if r < 0.6:
        return b""
    return rng.randbytes(rng.randrange(1, 65)) if r < 0.9 else rng.randbytes(255)


def flip(data: bytes, lo: int, hi: int, rng) -> bytes:
    b = bytearray(data)
    b[rng.randrange(lo, hi)] ^= 1 << rng.randrange(8)
    return bytes(b)


def regions(sig: bytes) -> dict[str, tuple[int, int]]:
    if sig[0] == STATELESS_INDICATOR:
        out, off = {"R": (1, 17), "fors": (17, 17 + 2240)}, 17 + 2240
        for layer in range(5):
            out[f"layer{layer}-wots"], out[f"layer{layer}-auth"] = (off, off + 560), (off + 560, off + 704)
            off += 704
        assert off == SL_SIGNATURE_SIZE
        return out
    ib = (min(255 - sig[0], 64) + 7) // 8
    return {"R": (1, 17), "index": (17, 17 + ib), "grind": (17 + ib, 19 + ib), "chains": (19 + ib, 531 + ib),
            "auth": (531 + ib, len(sig))}


def mutations(msg: bytes, sig: bytes, ctx: bytes, pk: bytes, rng):
    out = []
    for name, (lo, hi) in regions(sig).items():
        if hi > lo:
            out.append((f"flip-{name}", msg, flip(sig, lo, hi, rng), ctx, pk))
    stateless = sig[0] == STATELESS_INDICATOR
    for _ in range(16 if stateless else 4):
        out.append(("flip-any", msg, flip(sig, 0, len(sig), rng), ctx, pk))
    other = rng.choice([v for v in range(256) if v != sig[0]])
    out.append(("indicator", msg, bytes([other]) + sig[1:], ctx, pk))
    for h in sorted({max(sig[0] - 1, 0), min(sig[0] + 1, 254)} - {sig[0]}):
        n = py_signature_size(h)
        body = sig[1:n] if n <= len(sig) else sig[1:] + rng.randbytes(n - len(sig))
        out.append(("indicator-resized", msg, bytes([h]) + body, ctx, pk))
    if not stateless:
        depth = 255 - sig[0]
        ib = (min(depth, 64) + 7) // 8
        index = int.from_bytes(sig[17:17 + ib], "big")
        if depth < 64 and 8 * ib > depth:  # an index past the tree, in the unused high bits
            high = index | (1 << rng.randrange(depth, 8 * ib))
            out.append(("index-high-bit", msg, sig[:17] + high.to_bytes(ib, "big") + sig[17 + ib:], ctx, pk))
        out.append(("index-other", msg, sig[:17] + (index ^ 1).to_bytes(ib, "big") + sig[17 + ib:], ctx, pk))
    out.append(("truncated", msg, sig[:-1], ctx, pk))
    out.append(("extended", msg, sig + rng.randbytes(1), ctx, pk))
    out.append(("message", flip(msg, 0, len(msg), rng) if msg else b"\x00", sig, ctx, pk))
    out.append(("message-longer", msg + b"\x00", sig, ctx, pk))
    out.append(("ctx", msg, sig, flip(ctx, 0, len(ctx), rng) if ctx else b"\x00", pk))
    out.append(("ctx-256", msg, sig, ctx.ljust(256, b"\x00"), pk))
    for name, lo in (("pk_seed", 0), ("sl_root", 16), ("sf_root", 32)):
        out.append((f"pubkey-{name}", msg, sig, ctx, flip(pk, lo, lo + 16, rng)))
    out.append(("pubkey-short", msg, sig, ctx, pk[:47]))
    return out


def task_verify(args):
    seed, deadline, stateless_share = args
    rng = random.Random(seed)
    keys = []
    for shape, depth in VERIFY_STRUCTURES:
        sk, pk = c_keygen(seed_for(f"verify {seed} {shape} {depth}"), shape, depth)
        keys.append((shape, depth, sk, pk))
    counts = {"stateful": 0, "stateless": 0, "garbage": 0, "valid": 0, "precondition": 0}
    bad, py_seconds = [], 0.0

    def check(kind, msg, sig, ctx, pk, valid=False):
        nonlocal py_seconds
        cpp = c_verify(msg, sig, ctx, pk)
        t = time.perf_counter()
        py = py_verify(msg, sig, ctx, pk)
        py_seconds += time.perf_counter() - t
        if isinstance(py, str):
            ok = len(ctx) > 255 and not cpp
            counts["precondition"] += ok
        else:
            ok = cpp == py and (cpp or not valid)
        if not ok and len(bad) < MAX_RECORDED:
            bad.append(record(kind, msg=msg, sig=sig, ctx=ctx, pk=pk, cpp=cpp, py=py, valid=valid))
        return ok

    failures = 0
    while time.time() < deadline:
        shape, depth, sk, pk = rng.choice(keys)
        stateless = depth == 0 or rng.random() < stateless_share
        state = None if stateless else rng.randrange(depth + 1 if shape == UNBALANCED else 2**depth)
        rand = rng.randbytes(16) if stateless and rng.random() < 0.5 else None
        msg, ctx = random_message(rng), random_ctx(rng)
        sig = c_sign(msg, ctx, sk, state, rand)
        kind = "stateless" if stateless else "stateful"
        if sig is None or (sig[0] == STATELESS_INDICATOR) != stateless:
            failures += 1
            if len(bad) < MAX_RECORDED:
                bad.append(record("c-sign", shape=shape, depth=depth, state=state, msg=msg, ctx=ctx, sig=sig))
            continue
        cases = [("valid", msg, sig, ctx, pk)] + mutations(msg, sig, ctx, pk, rng)
        for name, m, s, c, p in cases:
            counts[kind] += 1
            counts["valid"] += name == "valid"
            failures += not check(f"{kind}-{name}", m, s, c, p, valid=name == "valid")
        # Random signatures: one of the length its indicator byte implies, one of a random length.
        indicator = rng.randrange(256)
        for junk in (bytes([indicator]) + rng.randbytes(py_signature_size(indicator) - 1),
                     rng.randbytes(rng.choice([0, 1, rng.randrange(2, 6000)]))):
            counts["garbage"] += 1
            failures += not check("garbage", random_message(rng), junk, random_ctx(rng), rng.randbytes(48))
    return {"counts": counts, "failures": failures, "bad": bad, "py_seconds": py_seconds}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seconds", type=float, default=60, help="how long the verify phase runs (default 60)")
    parser.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 1), help="worker processes")
    parser.add_argument("--seed", type=int, default=1, help="random seed (default 1)")
    parser.add_argument("--stateless-share", type=float, default=0.15, help="share of verify rounds that sign statelessly")
    parser.add_argument("--lib", help="a library built before, instead of compiling one")
    parser.add_argument("--reference", default=str(REPO / "test" / "functional" / "test_framework" / "shrincs.py"),
                        help="the reference shrincs.py")
    parser.add_argument("--out", help="folder for the library and disagreements.jsonl (default: a new temporary folder)")
    args = parser.parse_args()
    if sys.version_info < (3, 11):
        sys.exit("The reference needs Python 3.11 or newer.")

    out = Path(args.out) if args.out else Path(tempfile.mkdtemp(prefix="shrincs-diff-"))
    out.mkdir(parents=True, exist_ok=True)
    lib = Path(args.lib) if args.lib else build_library(out)
    reference_sha256 = hashlib.sha256(Path(args.reference).read_bytes()).hexdigest()
    print(f"DIFF setup: seed {args.seed}, {args.jobs} jobs, verify phase {args.seconds:g} s, "
          f"reference sha256 {reference_sha256}", flush=True)
    load(str(lib), args.reference)

    start = time.time()
    results = [phase_select()]
    with multiprocessing.get_context("spawn").Pool(args.jobs, initializer=load, initargs=(str(lib), args.reference)) as pool:
        keygen = pool.map_async(task_keygen, KEYGEN_CASES + KEYGEN_REFUSED, chunksize=1)
        sign = pool.map_async(task_sign, list(enumerate(SIGN_CASES)), chunksize=1)
        results.append({"phase": "keygen", "cases": len(KEYGEN_CASES) + len(KEYGEN_REFUSED), "bad": sum(keygen.get(), [])})
        results.append({"phase": "sign", "cases": len(SIGN_CASES), "bad": sum(sign.get(), [])})
        print(f"DIFF select, keygen and sign took {time.time() - start:.0f} s", flush=True)
        deadline = time.time() + args.seconds
        verify = pool.map(task_verify, [(args.seed * 1000 + j, deadline, args.stateless_share) for j in range(args.jobs)], chunksize=1)

    counts = {k: sum(v["counts"][k] for v in verify) for k in verify[0]["counts"]}
    verify_failures = sum(v["failures"] for v in verify)
    results.append({"phase": "verify", "cases": counts["stateful"] + counts["stateless"] + counts["garbage"],
                    "bad": sum((v["bad"] for v in verify), []), "failures": verify_failures})
    total_cases, total_bad = 0, 0
    with open(out / "disagreements.jsonl", "w") as f:
        for r in results:
            n_bad = r.get("failures", len(r["bad"]))
            total_cases += r["cases"]
            total_bad += n_bad
            print(f"DIFF {r['phase']}: {r['cases']} cases, {n_bad} disagreements", flush=True)
            for b in r["bad"]:
                f.write(json.dumps(b) + "\n")
            for b in r["bad"][:3]:
                print("  " + json.dumps(b)[:400])
    py_seconds = sum(v["py_seconds"] for v in verify)
    print(f"DIFF verify detail: {counts['stateful']} stateful and {counts['stateless']} stateless cases "
          f"({counts['valid']} valid signatures), {counts['garbage']} random signatures, {counts['precondition']} "
          f"contexts over 255 bytes that the reference raised on; reference verify time {py_seconds:.0f} s", flush=True)
    print(f"DIFF total: {total_cases} cases, {total_bad} disagreements, {time.time() - start:.0f} s, "
          f"details in {out / 'disagreements.jsonl'}", flush=True)
    sys.exit(1 if total_bad else 0)


if __name__ == "__main__":
    main()

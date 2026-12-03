# SHRINCS differential test

`shrincs_diff.py` runs the C++ SHRINCS port (`src/crypto/shrincs.cpp`) next to the SHRINCS
authors' reference code, and checks that both give the same answer to every input.

The reference is the vendored `test/functional/test_framework/shrincs.py`. Below its marker line it
is `impl/shrincs.py` from [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) at commit
`ab78e53e09736576adc53a76a0e6aa0efbc8b6b7`, byte for byte, used under the MIT license.

## What it compares

| Phase | Inputs | Must match |
|---|---|---|
| select | Every indicator byte; both tree shapes at every depth, with counters at and around each tree's edges; unknown shapes and too-deep trees | Signature length per indicator byte, and the leaf each counter selects |
| keygen | Unbalanced depths 0, 1, 2, 8 and 255; balanced depths 0, 1, 5 and 10; four structures both must refuse | Secret and public keys, byte for byte |
| sign | Stateful signatures at the first, middle and last leaves of six trees; stateless signatures, with and without `opt_rand` | Signatures, byte for byte |
| verify | For `--seconds`, in every job: a fresh C++ signature, then mutations of it. They flip a bit in each signature part (R, leaf index, grind counter, chains, authentication path; for stateless signatures R, FORS and each hypertree layer), change the indicator byte, set unused leaf-index bits, cut or extend the signature, and change the message, the context and each part of the public key. Random signatures come with each round. | Accept or reject, for every input. Both must accept every fresh signature. |

The reference raises an exception for a context over 255 bytes, where the C++ port returns false.
That pair counts as agreement. Any other difference is printed with its inputs in hex and saved to
`disagreements.jsonl`, and the exit code is 1.

Not compared: keys and signatures for balanced trees deeper than 20. The C++ signer refuses them
(`SIGNER_MAX_BALANCED_DEPTH`), and the reference allows up to 64. The verify phase signs with the C++
port only, so the reference signs only in the sign phase.

## Run it

From the repository root, with Python 3.11 or newer and a C++20 compiler (`CXX`, default `c++`):

```
python3 contrib/p2mr-pq/shrincs-diff/shrincs_diff.py --seconds 60 --jobs 8
```

The script compiles the port with plain C++ SHA-256 into a shared library, so it needs no build
of Bitcoin Core. `--lib` reuses a library from an earlier run, `--seed` changes the random inputs,
and `--out` keeps the library and the results in a folder of your choice. The reference is slow,
so most of the time goes into its verifier.

## Results

On 4 Dec 2026, `--seconds 3300 --jobs 12 --seed 2` against the reference at `ab78e53e` found no
disagreement in 7,104,836 cases:

| Phase | Cases | Disagreements |
|---|---:|---:|
| select | 3,512 | 0 |
| keygen | 13 | 0 |
| sign | 23 | 0 |
| verify | 7,101,288 | 0 |

The verify cases were 4,623,343 stateful and 2,005,023 stateless cases, made from 236,461 valid
signatures and their mutations, and 472,922 random signatures. 236,461 of them had a context over 255
bytes, on which the reference raised an error and the C++ code returned false. The reference spent
11,188 s of CPU time verifying.

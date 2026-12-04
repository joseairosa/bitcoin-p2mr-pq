#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Reference code for the P2MR wallet drafts in doc/p2mr-wallet/.

It follows the three drafts, not the C++ code, so that the two can check each other:

- shrincs-derivation.md: SHRINCS keys from a seed, and the sprv/tspr strings;
- mr-descriptors.md: leaf scripts, leaf versions, outputs and witness sizes of mr() descriptors;
- p2mr-psbt.md: the PSBT fields for P2MR inputs and outputs and for SHRINCS keys.

contrib/p2mr-wallet/gen_vectors.py uses it to write the JSON test vectors, and
rpc_p2mr_wallet.py uses it to check the node.
"""

from dataclasses import dataclass
import functools
import hashlib
import hmac
from typing import Optional, Union

from .descriptors import descsum_create
from .key import compute_xonly_pubkey, sign_schnorr, verify_schnorr
from .messages import ser_compact_size, ser_string
from .script import (
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    LEAF_VERSION_TAPSCRIPT_PQ,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_NUMEQUAL,
    TaggedHash,
    TaprootSignatureHash,
    p2mr_construct,
    p2mr_control_block,
)
from .segwit_addr import encode_segwit_address
from .shrincs import FXMSS_SHAPE_UNBALANCED, Err, shrincs_keygen, shrincs_sign, shrincs_verify

# Algorithm flags of leaf version 0xc2 (doc/p2mr-pq.md).
FLAG_SHRINCS = 0x01
FLAG_BIP340 = 0x02
SHRINCS_CTX = b"bitcoin-tx"
SHRINCS_PUBKEY_SIZE = 48
SHRINCS_SECKEY_SIZE = 82
SHRINCS_STATELESS_SIG_SIZE = 5777

# shrincs-derivation.md
HARDENED = 0x80000000
SPRV_VERSION_MAIN = bytes.fromhex("0420b902")
SPRV_VERSION_TEST = bytes.fromhex("0436939e")
KEY_STRUCTURE = bytes([FXMSS_SHAPE_UNBALANCED, 31])  # UXMSS, depth 31

# p2mr-psbt.md
PSBT_IN_PQ_SCRIPT_SIG = 0x21
PSBT_IN_PQ_KEY_DERIVATION = 0x22
PSBT_OUT_PQ_KEY_DERIVATION = 0x0b

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _hmac_sha512(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha512).digest()


def _double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def base58check_encode(payload: bytes) -> str:
    data = payload + _double_sha256(payload)[:4]
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58_ALPHABET[r] + out
    for b in data:
        if b != 0:
            break
        out = B58_ALPHABET[0] + out
    return out


def base58check_decode(text: str) -> Optional[bytes]:
    """The payload without its checksum, or None for a bad character or checksum."""
    n = 0
    for ch in text:
        if ch not in B58_ALPHABET:
            return None
        n = n * 58 + B58_ALPHABET.index(ch)
    zeros = len(text) - len(text.lstrip(B58_ALPHABET[0]))
    data = b"\x00" * zeros + (n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b"")
    if len(data) < 4 or _double_sha256(data[:-4])[:4] != data[-4:]:
        return None
    return data[:-4]


def bip39_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """BIP 39 seed of an ASCII mnemonic and passphrase (NFKD leaves ASCII unchanged)."""
    return hashlib.pbkdf2_hmac("sha512", mnemonic.encode(), b"mnemonic" + passphrase.encode(), 2048)


def format_path(path: list[int], apostrophe: bool = False) -> str:
    """'/360h/1h' for [360 | HARDENED, 1 | HARDENED]. Steps here are always hardened."""
    out = ""
    for index in path:
        assert index >= HARDENED
        out += "/" + str(index - HARDENED) + ("'" if apostrophe else "h")
    return out


def hardened_path(*steps: int) -> list[int]:
    return [step | HARDENED for step in steps]


@functools.lru_cache(maxsize=None)
def shrincs_keypair(keygen_seed: bytes) -> tuple:
    """SHRINCS key generation with the structure this draft fixes, remembered for each seed."""
    result = shrincs_keygen(keygen_seed, KEY_STRUCTURE)
    assert not isinstance(result, Err)
    return result


@dataclass(frozen=True)
class ShrincsNode:
    """A node of the hardened-only SHRINCS tree: node key k, chain code c, and BIP 32 style metadata."""
    k: bytes
    c: bytes
    depth: int = 0
    parent_fingerprint: bytes = bytes(4)
    child_number: int = 0

    @classmethod
    def from_seed(cls, seed: bytes) -> "ShrincsNode":
        if not 16 <= len(seed) <= 64:
            raise ValueError("the seed must be 16 to 64 bytes")
        i = _hmac_sha512(b"Bitcoin SHRINCS seed", seed)
        return cls(i[:32], i[32:])

    def fingerprint(self) -> bytes:
        return _hmac_sha512(b"Bitcoin SHRINCS fingerprint", self.k)[:4]

    def child(self, index: int) -> "ShrincsNode":
        if not HARDENED <= index < 2**32:
            raise ValueError("only hardened children exist")
        if self.depth == 255:
            raise ValueError("a node at depth 255 has no children")
        i = _hmac_sha512(self.c, b"\x00" + self.k + index.to_bytes(4, "big"))
        return ShrincsNode(i[:32], i[32:], self.depth + 1, self.fingerprint(), index)

    def derive(self, path: list[int]) -> "ShrincsNode":
        node = self
        for index in path:
            node = node.child(index)
        return node

    def keygen_seed(self) -> bytes:
        return _hmac_sha512(b"Bitcoin SHRINCS keygen", self.k)[:48]

    def keypair(self) -> tuple:
        """(82-byte secret key, 48-byte public key) of this node. Takes seconds in Python the first time."""
        return shrincs_keypair(self.keygen_seed())

    def serialize(self, mainnet: bool) -> bytes:
        version = SPRV_VERSION_MAIN if mainnet else SPRV_VERSION_TEST
        return (version + bytes([self.depth]) + self.parent_fingerprint + self.child_number.to_bytes(4, "big") +
                self.c + b"\x00" + self.k)

    def to_string(self, mainnet: bool) -> str:
        return base58check_encode(self.serialize(mainnet))

    @classmethod
    def from_string(cls, text: str, mainnet: bool) -> "ShrincsNode":
        data = base58check_decode(text)
        if data is None or len(data) != 78:
            raise ValueError("bad checksum or length")
        if data[:4] != (SPRV_VERSION_MAIN if mainnet else SPRV_VERSION_TEST):
            raise ValueError("wrong version for this network")
        depth = data[4]
        parent_fingerprint = data[5:9]
        child_number = int.from_bytes(data[9:13], "big")
        if data[45] != 0:
            raise ValueError("bad pad byte")
        if depth == 0 and (parent_fingerprint != bytes(4) or child_number != 0):
            raise ValueError("a master node has no parent")
        if depth > 0 and child_number < HARDENED:
            raise ValueError("unhardened child number")
        return cls(data[46:78], data[13:45], depth, parent_fingerprint, child_number)


@dataclass
class EcKey:
    """A secp256k1 key in an mr() leaf."""
    xonly: bytes
    public: str
    private: Optional[str] = None
    seckey: Optional[bytes] = None

    @classmethod
    def from_secret(cls, secret: bytes, wif: str) -> "EcKey":
        xonly, _ = compute_xonly_pubkey(secret)
        return cls(xonly, xonly.hex(), wif, secret)

    @classmethod
    def from_xonly(cls, xonly: bytes) -> "EcKey":
        return cls(xonly, xonly.hex())


@dataclass
class ShrincsKey:
    """A SHRINCS key in an mr() leaf, with its origin."""
    pubkey: bytes
    public: str
    fingerprint: bytes
    path: list[int]
    private: Optional[str] = None
    seckey: Optional[bytes] = None
    # The private form as a person may type it, when that differs from `private`.
    written: Optional[str] = None

    def public_only(self) -> "ShrincsKey":
        return ShrincsKey(self.pubkey, self.public, self.fingerprint, self.path)


def shrincs_key(ext: ShrincsNode, steps: list[int], mainnet: bool, *, apostrophe: bool = False,
                origin: Optional[tuple[bytes, list[int], bool]] = None) -> ShrincsKey:
    """The key that `ext` followed by `steps` gives, as mr-descriptors.md writes it.

    origin is an explicit (fingerprint, path, apostrophe) written before the extended key, and
    apostrophe is the marker of the steps after it. A key expression is written back with one
    marker, as Bitcoin Core writes every key: the marker of the last hardened step written, in
    the steps or else in the origin. `written` keeps the markers as given."""
    seckey, pubkey = ext.derive(steps).keypair()
    if origin is None:
        fingerprint, origin_path, origin_apostrophe = ext.fingerprint(), [], False
    else:
        fingerprint, origin_path, origin_apostrophe = origin
    full_path = list(origin_path) + list(steps)
    marker = apostrophe if steps else (origin_apostrophe if origin_path else False)

    def origin_text(use_apostrophe: bool) -> str:
        if origin is None:
            return ""
        return "[" + fingerprint.hex() + format_path(origin_path, use_apostrophe) + "]"

    public = "[" + fingerprint.hex() + format_path(full_path, marker) + "]" + pubkey.hex()
    private = origin_text(marker) + ext.to_string(mainnet) + format_path(steps, marker)
    written = origin_text(origin_apostrophe) + ext.to_string(mainnet) + format_path(steps, apostrophe)
    return ShrincsKey(pubkey, public, fingerprint, full_path, private, seckey, written if written != private else None)


Key = Union[EcKey, ShrincsKey]


def element_size(n: int) -> int:
    """Bytes of one witness stack element of n bytes, with its length prefix."""
    return len(ser_compact_size(n)) + n


@dataclass
class Leaf:
    """pk(), multi_a() or sortedmulti_a() in an mr() tree."""
    func: str
    keys: list[Key]
    threshold: int = 1

    def __post_init__(self):
        assert self.func in ("pk", "multi_a", "sortedmulti_a")
        if self.func == "pk":
            assert len(self.keys) == 1 and self.threshold == 1
        else:
            assert 1 <= self.threshold <= len(self.keys)

    @property
    def is_pq(self) -> bool:
        return any(isinstance(key, ShrincsKey) for key in self.keys)

    @property
    def version(self) -> int:
        return LEAF_VERSION_TAPSCRIPT_PQ if self.is_pq else LEAF_VERSION_TAPSCRIPT

    def script_key(self, key: Key) -> bytes:
        if not self.is_pq:
            assert isinstance(key, EcKey)
            return key.xonly
        if isinstance(key, ShrincsKey):
            return bytes([FLAG_SHRINCS]) + key.pubkey
        return bytes([FLAG_BIP340]) + key.xonly

    def script_keys(self) -> list[bytes]:
        keys = [self.script_key(key) for key in self.keys]
        return sorted(keys) if self.func == "sortedmulti_a" else keys

    def key_for(self, script_key: bytes) -> Key:
        for key in self.keys:
            if self.script_key(key) == script_key:
                return key
        raise KeyError(script_key.hex())

    def script(self) -> bytes:
        keys = self.script_keys()
        if self.func == "pk":
            return bytes(CScript([keys[0], OP_CHECKSIG]))
        ops = [keys[0], OP_CHECKSIG]
        for key in keys[1:]:
            ops += [key, OP_CHECKSIGADD]
        ops += [self.threshold, OP_NUMEQUAL]
        return bytes(CScript(ops))

    def leaf_hash(self) -> bytes:
        return TaggedHash("TapLeaf", bytes([self.version]) + ser_string(self.script()))

    def text(self, private: bool, written: bool = False) -> str:
        """The leaf with public keys, or with private keys where known. written: private keys
        as a person typed them (see shrincs_key)."""
        def key_text(key: Key) -> str:
            if private and written and getattr(key, "written", None):
                return key.written
            return key.private if private and key.private else key.public
        keys = ",".join(key_text(key) for key in self.keys)
        if self.func == "pk":
            return f"pk({keys})"
        return f"{self.func}({self.threshold},{keys})"

    def max_sat(self) -> tuple[int, int]:
        """(bytes, elements) of the largest satisfaction, before the script and the control block.

        A signature is at its largest with a sighash byte: 65 bytes for BIP 340 and 5,778 for
        SHRINCS. An unused key in multi_a takes one empty element."""
        sizes = sorted((element_size(SHRINCS_STATELESS_SIG_SIZE + 1) if isinstance(key, ShrincsKey) else element_size(65))
                       for key in self.keys)
        if self.func == "pk":
            return sizes[0], 1
        largest = sizes[len(sizes) - self.threshold:]
        return sum(largest) + (len(self.keys) - self.threshold) * element_size(0), len(self.keys)

    def witness(self, sigs: dict[bytes, bytes], control_block: bytes) -> Optional[list[bytes]]:
        """The finalizer's witness from the signatures it has (script key -> signature), or None.

        In multi_a it uses the `threshold` smallest signatures, the earlier key first on a tie."""
        keys = self.script_keys()
        have = sorted((len(sigs[key]), i) for i, key in enumerate(keys) if key in sigs)
        if len(have) < self.threshold:
            return None
        chosen = {i for _, i in have[:self.threshold]}
        stack = [sigs[keys[i]] if i in chosen else b"" for i in reversed(range(len(keys)))]
        return stack + [self.script(), control_block]


Tree = Union[Leaf, tuple]


def tree_text(tree: Tree, private: bool, written: bool = False) -> str:
    if isinstance(tree, Leaf):
        return tree.text(private, written)
    left, right = tree
    return "{" + tree_text(left, private, written) + "," + tree_text(right, private, written) + "}"


def tree_leaves(tree: Tree, depth: int = 0) -> list[tuple[int, Leaf]]:
    """(depth, leaf) for each leaf, depth first, left to right."""
    if isinstance(tree, Leaf):
        return [(depth, tree)]
    left, right = tree
    return tree_leaves(left, depth + 1) + tree_leaves(right, depth + 1)


@dataclass
class MrDescriptor:
    tree: Tree
    mainnet: bool = False

    def text(self, private: bool = False, written: bool = False) -> str:
        return "mr(" + tree_text(self.tree, private, written) + ")"

    def public(self) -> str:
        return descsum_create(self.text(False))

    def private(self) -> str:
        return descsum_create(self.text(True))

    def _construct_items(self, tree: Tree, counter: list[int]):
        if isinstance(tree, Leaf):
            name = f"L{counter[0]}"
            counter[0] += 1
            return (name, tree.script(), tree.version)
        left, right = tree
        return [self._construct_items(left, counter), self._construct_items(right, counter)]

    def info(self):
        items = self._construct_items(self.tree, [0])
        assert isinstance(items, list), "an mr() tree has at least two leaves"
        return p2mr_construct(items)

    def merkle_root(self) -> bytes:
        return self.info().merkle_root

    def script_pubkey(self) -> bytes:
        return bytes(self.info().scriptPubKey)

    def address(self, hrp: Optional[str] = None) -> str:
        return encode_segwit_address(hrp or ("bc" if self.mainnet else "bcrt"), 2, self.merkle_root())

    def leaves(self) -> list[dict]:
        """Each leaf, depth first: depth, leaf, script, leaf hash and control block."""
        info = self.info()
        out = []
        for n, (depth, leaf) in enumerate(tree_leaves(self.tree)):
            leaf_info = info.leaves[f"L{n}"]
            assert leaf_info.script == leaf.script() and leaf_info.version == leaf.version
            control_block = p2mr_control_block(leaf_info)
            assert len(control_block) == 1 + 32 * depth
            out.append({"depth": depth, "leaf": leaf, "script": leaf.script(), "version": leaf.version,
                        "leaf_hash": leaf_info.leaf_hash, "control_block": control_block})
        return out

    def max_satisfaction(self) -> tuple[int, int]:
        """(weight, elements) of the largest witness of any leaf: satisfaction, script, control block."""
        weight, elems = 0, 0
        for item in self.leaves():
            sat_bytes, sat_elems = item["leaf"].max_sat()
            total = sat_bytes + element_size(len(item["script"])) + element_size(len(item["control_block"]))
            weight = max(weight, total)
            elems = max(elems, sat_elems + 2)
        return weight, elems

    def keys(self) -> list[Key]:
        out = []
        for _, leaf in tree_leaves(self.tree):
            out.extend(leaf.keys)
        return out


def root_from_control_block(leaf_hash: bytes, control_block: bytes) -> bytes:
    """The Merkle root a BIP 360 control block commits to, for a leaf hash (BIP 341 branch hashing)."""
    assert len(control_block) >= 1 and (len(control_block) - 1) % 32 == 0
    node = leaf_hash
    for i in range(1, len(control_block), 32):
        sibling = control_block[i:i + 32]
        node = TaggedHash("TapBranch", min(node, sibling) + max(node, sibling))
    return node


def witness_size(stack: list[bytes]) -> int:
    """Serialized size of a witness stack, with its element count."""
    return len(ser_compact_size(len(stack))) + sum(element_size(len(item)) for item in stack)


def leaf_sighash(tx, spent_outputs, input_index: int, script: bytes, leaf_version: int, key_version: int,
                 hash_type: int = 0) -> bytes:
    """BIP 341/342 signature hash of a P2MR script path spend. key_version is 0 in a 0xc0 leaf and
    the key's flag in a 0xc2 leaf."""
    return TaprootSignatureHash(tx, spent_outputs, hash_type, input_index, scriptpath=True,
                                leaf_script=CScript(script), codeseparator_pos=0xffffffff, leaf_ver=leaf_version,
                                key_ver=key_version)


def sign_shrincs(sighash: bytes, seckey: bytes, state_ctr: Optional[int], hash_type: int = 0) -> bytes:
    """A SHRINCS signature for a 0xc2 leaf: stateful with state_ctr, stateless without it."""
    sig = shrincs_sign(sighash, SHRINCS_CTX, seckey, state_ctr, None)
    assert not isinstance(sig, Err)
    assert shrincs_verify(sighash, sig, SHRINCS_CTX, seckey[32:64] + seckey[66:82])
    return sig + (bytes([hash_type]) if hash_type else b"")


def sign_bip340(sighash: bytes, seckey: bytes, hash_type: int = 0) -> bytes:
    sig = sign_schnorr(seckey, sighash)
    return sig + (bytes([hash_type]) if hash_type else b"")


def shrincs_sig_size(indicator: int) -> int:
    """Size of a SHRINCS signature from its first byte (SHRINCS draft: 255 is stateless, and any
    other value is the height of a stateful leaf)."""
    if indicator == 255:
        return SHRINCS_STATELESS_SIG_SIZE
    leaf_depth = 255 - indicator
    return 1 + 16 + (min(leaf_depth, 64) + 7) // 8 + 514 + 16 * leaf_depth


def verify_leaf_signature(script_key: bytes, leaf_version: int, sig: bytes, tx, spent_outputs,
                          input_index: int, script: bytes) -> bool:
    """Checks one signature from a leaf's witness against its key, as the 0xc0 and 0xc2 rules say."""
    if leaf_version == LEAF_VERSION_TAPSCRIPT:
        flag, key = None, script_key
    else:
        flag, key = script_key[0], script_key[1:]
    hash_type = 0
    if flag == FLAG_SHRINCS:
        if not sig:
            return False
        size = shrincs_sig_size(sig[0])
        if len(sig) == size + 1 and sig[-1] != 0:
            hash_type, sig = sig[-1], sig[:-1]
        elif len(sig) != size:
            return False
        sighash = leaf_sighash(tx, spent_outputs, input_index, script, leaf_version, FLAG_SHRINCS, hash_type)
        return shrincs_verify(sighash, sig, SHRINCS_CTX, key)
    assert flag in (None, FLAG_BIP340)
    if len(sig) == 65 and sig[64] != 0:
        hash_type, sig = sig[64], sig[:64]
    elif len(sig) != 64:
        return False
    sighash = leaf_sighash(tx, spent_outputs, input_index, script, leaf_version, 0 if flag is None else flag, hash_type)
    return verify_schnorr(key, sig, sighash)


def derivation_value(leaf_hashes: list[bytes], fingerprint: bytes, path: list[int]) -> bytes:
    """Value of PSBT_IN_PQ_KEY_DERIVATION and PSBT_OUT_PQ_KEY_DERIVATION, as of BIP 371's
    PSBT_IN_TAP_BIP32_DERIVATION: leaf hashes, fingerprint, little-endian path steps."""
    return (ser_compact_size(len(leaf_hashes)) + b"".join(leaf_hashes) + fingerprint +
            b"".join(index.to_bytes(4, "little") for index in path))


def parse_derivation_value(value: bytes) -> tuple[list[bytes], bytes, list[int]]:
    n = value[0]
    assert n < 0xfd
    hashes = [value[1 + 32 * i:33 + 32 * i] for i in range(n)]
    rest = value[1 + 32 * n:]
    assert len(rest) >= 4 and len(rest) % 4 == 0
    path = [int.from_bytes(rest[i:i + 4], "little") for i in range(4, len(rest), 4)]
    return hashes, rest[:4], path


def tap_tree_value(desc: MrDescriptor) -> bytes:
    """Value of PSBT_OUT_TAP_TREE for a P2MR output: depth, leaf version, script, depth first."""
    return b"".join(bytes([item["depth"], item["version"]]) + ser_string(item["script"]) for item in desc.leaves())

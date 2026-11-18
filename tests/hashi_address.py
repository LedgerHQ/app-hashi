"""
Independent derivation of the Hashi deposit address, used to build the deposit outputs of the tests.

It follows the construction the app verifies:

    ikm   = x(P) || sui_address
    okm   = HKDF-SHA3-256(ikm, salt = "", info = "", L = 64)
    h     = x(P + (okm mod n) * G)
    tree  = {multi_a(2, G_btc, h), and_v(v:older(4204429), pk(h))}
    Q     = NUMS + TapTweak(NUMS || merkle_root) * G, as the output key of a taproot output

Only the Python standard library is used, so that the result does not depend on the elliptic curve
code of the app or of a third-party package.
"""

import hashlib
import hmac
from typing import Optional, Tuple

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

Point = Optional[Tuple[int, int]]

# BIP-341 example internal key with no known discrete logarithm
NUMS_X = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")

# BIP-68 relative time lock of 10125 units of 512 seconds
RECOVERY_CSV_DELAY = 0x0040278D

SHA3_256_BLOCK_SIZE = 136

# testnet keys pinned in the app
TESTNET_MPC_MASTER_KEY = bytes.fromhex(
    "02f8d7d783e41fa1d3008f1fa33499fb07171732b8f413ce4431154318efac7bcb")
TESTNET_GUARDIAN_KEY = bytes.fromhex(
    "7a708f475562163946faaa1626e65c8907ee1007a1916e7415940fdc33fe7cd3")

# mainnet keys pinned in the app
MAINNET_MPC_MASTER_KEY = bytes.fromhex(
    "0296f87c7ed4ee4b0ada70e6c66df253fffdbb62e17bc5466306d0e34e6cb71f83")
MAINNET_GUARDIAN_KEY = bytes.fromhex(
    "5c478afca04c09b5c7cfd12afee3ca43d6dba0d5767576779ceedef6e34d4d4a")


def point_add(a: Point, b: Point) -> Point:
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return (x, (slope * (a[0] - x) - a[1]) % P)


def point_mul(k: int, point: Point) -> Point:
    result: Point = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def lift_x(x: int, odd: bool = False) -> Point:
    """Returns the point with the given x and the requested y parity, or None if x is not on the
    curve."""
    if x >= P:
        return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if y * y % P != y_sq:
        return None
    if (y & 1) != int(odd):
        y = P - y
    return (x, y)


def decompress(sec1: bytes) -> Point:
    assert len(sec1) == 33 and sec1[0] in (2, 3)
    return lift_x(int.from_bytes(sec1[1:], "big"), odd=sec1[0] == 3)


def hkdf_sha3_256(ikm: bytes, length: int, salt: bytes = b"", info: bytes = b"") -> bytes:
    """HKDF (RFC 5869) over HMAC-SHA3-256. An empty salt is a key of zero bytes."""
    prk = hmac.new(salt, ikm, hashlib.sha3_256).digest()
    okm, block = b"", b""
    for counter in range(1, -(-length // 32) + 1):
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha3_256).digest()
        okm += block
    return okm[:length]


def derive_child_key(master_key_sec1: bytes, sui_address: bytes) -> bytes:
    """Returns the x-only child key h."""
    assert len(sui_address) == 32
    parent = decompress(master_key_sec1)
    assert parent is not None
    okm = hkdf_sha3_256(master_key_sec1[1:] + sui_address, 64)
    tweak = int.from_bytes(okm, "big") % N
    assert tweak != 0
    child = point_add(parent, point_mul(tweak, G))
    assert child is not None
    return child[0].to_bytes(32, "big")


def tagged_hash(tag: str, data: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


def tapleaf_hash(script: bytes) -> bytes:
    assert len(script) < 0xFD
    return tagged_hash("TapLeaf", bytes([0xC0, len(script)]) + script)


def tapbranch_hash(left: bytes, right: bytes) -> bytes:
    first, second = sorted([left, right])
    return tagged_hash("TapBranch", first + second)


def multi_a_leaf(first_key: bytes, second_key: bytes) -> bytes:
    """<first> OP_CHECKSIG <second> OP_CHECKSIGADD OP_2 OP_NUMEQUAL"""
    return b"\x20" + first_key + b"\xac" + b"\x20" + second_key + b"\xba" + b"\x52" + b"\x9c"


def recovery_leaf(child_key: bytes) -> bytes:
    """<delay> OP_CHECKSEQUENCEVERIFY OP_VERIFY <h> OP_CHECKSIG"""
    return (b"\x03" + RECOVERY_CSV_DELAY.to_bytes(4, "little")[:3] + b"\xb2" + b"\x69" + b"\x20" +
            child_key + b"\xac")


def output_key(internal_key_x: bytes, merkle_root: bytes) -> bytes:
    internal = lift_x(int.from_bytes(internal_key_x, "big"))
    assert internal is not None
    tweak = int.from_bytes(tagged_hash("TapTweak", internal_key_x + merkle_root), "big")
    assert tweak < N
    output = point_add(internal, point_mul(tweak, G))
    assert output is not None
    return output[0].to_bytes(32, "big")


def deposit_witness_program(master_key_sec1: bytes, guardian_xonly: bytes, sui_address: bytes,
                            swap_key_order: bool = False) -> bytes:
    """Returns the 32-byte witness program of the deposit address for the Sui address. With
    swap_key_order, the multi_a keys are in the wrong order (child key first), which yields an
    address the bridge cannot spend."""
    child = derive_child_key(master_key_sec1, sui_address)
    keys = (child, guardian_xonly) if swap_key_order else (guardian_xonly, child)
    root = tapbranch_hash(tapleaf_hash(multi_a_leaf(*keys)), tapleaf_hash(recovery_leaf(child)))
    return output_key(NUMS_X, root)


def deposit_script_pubkey(master_key_sec1: bytes, guardian_xonly: bytes, sui_address: bytes,
                          swap_key_order: bool = False) -> bytes:
    """P2TR scriptPubKey of the deposit address."""
    return b"\x51\x20" + deposit_witness_program(master_key_sec1, guardian_xonly, sui_address,
                                                swap_key_order)


def deposit_script_pubkey_testnet(sui_address: bytes) -> bytes:
    return deposit_script_pubkey(TESTNET_MPC_MASTER_KEY, TESTNET_GUARDIAN_KEY, sui_address)


def deposit_script_pubkey_mainnet(sui_address: bytes) -> bytes:
    return deposit_script_pubkey(MAINNET_MPC_MASTER_KEY, MAINNET_GUARDIAN_KEY, sui_address)


def synthetic_keypair_sec1_xonly(seed: bytes) -> Tuple[bytes, bytes]:
    """Deterministic keys that belong to no network: a SEC1 master key and an x-only guardian key."""
    master = point_mul(int.from_bytes(hashlib.sha256(b"master" + seed).digest(), "big") % N, G)
    guardian = point_mul(int.from_bytes(hashlib.sha256(b"guardian" + seed).digest(), "big") % N, G)
    assert master is not None and guardian is not None
    return (bytes([2 + (master[1] & 1)]) + master[0].to_bytes(32, "big"),
            guardian[0].to_bytes(32, "big"))


# bech32m, to compare the programs with the addresses of the shared vectors and of the frontend

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3


def _bech32_polymod(values) -> int:
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            chk ^= generator[i] if (top >> i) & 1 else 0
    return chk


def decode_segwit_v1_address(address: str) -> bytes:
    """Returns the 32-byte witness program of a bech32m witness v1 address (any network)."""
    hrp, _, data_part = address.lower().rpartition("1")
    data = [_BECH32_CHARSET.index(c) for c in data_part]
    hrp_expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    assert _bech32_polymod(hrp_expanded + data) == _BECH32M_CONST, "bad bech32m checksum"
    assert data[0] == 1, "not a witness v1 address"
    acc, bits, program = 0, 0, []
    for value in data[1:-6]:
        acc = (acc << 5) | value
        bits += 5
        while bits >= 8:
            bits -= 8
            program.append((acc >> bits) & 0xFF)
    assert bits < 5 and (acc & ((1 << bits) - 1)) == 0, "bad padding"
    assert len(program) == 32
    return bytes(program)

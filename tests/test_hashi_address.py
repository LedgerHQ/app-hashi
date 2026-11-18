"""
Self-check of tests/hashi_address.py, the derivation the Ragger tests use to build deposit outputs.

The vectors in data/deposit-address-vectors.json are the shared deposit-address vectors of the
Hashi protocol: MystenLabs/hashi@30dd3bbb6f6489bf553496e651c567651258cb62,
crates/hashi-types/src/bitcoin/fixtures/deposit-address-vectors.json. The master key of the
vectors is an arkworks-compressed point (x little-endian, flags in the last byte); it is converted
to SEC1 here.
"""

import json
from pathlib import Path

import pytest

from . import hashi_address as ha

VECTORS = json.loads((Path(__file__).parent / "data" / "deposit-address-vectors.json").read_text())


def arkworks_to_sec1(data: bytes) -> bytes:
    assert len(data) == 33
    x = int.from_bytes(data[:32], "little")
    negative = bool(data[32] & 0x80)
    assert data[32] & 0x40 == 0, "point at infinity"
    for odd in (False, True):
        point = ha.lift_x(x, odd)
        assert point is not None
        if (point[1] > ha.P - point[1]) == negative:
            return bytes([2 + odd]) + x.to_bytes(32, "big")
    raise ValueError("no point matches the flags")


def test_there_are_sixteen_vectors() -> None:
    assert len(VECTORS) == 16


@pytest.mark.parametrize("index", range(len(VECTORS)))
def test_shared_vector(index: int) -> None:
    vector = VECTORS[index]
    master = arkworks_to_sec1(bytes.fromhex(vector["mpc_public_key"]))
    guardian = bytes.fromhex(vector["guardian_btc_public_key"])
    sui = bytes.fromhex(vector["derivation_path"][2:])

    assert ha.derive_child_key(master, sui).hex() == vector["child_pubkey"]
    program = ha.deposit_witness_program(master, guardian, sui)
    for network in ("mainnet", "signet", "regtest"):
        assert ha.decode_segwit_v1_address(vector["address"][network]) == program


def test_signet_deposit_of_the_frontend() -> None:
    sui = bytes.fromhex("e164189245bd1459c2529e5867031681d87db03aaeeb705571c630b18769297f")
    assert ha.deposit_script_pubkey_testnet(sui) == b"\x51\x20" + ha.decode_segwit_v1_address(
        "tb1pmraa2txmcauv88fvxj6ev0wfemlyy3g0l2nkdtpf5df3npere30s7t0ntn")


@pytest.mark.parametrize("sui, address", [
    # Bitcoin mainnet txid 0a1cebaee5bf19817cdd5b1ff0f643c98d81bdd1d9f66131ee6fc1064c7d667d, output 0
    ("c4eb66ba50ad336e7a71a1527c71b81a58bff1892db22698a987bb2c3100818e",
     "bc1p9fyz5kvyp7luw69lafltlp24twcvqwcr6d6lnz8z0t5ea6u3ra9qf4t7gq"),
    # Bitcoin mainnet txid 52c7ed830ab05f955dfde1860b3e46f11ffbcc3ef07f37f4c0bc9c2bcfd96bd4, output 1
    ("e164189245bd1459c2529e5867031681d87db03aaeeb705571c630b18769297f",
     "bc1pknvgx9c2826pwtx9acy30ccskz9zsjld6l8pdp82c97v0lhc7t7qhttxjx"),
])
def test_mainnet_deposits(sui: str, address: str) -> None:
    assert ha.deposit_script_pubkey_mainnet(bytes.fromhex(sui)) == b"\x51\x20" + \
        ha.decode_segwit_v1_address(address)


def test_swapped_key_order_gives_another_address() -> None:
    sui = bytes([0x11] * 32)
    assert ha.deposit_witness_program(
        ha.TESTNET_MPC_MASTER_KEY, ha.TESTNET_GUARDIAN_KEY, sui, swap_key_order=True
    ) != ha.deposit_witness_program(ha.TESTNET_MPC_MASTER_KEY, ha.TESTNET_GUARDIAN_KEY, sui)


def test_parity_of_the_master_key_matters() -> None:
    sui = bytes([0x11] * 32)
    flipped = bytes([5 - ha.TESTNET_MPC_MASTER_KEY[0]]) + ha.TESTNET_MPC_MASTER_KEY[1:]
    assert ha.derive_child_key(flipped, sui) != ha.derive_child_key(ha.TESTNET_MPC_MASTER_KEY, sui)


def test_hkdf_empty_salt_is_a_zero_salt() -> None:
    ikm = bytes(range(64))
    assert ha.hkdf_sha3_256(ikm, 64) == ha.hkdf_sha3_256(ikm, 64, salt=bytes(32))

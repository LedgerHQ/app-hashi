import base64
from typing import Optional

import pytest

from bip32 import BIP32

from ledger_bitcoin import WalletPolicy
from ledger_bitcoin.common import hash160
from ledger_bitcoin.key import KeyOriginInfo
from ledger_bitcoin.psbt import PSBT, PartiallySignedInput, PartiallySignedOutput
from ledger_bitcoin.tx import COutPoint, CTransaction, CTxIn, CTxOut

from ragger.error import ExceptionRAPDU
from ragger.navigator import Navigator
from ragger.firmware import Firmware

from .conftest import RaggerClient
from .hashi_address import (TESTNET_GUARDIAN_KEY, TESTNET_MPC_MASTER_KEY, deposit_script_pubkey,
                            decode_segwit_v1_address, deposit_script_pubkey_mainnet,
                            synthetic_keypair_sec1_xonly, deposit_script_pubkey_testnet)
from .instructions import *


# Proprietary output field carrying the Sui recipient: type 0xFC, identifier length 5,
# identifier "hashi", subtype 0x00
HASHI_SUI_RECIPIENT_KEY = bytes.fromhex("fc05") + b"hashi" + bytes.fromhex("00")
SUI_RECIPIENT = bytes.fromhex("5f3a9c1e2b7d4806a1c3e5f7092b4d6f8a0c2e4f6b8d0a1c3e5f708192a3b4c5")

# P2TR output paying the deposit address of the recipient, external to the wallet policy
DEPOSIT_SCRIPT = deposit_script_pubkey_testnet(SUI_RECIPIENT)
DEPOSIT_AMOUNT = 100000000
FEE = 500

SW_INCORRECT_DATA = 0x6A80
SW_NOT_SUPPORTED = 0x6A82
SW_DENY = 0x6985

# error codes sent with SW_INCORRECT_DATA, as in src/hashi_errors.h
EC_EXTERNAL_INPUT = 0x8001
EC_NOT_A_DEPOSIT = 0x8002
EC_EXTRA_OP_RETURN_OUTPUT = 0x8003
EC_DERIVED_OUTPUT_NOT_CHANGE = 0x8004
EC_EXTRA_EXTERNAL_OUTPUT = 0x8005
EC_OUTPUT_NOT_P2TR = 0x8006
EC_RECIPIENT_BAD_LENGTH = 0x8007
EC_UNKNOWN_HASHI_KEY = 0x8008
EC_KEY_MISPLACED = 0x8009
EC_RECIPIENT_ALL_ZERO = 0x800A
EC_BELOW_MINIMUM = 0x800B
EC_ADDRESS_MISMATCH = 0x800D
# 0x800E (derivation failed) and 0x800F (output unreadable) need an SDK error or a host that
# misbehaves: no PSBT reaches them, and unit-tests/test_hashi_validate.c covers them instead.

# minimum deposit of each network, as in src/hashi_config.h
DEPOSIT_MINIMUM = 100000000
MAINNET_DEPOSIT_MINIMUM = 30000

WALLET = WalletPolicy(
    "",
    "tr(@0/**)",
    [
        "[f5acc2fd/86'/1'/0']tpubDDKYE6BREvDsSWMazgHoyQWiJwYaDDYPbCFjYxN3HFXJP5fokeiK4hwK5tTLBNEDBwrDXn8cQ4v9b2xdW62Xr5yxoQdMu1v6c7UDXYVH27U"
    ],
)

# A PSBT with an internal input of the wallet policy (m/86'/1'/0'/1/0), and an internal change
# output (m/86'/1'/0'/1/2); its other input and output are dropped to build the deposit PSBT
BASE_PSBT = "cHNidP8BAJUCAAAAAqG4I9IzbWlLSTTvm25bfeF6BVE9qKKdsCouy8eppv5tAQAAAAD9////FveaMWPsN+g8VMbi6P9s2IOOg17zrcPf1ZYnyUnsJAkAAAAAAP3///8C8qapAAAAAAAiUSALjnSGvDBqCu+3p8AK8EBVQtsazXPuzKgnccz1/l62DwAAAAAAAAAABWoDRk9PAAAAAAABASunhqkAAAAAACJRINj08dGJltthuxyvVCPeJdih7unJUNN+b/oCMBLV5i4NIRYhLqKFalzxEOZqK+nXNTFHk/28s4iyuPE/K2remC569RkA9azC/VYAAIABAACAAAAAgAEAAAAAAAAAARcgIS6ihWpc8RDmaivp1zUxR5P9vLOIsrjxPytq3pguevUAAQErOTAAAAAAAAAiUSCHtA8hlu4BzfGu7dqCwmls1lYlShMPirSpdE1UaM3XBSEWh7QPIZbuAc3xru3agsJpbNZWJUoTD4q0qXRNVGjN1wURAPWswv1WAACAAQAAgGMAAIABFyCHtA8hlu4BzfGu7dqCwmls1lYlShMPirSpdE1UaM3XBQABBSACkIHs5WFqocuZMZ/Eh07+5H8IzrpfYARjbIxDQJpfCiEHApCB7OVhaqHLmTGfxIdO/uR/CM66X2AEY2yMQ0CaXwoZAPWswv1WAACAAQAAgAAAAIABAAAAAgAAAAAA"


def make_deposit_psbt(sui_recipient: Optional[bytes] = SUI_RECIPIENT,
                      deposit_script: bytes = DEPOSIT_SCRIPT) -> PSBT:
    """
    Builds a PSBTv2 with one internal input, one external deposit output (output 0) and one
    change output (output 1). If sui_recipient is not None, it is set as the value of the
    proprietary Sui recipient field on the deposit output.
    """
    psbt = PSBT()
    psbt.deserialize(BASE_PSBT)
    psbt.convert_to_v2()

    wallet_input = psbt.inputs[0]
    change_output, deposit_output = psbt.outputs[0], psbt.outputs[1]

    deposit_output.amount = DEPOSIT_AMOUNT
    deposit_output.script = deposit_script
    if sui_recipient is not None:
        deposit_output.unknown[HASHI_SUI_RECIPIENT_KEY] = sui_recipient

    # the input pays the deposit, the fee and 0.1 BTC of change
    wallet_input.witness_utxo.nValue = DEPOSIT_AMOUNT + FEE + 10000000
    change_output.amount = 10000000

    psbt.inputs = [wallet_input]
    psbt.outputs = [deposit_output, change_output]

    # serialize and parse again, so that the PSBT sent to the device is exactly a PSBTv2
    serialized = psbt.serialize()
    result = PSBT()
    result.deserialize(serialized)
    assert result.version == 2
    return result


# Default native SegWit policy of the account at m/84'/1'/0', as used by Ledger Wallet
WPKH_FINGERPRINT = bytes.fromhex("f5acc2fd")
WPKH_ACCOUNT_PATH = [84 + 0x80000000, 1 + 0x80000000, 0 + 0x80000000]
WPKH_XPUB = "tpubDCtKfsNyRhULjZ9XMS4VKKtVcPdVDi8MKUbcSD9MJDyjRu1A2ND5MiipozyyspBT9bg8upEp7a8EAgFxNxXn1d7QkdbL52Ty5jiSLcxPt1P"
WPKH_WALLET = WalletPolicy(
    "",
    "wpkh(@0/**)",
    [f"[f5acc2fd/84'/1'/0']{WPKH_XPUB}"],
)

WPKH_INPUT_AMOUNT = 100196457
WPKH_DEPOSIT_AMOUNT = DEPOSIT_MINIMUM
WPKH_FEE = 306
WPKH_SUI_RECIPIENT = bytes([0x11] * 32)
WPKH_DEPOSIT_SCRIPT = deposit_script_pubkey_testnet(WPKH_SUI_RECIPIENT)


def make_wpkh_deposit_psbt(xpub: str = WPKH_XPUB,
                           fingerprint: bytes = WPKH_FINGERPRINT,
                           account_path: list = WPKH_ACCOUNT_PATH,
                           deposit_script: bytes = WPKH_DEPOSIT_SCRIPT,
                           deposit_amount: int = WPKH_DEPOSIT_AMOUNT) -> PSBT:
    """
    Builds a PSBTv2 shaped like the one Ledger Wallet sends for a native SegWit account: one
    P2WPKH input (<account>/0/0) carrying both its witness and its non-witness UTXO, the
    deposit output (output 0) and a change output (output 1, <account>/1/0). The default account
    is the testnet one at m/84'/1'/0'.
    """
    account = BIP32.from_xpub(xpub)
    input_pubkey = account.get_pubkey_from_path("m/0/0")
    change_pubkey = account.get_pubkey_from_path("m/1/0")
    input_script = bytes.fromhex("0014") + hash160(input_pubkey)
    change_script = bytes.fromhex("0014") + hash160(change_pubkey)

    # previous transaction, paying the wallet at its output 1
    prev_tx = CTransaction()
    prev_tx.nVersion = 2
    prev_tx.vin = [CTxIn(COutPoint(int.from_bytes(bytes([0x42] * 32), "little"), 0),
                         nSequence=0xfffffffd)]
    prev_tx.vout = [CTxOut(500000, bytes.fromhex("0014") + bytes([0x24] * 20)),
                    CTxOut(WPKH_INPUT_AMOUNT, input_script)]
    prev_tx.rehash()

    tx = CTransaction()
    tx.nVersion = 2
    tx.vin = [CTxIn(COutPoint(prev_tx.sha256, 1), nSequence=0xfffffffd)]
    tx.vout = [CTxOut(deposit_amount, deposit_script),
               CTxOut(WPKH_INPUT_AMOUNT - deposit_amount - WPKH_FEE, change_script)]

    psbt = PSBT(tx)
    psbt.inputs = [PartiallySignedInput(0)]
    psbt.outputs = [PartiallySignedOutput(0), PartiallySignedOutput(0)]

    psbt.inputs[0].non_witness_utxo = prev_tx
    psbt.inputs[0].witness_utxo = prev_tx.vout[1]
    psbt.inputs[0].hd_keypaths[input_pubkey] = KeyOriginInfo(fingerprint, account_path + [0, 0])

    psbt.outputs[0].unknown[HASHI_SUI_RECIPIENT_KEY] = WPKH_SUI_RECIPIENT
    psbt.outputs[1].hd_keypaths[change_pubkey] = KeyOriginInfo(fingerprint, account_path + [1, 0])

    psbt.convert_to_v2()

    # serialize and parse again, so that the PSBT sent to the device is exactly a PSBTv2
    result = PSBT()
    result.deserialize(psbt.serialize())
    assert result.version == 2
    return result


def assert_refused(client: RaggerClient, psbt: PSBT, wallet: WalletPolicy, error_code: int) -> None:
    """The device refuses the PSBT with SW_INCORRECT_DATA and the given error code."""
    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_psbt(psbt, wallet, None)
    assert e.value.status == SW_INCORRECT_DATA
    assert e.value.data == error_code.to_bytes(2, "big")


def test_sign_psbt_deposit(navigator: Navigator, firmware: Firmware, client: RaggerClient, test_name: str) -> None:
    psbt = make_deposit_psbt()

    # the field is carried on the deposit output's map of the PSBTv2
    assert psbt.outputs[0].unknown[HASHI_SUI_RECIPIENT_KEY] == SUI_RECIPIENT
    assert HASHI_SUI_RECIPIENT_KEY + bytes([len(SUI_RECIPIENT)]) + SUI_RECIPIENT in \
        base64.b64decode(psbt.serialize())

    sign_results = client.sign_psbt(psbt, WALLET, None,
                                    navigator=navigator,
                                    instructions=sign_psbt_instruction_approve(
                                        firmware),
                                    testname=test_name)

    assert len(sign_results) == 1

    i_0, psig_0 = sign_results[0]
    assert i_0 == 0
    # This is the key derived at m/86'/1'/0'/1/0, tweaked as per BIP-86
    assert psig_0.pubkey == bytes.fromhex(
        "d8f4f1d18996db61bb1caf5423de25d8a1eee9c950d37e6ffa023012d5e62e0d")


def test_sign_psbt_deposit_missing_field(client: RaggerClient) -> None:
    psbt = make_deposit_psbt(sui_recipient=None)

    assert_refused(client, psbt, WALLET, EC_NOT_A_DEPOSIT)


def test_sign_psbt_deposit_short_field(client: RaggerClient) -> None:
    psbt = make_deposit_psbt(sui_recipient=SUI_RECIPIENT[:31])

    assert_refused(client, psbt, WALLET, EC_RECIPIENT_BAD_LENGTH)


def test_sign_psbt_deposit_not_p2tr(client: RaggerClient) -> None:
    # P2WPKH output, carrying a valid Sui recipient field
    psbt = make_deposit_psbt(deposit_script=bytes.fromhex(
        "0014") + bytes.fromhex("1f3a9c1e2b7d4806a1c3e5f7092b4d6f8a0c2e4f"))

    assert_refused(client, psbt, WALLET, EC_OUTPUT_NOT_P2TR)


def test_sign_psbt_deposit_wpkh(navigator: Navigator, firmware: Firmware, client: RaggerClient, test_name: str) -> None:
    psbt = make_wpkh_deposit_psbt()

    sign_results = client.sign_psbt(psbt, WPKH_WALLET, None,
                                    navigator=navigator,
                                    instructions=sign_psbt_instruction_approve(
                                        firmware),
                                    testname=test_name)

    assert len(sign_results) == 1

    i_0, psig_0 = sign_results[0]
    assert i_0 == 0
    # This is the key derived at m/84'/1'/0'/0/0
    assert psig_0.pubkey == BIP32.from_xpub(WPKH_XPUB).get_pubkey_from_path("m/0/0")


def test_sign_psbt_deposit_wpkh_change_without_derivation(client: RaggerClient) -> None:
    # without its BIP32 derivation, the change output is a second external output
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs[1].hd_keypaths = {}

    assert_refused(client, psbt, WPKH_WALLET, EC_EXTRA_EXTERNAL_OUTPUT)


def test_sign_psbt_deposit_wpkh_change_on_receive_path(client: RaggerClient) -> None:
    # an output is only recognized as change on the change branch (m/84'/1'/0'/1/*)
    psbt = make_wpkh_deposit_psbt()
    receive_pubkey = BIP32.from_xpub(WPKH_XPUB).get_pubkey_from_path("m/0/1")
    psbt.outputs[1].script = bytes.fromhex("0014") + hash160(receive_pubkey)
    psbt.outputs[1].hd_keypaths = {
        receive_pubkey: KeyOriginInfo(WPKH_FINGERPRINT, WPKH_ACCOUNT_PATH + [0, 1])}

    assert_refused(client, psbt, WPKH_WALLET, EC_DERIVED_OUTPUT_NOT_CHANGE)


def test_sign_psbt_deposit_wpkh_missing_non_witness_utxo(client: RaggerClient) -> None:
    # the base of derived apps refuses a SegWit v0 input without its non-witness UTXO, where the
    # Bitcoin app only shows a warning
    psbt = make_wpkh_deposit_psbt()
    psbt.inputs[0].non_witness_utxo = None

    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_psbt(psbt, WPKH_WALLET, None)
    assert e.value.status == SW_NOT_SUPPORTED


def test_sign_psbt_deposit_wpkh_external_input(client: RaggerClient) -> None:
    # without its BIP32 derivation, the input does not belong to the wallet policy
    psbt = make_wpkh_deposit_psbt()
    psbt.inputs[0].hd_keypaths = {}

    assert_refused(client, psbt, WPKH_WALLET, EC_EXTERNAL_INPUT)


@pytest.mark.parametrize("hashi_key", [
    # a Hashi key with an unknown subtype, alone
    bytes.fromhex("fc05") + b"hashi" + bytes.fromhex("01"),
    # the Sui recipient key followed by key data
    HASHI_SUI_RECIPIENT_KEY + bytes.fromhex("01"),
])
def test_sign_psbt_deposit_wpkh_unknown_hashi_key(client: RaggerClient, hashi_key: bytes) -> None:
    psbt = make_wpkh_deposit_psbt()
    del psbt.outputs[0].unknown[HASHI_SUI_RECIPIENT_KEY]
    psbt.outputs[0].unknown[hashi_key] = WPKH_SUI_RECIPIENT

    assert_refused(client, psbt, WPKH_WALLET, EC_UNKNOWN_HASHI_KEY)


@pytest.mark.parametrize("hashi_key", [
    bytes.fromhex("fc05") + b"hashi" + bytes.fromhex("01"),
    HASHI_SUI_RECIPIENT_KEY + bytes.fromhex("01"),
])
def test_sign_psbt_deposit_wpkh_second_hashi_key(client: RaggerClient, hashi_key: bytes) -> None:
    # another Hashi key next to a valid Sui recipient field
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs[0].unknown[hashi_key] = WPKH_SUI_RECIPIENT

    assert_refused(client, psbt, WPKH_WALLET, EC_KEY_MISPLACED)


def test_sign_psbt_deposit_wpkh_hashi_key_on_change(client: RaggerClient) -> None:
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs[1].unknown[HASHI_SUI_RECIPIENT_KEY] = WPKH_SUI_RECIPIENT

    assert_refused(client, psbt, WPKH_WALLET, EC_KEY_MISPLACED)


def test_sign_psbt_deposit_wpkh_two_deposit_outputs(client: RaggerClient) -> None:
    # two external outputs, each paying a valid deposit address with its Sui recipient key
    psbt = make_wpkh_deposit_psbt()
    second_recipient = bytes([0x22] * 32)
    psbt.outputs[1].script = deposit_script_pubkey_testnet(second_recipient)
    psbt.outputs[1].hd_keypaths = {}
    psbt.outputs[1].unknown[HASHI_SUI_RECIPIENT_KEY] = second_recipient

    assert_refused(client, psbt, WPKH_WALLET, EC_KEY_MISPLACED)


def test_sign_psbt_deposit_wpkh_zero_sui_recipient(client: RaggerClient) -> None:
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs[0].unknown[HASHI_SUI_RECIPIENT_KEY] = bytes(32)

    assert_refused(client, psbt, WPKH_WALLET, EC_RECIPIENT_ALL_ZERO)


# Deposit output and Sui recipient of a deposit built by the Hashi frontend on signet
# (txid 24a7a014957e9f1a405e4a970cc7011903e2130d771277b644c2587d79a3e360), where the Sui recipient
# 0xe164…297f has the deposit address tb1pmraa2txmcauv88fvxj6ev0wfemlyy3g0l2nkdtpf5df3npere30s7t0ntn.
# That deposit was 50000 sats, below the testnet minimum the app now enforces: the address does not
# depend on the amount, so the test deposits the minimum to it.
HASHI_FRONTEND_DEPOSIT_SCRIPT = bytes.fromhex("5120") + bytes.fromhex(
    "d8fbd52cdbc778c39d2c34b5963dc9cefe42450ffaa766ac29a353198723cc5f")
HASHI_FRONTEND_DEPOSIT_AMOUNT = DEPOSIT_MINIMUM
HASHI_FRONTEND_SUI_RECIPIENT = bytes.fromhex(
    "e164189245bd1459c2529e5867031681d87db03aaeeb705571c630b18769297f")


def test_sign_psbt_deposit_hashi_frontend(navigator: Navigator, firmware: Firmware, client: RaggerClient, test_name: str) -> None:
    # the Hashi frontend's deposit output, funded by an input of this wallet, with the change on
    # the change branch
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs[0].script = HASHI_FRONTEND_DEPOSIT_SCRIPT
    psbt.outputs[0].amount = HASHI_FRONTEND_DEPOSIT_AMOUNT
    psbt.outputs[0].unknown[HASHI_SUI_RECIPIENT_KEY] = HASHI_FRONTEND_SUI_RECIPIENT
    psbt.outputs[1].amount = WPKH_INPUT_AMOUNT - HASHI_FRONTEND_DEPOSIT_AMOUNT - 153

    sign_results = client.sign_psbt(psbt, WPKH_WALLET, None,
                                    navigator=navigator,
                                    instructions=sign_psbt_instruction_approve(
                                        firmware),
                                    testname=test_name)

    assert len(sign_results) == 1
    assert sign_results[0][0] == 0


def test_sign_psbt_deposit_no_change(navigator: Navigator, firmware: Firmware, client: RaggerClient, test_name: str) -> None:
    # the deposit spends the whole input, minus the fees
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs = [psbt.outputs[0]]
    psbt.outputs[0].amount = WPKH_INPUT_AMOUNT - FEE

    sign_results = client.sign_psbt(psbt, WPKH_WALLET, None,
                                    navigator=navigator,
                                    instructions=sign_psbt_instruction_approve(
                                        firmware),
                                    testname=test_name)

    assert len(sign_results) == 1
    assert sign_results[0][0] == 0


def test_sign_psbt_deposit_user_rejection(navigator: Navigator, firmware: Firmware, client: RaggerClient) -> None:
    psbt = make_wpkh_deposit_psbt()

    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_psbt(psbt, WPKH_WALLET, None,
                         navigator=navigator,
                         instructions=sign_psbt_instruction_reject(firmware, save_screenshot=False))
    assert e.value.status == SW_DENY


def test_sign_psbt_deposit_wrong_recipient(client: RaggerClient) -> None:
    # the output pays the deposit address of another Sui address than the recipient field
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs[0].script = deposit_script_pubkey_testnet(bytes([0x22] * 32))

    assert_refused(client, psbt, WPKH_WALLET, EC_ADDRESS_MISMATCH)


def test_sign_psbt_deposit_swapped_key_order(client: RaggerClient) -> None:
    # an address that looks valid but that the bridge cannot spend
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs[0].script = deposit_script_pubkey(
        TESTNET_MPC_MASTER_KEY, TESTNET_GUARDIAN_KEY, WPKH_SUI_RECIPIENT, swap_key_order=True)

    assert_refused(client, psbt, WPKH_WALLET, EC_ADDRESS_MISMATCH)


def test_sign_psbt_deposit_other_network_keys(client: RaggerClient) -> None:
    master, guardian = synthetic_keypair_sec1_xonly(b"other network")
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs[0].script = deposit_script_pubkey(master, guardian, WPKH_SUI_RECIPIENT)

    assert_refused(client, psbt, WPKH_WALLET, EC_ADDRESS_MISMATCH)


def test_sign_psbt_deposit_arbitrary_taproot_output(client: RaggerClient) -> None:
    # a P2TR output that is not derived from the recipient at all
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs[0].script = bytes.fromhex("5120") + bytes.fromhex(
        "87b40f2196ee01cdf1aeedda82c2696cd656254a130f8ab4a9744d5468cdd705")

    assert_refused(client, psbt, WPKH_WALLET, EC_ADDRESS_MISMATCH)


def test_sign_psbt_deposit_op_return_memo(client: RaggerClient) -> None:
    # a second external output carrying a memo
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs[1].script = bytes.fromhex("6a03") + b"memo"
    psbt.outputs[1].hd_keypaths = {}
    psbt.outputs[1].amount = 0

    assert_refused(client, psbt, WPKH_WALLET, EC_EXTRA_OP_RETURN_OUTPUT)


def test_sign_psbt_deposit_max_op_return(client: RaggerClient) -> None:
    # the longest output script the base app accepts (83 bytes) is read whole and classified
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs[1].script = bytes.fromhex("6a4c50") + bytes([0x42] * 80)
    psbt.outputs[1].hd_keypaths = {}
    psbt.outputs[1].amount = 0

    assert_refused(client, psbt, WPKH_WALLET, EC_EXTRA_OP_RETURN_OUTPUT)


def test_sign_psbt_deposit_long_op_return(client: RaggerClient) -> None:
    # the base app refuses an output script longer than 83 bytes before the Hashi checks run:
    # the status word comes with no Hashi error code
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs[1].script = bytes.fromhex("6a4c51") + bytes([0x42] * 81)
    psbt.outputs[1].hd_keypaths = {}
    psbt.outputs[1].amount = 0

    with pytest.raises(ExceptionRAPDU) as e:
        client.sign_psbt(psbt, WPKH_WALLET, None)
    assert e.value.status == SW_INCORRECT_DATA
    assert e.value.data == b""


def test_sign_psbt_deposit_self_send_is_not_a_deposit(client: RaggerClient) -> None:
    # all outputs belong to the wallet: nothing is deposited
    psbt = make_wpkh_deposit_psbt()
    account = BIP32.from_xpub(WPKH_XPUB)
    pubkey = account.get_pubkey_from_path("m/1/1")
    del psbt.outputs[0].unknown[HASHI_SUI_RECIPIENT_KEY]
    psbt.outputs[0].script = bytes.fromhex("0014") + hash160(pubkey)
    psbt.outputs[0].hd_keypaths = {
        pubkey: KeyOriginInfo(WPKH_FINGERPRINT, WPKH_ACCOUNT_PATH + [1, 1])}

    assert_refused(client, psbt, WPKH_WALLET, EC_NOT_A_DEPOSIT)


def test_sign_psbt_deposit_below_minimum(client: RaggerClient) -> None:
    psbt = make_wpkh_deposit_psbt()
    psbt.outputs[0].amount = DEPOSIT_MINIMUM - 1
    psbt.outputs[1].amount = WPKH_INPUT_AMOUNT - DEPOSIT_MINIMUM + 1 - FEE

    assert_refused(client, psbt, WPKH_WALLET, EC_BELOW_MINIMUM)


def test_sign_psbt_deposit_at_minimum(navigator: Navigator, firmware: Firmware, client: RaggerClient) -> None:
    # exactly the minimum is accepted: the fixture deposits it already, this pins the boundary
    psbt = make_wpkh_deposit_psbt()
    assert psbt.outputs[0].amount == DEPOSIT_MINIMUM

    sign_results = client.sign_psbt(psbt, WPKH_WALLET, None,
                                    navigator=navigator,
                                    instructions=sign_psbt_instruction_approve(
                                        firmware, save_screenshot=False))

    assert len(sign_results) == 1


MAINNET_ACCOUNT_PATH = [84 + 0x80000000, 0 + 0x80000000, 0 + 0x80000000]


def mainnet_wpkh_deposit(client: RaggerClient, deposit_script: bytes,
                         deposit_amount: int = MAINNET_DEPOSIT_MINIMUM):
    """The mainnet native SegWit account of the device, and a deposit PSBT paying deposit_amount
    to deposit_script from it."""
    fingerprint = client.get_master_fingerprint()
    xpub = client.get_extended_pubkey("m/84'/0'/0'")
    wallet = WalletPolicy("", "wpkh(@0/**)", [f"[{fingerprint.hex()}/84'/0'/0']{xpub}"])
    psbt = make_wpkh_deposit_psbt(xpub, fingerprint, MAINNET_ACCOUNT_PATH, deposit_script,
                                  deposit_amount)
    return wallet, psbt


def test_mainnet_deposit(navigator: Navigator, firmware: Firmware, client: RaggerClient,
                         bitcoin_network: str) -> None:
    # the mainnet app pays the deposit address derived from the mainnet keys, from the mainnet
    # minimum on
    if bitcoin_network != "main":
        pytest.skip("only meaningful with a mainnet build (--network main)")
    wallet, psbt = mainnet_wpkh_deposit(client, deposit_script_pubkey_mainnet(WPKH_SUI_RECIPIENT))

    sign_results = client.sign_psbt(psbt, wallet, None,
                                    navigator=navigator,
                                    instructions=sign_psbt_instruction_approve(
                                        firmware, save_screenshot=False))

    assert len(sign_results) == 1


def test_mainnet_deposit_to_testnet_address(client: RaggerClient, bitcoin_network: str) -> None:
    # the address derived from the testnet keys is not a mainnet deposit address
    if bitcoin_network != "main":
        pytest.skip("only meaningful with a mainnet build (--network main)")
    wallet, psbt = mainnet_wpkh_deposit(client, deposit_script_pubkey_testnet(WPKH_SUI_RECIPIENT))

    assert_refused(client, psbt, wallet, EC_ADDRESS_MISMATCH)


def test_mainnet_deposit_below_minimum(client: RaggerClient, bitcoin_network: str) -> None:
    if bitcoin_network != "main":
        pytest.skip("only meaningful with a mainnet build (--network main)")
    wallet, psbt = mainnet_wpkh_deposit(client, deposit_script_pubkey_mainnet(WPKH_SUI_RECIPIENT),
                                        MAINNET_DEPOSIT_MINIMUM - 1)

    assert_refused(client, psbt, wallet, EC_BELOW_MINIMUM)

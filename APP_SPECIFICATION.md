# Technical Specification

## About

This documentation describes the Hashi application: the transactions it signs (BTC deposits to the
Hashi bridge, credited as hBTC on Sui) and how it refuses every other transaction.

## APDUs

The app adds no APDU. It answers the commands of the Bitcoin base application (CLA `0xE1`), and
signs with the base app's `SIGN_PSBT` command. A refused deposit returns the status word and the
error codes listed under [Error codes](#error-codes).

## Transaction Types

### Hashi deposit

The app signs one kind of transaction: a deposit of BTC to the Hashi bridge, credited as hBTC to a
Sui address. Every other transaction is refused (there is no blind signing and no setting to allow it).

#### Accepted PSBT

- PSBTv2. Every input belongs to the wallet policy.
- Exactly one external output, the deposit output. Any other output is a change output of the wallet policy.
- The deposit output is P2TR (`51 20 <32 bytes>`) and carries the proprietary field
  `fc 05 "hashi" 00` (type `0xFC`, identifier `hashi`, subtype `0x00`, no key data) whose value is
  the 32-byte Sui recipient. The recipient must not be all zeros.
- The deposit output pays the deposit address of the recipient, recomputed by the app (below).
  `PSBT_OUT_TAP_INTERNAL_KEY` and `PSBT_OUT_TAP_TREE` are never read or trusted.
- Exactly one Hashi key exists across the output maps, on the deposit output. A Hashi key with
  another subtype or with key data, a second Hashi key, or a Hashi key on a change output is
  refused.
- The global map and the input maps are not searched for Hashi keys. The app reads the recipient
  only from the deposit output's map. A Hashi key placed elsewhere is never read: it cannot change
  what is displayed or signed, so it is ignored like any other unknown proprietary key (BIP-174).
  The field is defined by this integration: the Hashi SDK derives the deposit address but builds no
  PSBT, and the host sets the field on the deposit output only. No other proprietary field is
  defined.
- The amount is at least the minimum of the network: 30000 satoshis on mainnet, 100000000 satoshis
  (1 BTC) on testnet, which pays to Bitcoin signet. Each floor is the bridge minimum of its
  deployment when the app was released (see [Open points](#open-points)). It is pinned in the app:
  the bridge can raise its own minimum on-chain without the device knowing, so a governance
  increase above the floor would let a deposit below the bridge minimum through. This limitation is
  accepted.

#### Non-deposit transactions

Refused with `EC_HASHI_NOT_A_DEPOSIT`: a transaction with no external output, or whose external
output carries no Hashi recipient key (for instance a plain payment or a self-send). A deposit whose
recipient field is missing cannot be told apart from a plain payment, so it gets this code too.

#### Deposit address

The deposit address is the taproot output key of
`tr(NUMS, {multi_a(2, G_btc, h), and_v(v:older(4204429), pk(h))})`:

1. `ikm = x(P) || sui_address` (64 bytes); `P` is the pinned MPC master key, with its y parity.
2. `okm = HKDF-SHA3-256(ikm, salt = "", info = "", L = 64)`; `tweak = okm mod n` (must not be zero).
3. `h = x(P + tweak * G)`.
4. Leaf 1 (70 bytes): `20 <G_btc> ac 20 <h> ba 52 9c`. The Guardian key comes first.
   Leaf 2 (40 bytes): `03 8d 27 40 b2 69 20 <h> ac` (relative time lock `0x0040278D`).
   Both are TapLeaf hashed with version `0xC0`.
5. The two leaf hashes are sorted and combined as a TapBranch.
6. Output key = `NUMS + TapTweak(NUMS || root) * G`, with NUMS
   `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`. A tweak not smaller than the
   curve order is refused.

The keys `P` (SEC1 compressed) and `G_btc` (x-only) are pinned per network in `src/hashi_config.c`
and never accepted from the host.

#### Check order

The first failing check decides the error code of a transaction with several faults:
inputs, Hashi key placement and subtype, presence of a deposit output, extra external outputs,
P2TR, recipient length, all-zero recipient, amount read, minimum amount,
address derivation, address comparison.

#### Error codes

A refusal is `SW_INCORRECT_DATA` (`0x6A80`) with a 2-byte big-endian error code in the response
data. The codes start at `0x8000`, clear of the base app's codes; they must be re-checked if a
future base app version uses that range. The missing non-witness UTXO case keeps the base app's
status word `0x6A82`. An output script longer than 83 bytes (the longest standard OP_RETURN
script) is refused by the base app before the Hashi checks run, with `SW_INCORRECT_DATA` and no
error code: every script the Hashi checks see fits in the 83 bytes they read.

| Code | Name | Trigger |
|---|---|---|
| 0x8001 | `EC_HASHI_EXTERNAL_INPUT` | an input is not in the wallet policy |
| 0x8002 | `EC_HASHI_NOT_A_DEPOSIT` | no external output, or no output carries the Hashi key |
| 0x8003 | `EC_HASHI_EXTRA_OP_RETURN_OUTPUT` | a second external output is an OP_RETURN output |
| 0x8004 | `EC_HASHI_DERIVED_OUTPUT_NOT_CHANGE` | a second external output carries a BIP32 derivation but is not a valid change output |
| 0x8005 | `EC_HASHI_EXTRA_EXTERNAL_OUTPUT` | any other second external output |
| 0x8006 | `EC_HASHI_OUTPUT_NOT_P2TR` | the deposit output is not P2TR |
| 0x8007 | `EC_HASHI_RECIPIENT_BAD_LENGTH` | the recipient value is not 32 bytes |
| 0x8008 | `EC_HASHI_UNKNOWN_HASHI_KEY` | a Hashi key with another subtype or with key data |
| 0x8009 | `EC_HASHI_KEY_MISPLACED` | a Hashi key on a non-deposit output, or more than one |
| 0x800A | `EC_HASHI_RECIPIENT_ALL_ZERO` | the recipient is the all-zero address |
| 0x800B | `EC_HASHI_BELOW_MINIMUM` | the amount is below the network minimum (30000 satoshis on mainnet, 100000000 on testnet) |
| 0x800D | `EC_HASHI_ADDRESS_MISMATCH` | the recomputed program differs from the output |
| 0x800E | `EC_HASHI_DERIVATION_FAILED` | an SDK error while recomputing the address |
| 0x800F | `EC_HASHI_OUTPUT_UNREADABLE` | the map or the amount of an output cannot be read |

#### Review screens

Title "Review transaction to deposit to Hashi", then "Amount" (BTC), "To" (full Sui address, `0x`
and 64 hex characters), "hBTC received" (same amount, 1:1, 8 decimals) and "Fees". Change outputs
are not shown.

The 1:1 amount follows the bridge: at `MystenLabs/hashi@30dd3bbb6f6489bf553496e651c567651258cb62`,
`packages/hashi/sources/btc/deposit.move` mints exactly the deposited amount (line 249) after
checking only the minimum (line 97), and `design/docs/fees.mdx` states that deposits are free. A
deposit fee added to the bridge would make this screen wrong, so these files are rechecked when the
pinned keys are.

### Cryptography

HMAC-SHA3-256 and HKDF-SHA3-256 are implemented in the app (`src/hashi_hkdf.c`, RFC 2104 with a
136-byte block, RFC 5869) on top of the SDK's SHA3-256, because the SDK's HMAC and HKDF functions
reject SHA3. The implementation is isolated in one module behind one function so that an SDK
primitive can replace it.

**Status: pending acceptance by the security reviewers and the secure-SDK owners.** Known-answer
tests pin the behaviour against the Python standard library. The behaviour of the SHA3 syscall must
still be confirmed on a real device for every target.

### Key provenance

Both keys of each network are read from the shared `Hashi` object of the deployment: `P` from
`committee_set.mpc_public_key` (arkworks compressed, converted once offline to SEC1), `G_btc` from
the `config` entry `guardian_btc_public_key` (x-only). Each set is cross-checked against deposits
confirmed on Bitcoin and credited on Sui.

| Network | Key | Value | On-chain read | Cross-check |
|---|---|---|---|---|
| Testnet (Bitcoin signet) | `P` | `02f8d7d783e41fa1d3008f1fa33499fb07171732b8f413ce4431154318efac7bcb` | Sui testnet object `0x342e908043db6090558ed7766df95bfc3609881b2eac7edb5343dd5bb3ddd1bb`, version 1078583619, epoch 1273 | signet deposit `24a7a014957e9f1a405e4a970cc7011903e2130d771277b644c2587d79a3e360`, output 0 |
| Testnet (Bitcoin signet) | `G_btc` | `7a708f475562163946faaa1626e65c8907ee1007a1916e7415940fdc33fe7cd3` | same | same |
| Mainnet | `P` | `0296f87c7ed4ee4b0ada70e6c66df253fffdbb62e17bc5466306d0e34e6cb71f83` | Sui mainnet object `0x8d110642d9b5133bd661cda4873edf135ab6b91ff6918601015880874b950e5d`, version 1070678205, epoch 1301 | mainnet deposits `0a1cebaee5bf19817cdd5b1ff0f643c98d81bdd1d9f66131ee6fc1064c7d667d` output 0 and `52c7ed830ab05f955dfde1860b3e46f11ffbcc3ef07f37f4c0bc9c2bcfd96bd4` output 1 |
| Mainnet | `G_btc` | `5c478afca04c09b5c7cfd12afee3ca43d6dba0d5767576779ceedef6e34d4d4a` | same | same |

The shared deposit-address vectors (`MystenLabs/hashi@30dd3bbb6f6489bf553496e651c567651258cb62`,
`crates/hashi-types/src/bitcoin/fixtures/deposit-address-vectors.json`, 16 entries) are used by the
unit tests and by `tests/test_hashi_address.py`.

### Open points

- Whether a Move package upgrade can change the invariants that keep `P` and `G_btc` constant is not established.
- The pinned minimum can lag the bridge minimum (see above). The `config` entry
  `bitcoin_deposit_minimum` is 30000 satoshis on mainnet (mainnet object above, version
  1079854327, read on 2026-11-10) and 100000000 satoshis on testnet (testnet object above): each
  equals the floor pinned for its network. A later increase on either network needs a new app
  release to be enforced on the device.

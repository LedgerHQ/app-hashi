# Hashi application for Ledger devices

This application signs BTC deposits to the Hashi bridge, which credits them as hBTC to a Sui
address. It is a derived Bitcoin application: it runs the signing flow of the Ledger Bitcoin
application (included as the `bitcoin_app_base` submodule) and adds the checks of a Hashi deposit.

## What the app signs

The app signs one kind of transaction, a Hashi deposit:

- every input belongs to the wallet policy;
- one external output, the deposit output, pays a P2TR address and carries the Sui recipient in
  the proprietary PSBT output field `fc 05 "hashi" 00`;
- any other output is a change output of the wallet policy.

The app recomputes the deposit address of the Sui recipient from the bridge keys pinned in the app,
and refuses the transaction if the deposit output pays another address. It shows the amount, the
full Sui recipient, the hBTC received and the fees before signing. Every other transaction is
refused.

The exact rules, the address derivation, the error codes and the provenance of the pinned keys are
in [APP_SPECIFICATION.md](./APP_SPECIFICATION.md).

## Networks

The `COIN` variable of the Makefile selects the network, and with it the pinned bridge keys:

- `COIN=btcext_boilerplate`: Bitcoin mainnet, app name "Hashi";
- `COIN=btcext_boilerplate_testnet` (default): Bitcoin signet, app name "Hashi Test".

## Code layout

- [src/main.c](./src/main.c): the `validate_and_display_transaction` hook of the base app, which
  applies the deposit rules.
- [src/hashi_address.c](./src/hashi_address.c): the deposit address derivation.
- [src/hashi_hkdf.c](./src/hashi_hkdf.c): HKDF over HMAC-SHA3-256, used by the derivation.
- [src/hashi_config.c](./src/hashi_config.c): the pinned bridge keys of each network.
- [src/display.c](./src/display.c): the review screens.

## Compiling the app

Initialize the submodule with

```
$ git submodule update --init --recursive
```

Compile the app [as usual](https://github.com/LedgerHQ/app-boilerplate#quick-start-guide).
You should be able to launch it using speculos.

## Running the tests

Create a Python virtual environment and install the requirements:

```
$ python -m venv venv
$ source venv/bin/activate
$ pip install -r tests/requirements.txt
```

Launch the functional tests; for example, if you compiled the testnet app for Ledger Flex:

```
$ pytest --device=flex
```

The tests of the mainnet app need `--network main`.

The unit tests of the address derivation, and of the refusals no PSBT can trigger (0x800E and
0x800F), are in [unit-tests/](./unit-tests/):

```
$ BOLOS_SDK=<path to the SDK> bash unit-tests/run_unit_tests.sh
```

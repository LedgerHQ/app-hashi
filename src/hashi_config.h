#pragma once

#include <stdint.h>

#if defined(HASHI_NETWORK_MAINNET) == defined(HASHI_NETWORK_TESTNET)
#error "Define exactly one of HASHI_NETWORK_MAINNET and HASHI_NETWORK_TESTNET"
#endif

// MPC master key of the bridge, SEC1 compressed (the parity of y is part of the key)
#define HASHI_MPC_MASTER_KEY_LEN 33
// Guardian Bitcoin key of the bridge, BIP-340 x-only
#define HASHI_GUARDIAN_KEY_LEN 32
// Smallest deposit the app signs, in satoshis: the bridge minimum of each deployment when the app
// was released. The bridge can raise its own minimum on-chain without the device knowing, so this
// is a floor and not a mirror of the bridge setting.
#ifdef HASHI_NETWORK_TESTNET
#define HASHI_DEPOSIT_MINIMUM_SATS 100000000ULL
#else
#define HASHI_DEPOSIT_MINIMUM_SATS 30000ULL
#endif

extern const uint8_t HASHI_MPC_MASTER_KEY[HASHI_MPC_MASTER_KEY_LEN];
extern const uint8_t HASHI_GUARDIAN_KEY[HASHI_GUARDIAN_KEY_LEN];

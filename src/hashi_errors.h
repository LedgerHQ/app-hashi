#pragma once

// Error codes sent in the response data (2 bytes, big-endian) of a refused deposit, next to the
// status word SW_INCORRECT_DATA. They start well above the codes of the base app.

// an input does not belong to the wallet policy
#define EC_HASHI_EXTERNAL_INPUT 0x8001
// there is no external output, or no output carries the Hashi recipient key
#define EC_HASHI_NOT_A_DEPOSIT 0x8002
// a second external output is an OP_RETURN output
#define EC_HASHI_EXTRA_OP_RETURN_OUTPUT 0x8003
// a second external output carries a BIP32 derivation but is not a valid change output
#define EC_HASHI_DERIVED_OUTPUT_NOT_CHANGE 0x8004
// any other second external output
#define EC_HASHI_EXTRA_EXTERNAL_OUTPUT 0x8005
// the deposit output is not a P2TR output
#define EC_HASHI_OUTPUT_NOT_P2TR 0x8006
// the recipient value is not 32 bytes long. A PSBT with no recipient field cannot be told apart from
// a plain payment, so it is refused with EC_HASHI_NOT_A_DEPOSIT.
#define EC_HASHI_RECIPIENT_BAD_LENGTH 0x8007
// a Hashi key with another subtype or with key data
#define EC_HASHI_UNKNOWN_HASHI_KEY 0x8008
// a Hashi key on an output that is not the deposit output, or more than one Hashi key
#define EC_HASHI_KEY_MISPLACED 0x8009
// the recipient is the all-zero address
#define EC_HASHI_RECIPIENT_ALL_ZERO 0x800A
// the amount is below the minimum deposit
#define EC_HASHI_BELOW_MINIMUM 0x800B
// the recomputed deposit address differs from the output
#define EC_HASHI_ADDRESS_MISMATCH 0x800D
// the deposit address could not be recomputed
#define EC_HASHI_DERIVATION_FAILED 0x800E
// the map or the amount of an output could not be read
#define EC_HASHI_OUTPUT_UNREADABLE 0x800F

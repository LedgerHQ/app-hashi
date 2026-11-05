#include <stdbool.h>
#include <string.h>

#include "../bitcoin_app_base/src/boilerplate/dispatcher.h"
#include "../bitcoin_app_base/src/common/bitvector.h"
#include "../bitcoin_app_base/src/common/psbt.h"
#include "../bitcoin_app_base/src/handler/lib/get_merkleized_map.h"
#include "../bitcoin_app_base/src/handler/lib/get_merkleized_map_value.h"
#include "../bitcoin_app_base/src/handler/sign_psbt.h"
#include "../bitcoin_app_base/src/handler/sign_psbt/sign_input.h"
#include "../bitcoin_app_base/src/handler/sign_psbt/txhashes.h"
#include "../bitcoin_app_base/src/crypto.h"

#include "display.h"
#include "hashi_address.h"
#include "hashi_config.h"
#include "hashi_errors.h"
#include "read.h"

// Proprietary PSBT output field carrying the Sui recipient of the deposit:
// type 0xFC, identifier length 5, identifier "hashi", subtype 0x00 (BIP-174 proprietary type)
static const uint8_t PSBT_OUT_HASHI_SUI_RECIPIENT[] = {0xfc, 0x05, 'h', 'a', 's', 'h', 'i', 0x00};
// type and identifier of every Hashi proprietary key, whatever its subtype and key data
#define HASHI_KEY_PREFIX_LEN 7

#define P2TR_PROGRAM_LEN      32
#define P2TR_SCRIPTPUBKEY_LEN (2 + P2TR_PROGRAM_LEN)
#define OP_1_OPCODE           0x51
#define OP_RETURN_OPCODE      0x6a
// longest OP_RETURN script a standard transaction carries
#define MAX_OP_RETURN_SCRIPT_LEN 83

// What the keys of one output map say about the output
typedef struct {
    unsigned int n_hashi_keys;
    bool has_sui_recipient_key;
    bool has_bip32_derivation;
} output_keys_t;

static void output_keys_callback(dispatcher_context_t *dc,
                                 output_keys_t *output_keys,
                                 const merkleized_map_commitment_t *map_commitment,
                                 int index,
                                 buffer_t *data) {
    UNUSED(dc), UNUSED(map_commitment), UNUSED(index);

    size_t key_len = data->size - data->offset;
    const uint8_t *key = data->ptr + data->offset;
    if (key_len >= 1 &&
        (key[0] == PSBT_OUT_BIP32_DERIVATION || key[0] == PSBT_OUT_TAP_BIP32_DERIVATION)) {
        output_keys->has_bip32_derivation = true;
        return;
    }
    if (key_len < HASHI_KEY_PREFIX_LEN ||
        memcmp(key, PSBT_OUT_HASHI_SUI_RECIPIENT, HASHI_KEY_PREFIX_LEN) != 0) {
        return;
    }
    ++output_keys->n_hashi_keys;
    if (key_len == sizeof(PSBT_OUT_HASHI_SUI_RECIPIENT) &&
        memcmp(key, PSBT_OUT_HASHI_SUI_RECIPIENT, key_len) == 0) {
        output_keys->has_sui_recipient_key = true;
    }
}

// records the external output's amount and Sui recipient across calls
static uint64_t deposit_amount;
static uint8_t sui_recipient[SUI_ADDRESS_LEN];

// define a custom INS code
// use values >= 128 to avoid future conflicts with the APDUs of the base app
#define INS_CUSTOM_XOR 128

/**
 * @brief Custom APDU handler that computes the XOR of input data.
 *
 * This function can be implemented by derived applications in order to
 * handle custom APDU commands
 *
 * Applications with no custom APDU should remove this function.
 *
 * @param dc Dispatcher context.
 * @param cmd APDU command structure.
 * @return true if the command is handled, false otherwise.
 *         If true is returned, either an error or a success response must be sent before returning.
 *         Otherwise, false should be returned without sending any response, and the base app will
 *         process the APDU as usual.
 */
bool custom_apdu_handler(dispatcher_context_t *dc, const command_t *cmd) {
    if (cmd->cla != CLA_APP) {
        return false;
    }
    if (cmd->ins == INS_CUSTOM_XOR) {
        uint8_t result = 0;
        for (int i = 0; i < cmd->lc; i++) {
            result ^= cmd->data[i];
        }

        SEND_RESPONSE(dc, &result, 1, SW_OK);
        return true;
    }

    return false;
}

// Refuses the transaction with the error code, and returns false.
static bool refuse(dispatcher_context_t *dc, uint16_t error_code) {
    SEND_SW_EC(dc, SW_INCORRECT_DATA, error_code);
    return false;
}

// Classifies a second external output, which no deposit can have.
static uint16_t classify_extra_output(dispatcher_context_t *dc,
                                      const sign_psbt_state_t *st,
                                      unsigned int output_index,
                                      bool has_bip32_derivation) {
    if (has_bip32_derivation) {
        return EC_HASHI_DERIVED_OUTPUT_NOT_CHANGE;
    }
    // A script longer than the buffer cannot be read: it is classified as any other output
    merkleized_map_commitment_t output_map;
    uint8_t script[MAX_OP_RETURN_SCRIPT_LEN];
    if (0 <= call_get_merkleized_map(dc,
                                     st->outputs_root,
                                     st->n_outputs,
                                     output_index,
                                     &output_map) &&
        0 < call_get_merkleized_map_value(dc,
                                          &output_map,
                                          (uint8_t[]) {PSBT_OUT_SCRIPT},
                                          1,
                                          script,
                                          sizeof(script)) &&
        script[0] == OP_RETURN_OPCODE) {
        return EC_HASHI_EXTRA_OP_RETURN_OUTPUT;
    }
    return EC_HASHI_EXTRA_EXTERNAL_OUTPUT;
}

// validation logic specific to the deposit transaction
static bool validate_transaction(dispatcher_context_t *dc,
                                 sign_psbt_state_t *st,
                                 const uint8_t internal_inputs[64],
                                 const uint8_t internal_outputs[64]) {
    // check that all inputs are internal
    for (unsigned int i = 0; i < st->n_inputs; i++) {
        if (bitvector_get(internal_inputs, i) == 0) {
            PRINTF("External input found\n");
            return refuse(dc, EC_HASHI_EXTERNAL_INPUT);
        }
    }

    // All outputs must be internal (that is, change), except the deposit output: the external
    // output that carries the Sui recipient key. There must be exactly one Hashi key in the whole
    // PSBT, on the deposit output. A Hashi key with another subtype or with key data belongs to an
    // address scheme this app does not know, and a Hashi key on a change output is unexpected:
    // both are refused.
    int deposit_output_index = -1;
    int extra_output_index = -1;
    bool extra_output_has_derivation = false;
    merkleized_map_commitment_t output_map;
    for (unsigned int i = 0; i < st->n_outputs; i++) {
        output_keys_t output_keys = {0};
        if (0 > call_get_merkleized_map_with_callback(
                    dc,
                    (void *) &output_keys,
                    st->outputs_root,
                    st->n_outputs,
                    i,
                    (merkle_tree_elements_callback_t) output_keys_callback,
                    &output_map)) {
            PRINTF("Failed to get output map\n");
            return refuse(dc, EC_HASHI_OUTPUT_UNREADABLE);
        }
        bool is_external = bitvector_get(internal_outputs, i) == 0;
        if ((!is_external && output_keys.n_hashi_keys != 0) || output_keys.n_hashi_keys > 1) {
            PRINTF("Unexpected Hashi key on output %d\n", i);
            return refuse(dc, EC_HASHI_KEY_MISPLACED);
        }
        if (!is_external) {
            continue;
        }
        if (output_keys.n_hashi_keys == 1) {
            if (!output_keys.has_sui_recipient_key) {
                PRINTF("Unknown Hashi key on output %d\n", i);
                return refuse(dc, EC_HASHI_UNKNOWN_HASHI_KEY);
            }
            if (deposit_output_index != -1) {
                PRINTF("More than one deposit output found\n");
                return refuse(dc, EC_HASHI_KEY_MISPLACED);
            }
            deposit_output_index = (int) i;
        } else if (extra_output_index == -1) {
            extra_output_index = (int) i;
            extra_output_has_derivation = output_keys.has_bip32_derivation;
        }
    }

    if (deposit_output_index == -1) {
        PRINTF("No deposit output found\n");
        return refuse(dc, EC_HASHI_NOT_A_DEPOSIT);
    }
    if (extra_output_index != -1) {
        PRINTF("More than one external output found\n");
        return refuse(dc,
                      classify_extra_output(dc,
                                            st,
                                            (unsigned int) extra_output_index,
                                            extra_output_has_derivation));
    }

    // the deposit output is external. Verify that:
    // - it is a P2TR output
    // - its map carries the Sui recipient field, with a 32-byte value that is not all zeros
    // - its address is the deposit address of that recipient

    // obtain the commitment to the deposit output's map
    if (0 > call_get_merkleized_map(dc,
                                    st->outputs_root,
                                    st->n_outputs,
                                    deposit_output_index,
                                    &output_map)) {
        PRINTF("Failed to get output map\n");
        return refuse(dc, EC_HASHI_OUTPUT_UNREADABLE);
    }

    // Read the output's scriptPubKey
    uint8_t scriptPubKey[P2TR_SCRIPTPUBKEY_LEN];
    int result_len = call_get_merkleized_map_value(dc,
                                                   &output_map,
                                                   (uint8_t[]) {PSBT_OUT_SCRIPT},
                                                   1,
                                                   scriptPubKey,
                                                   sizeof(scriptPubKey));
    if (result_len != P2TR_SCRIPTPUBKEY_LEN || scriptPubKey[0] != OP_1_OPCODE ||
        scriptPubKey[1] != P2TR_PROGRAM_LEN) {
        PRINTF("External output is not P2TR\n");
        return refuse(dc, EC_HASHI_OUTPUT_NOT_P2TR);
    }

    // Read the Sui recipient: a shorter value, a longer one, or a missing field are all rejected
    result_len = call_get_merkleized_map_value(dc,
                                               &output_map,
                                               PSBT_OUT_HASHI_SUI_RECIPIENT,
                                               sizeof(PSBT_OUT_HASHI_SUI_RECIPIENT),
                                               sui_recipient,
                                               sizeof(sui_recipient));
    if (result_len != SUI_ADDRESS_LEN) {
        PRINTF("Missing or invalid Sui recipient field: %d\n", result_len);
        return refuse(dc, EC_HASHI_RECIPIENT_BAD_LENGTH);
    }

    if (is_array_all_zeros(sui_recipient, sizeof(sui_recipient))) {
        PRINTF("The Sui recipient is the all-zero address\n");
        return refuse(dc, EC_HASHI_RECIPIENT_ALL_ZERO);
    }

    // Read output amount
    uint8_t raw_amount[8];
    if (8 != call_get_merkleized_map_value(dc,
                                           &output_map,
                                           (uint8_t[]) {PSBT_OUT_AMOUNT},
                                           sizeof((uint8_t[]) {PSBT_OUT_AMOUNT}),
                                           raw_amount,
                                           sizeof(raw_amount))) {
        return refuse(dc, EC_HASHI_OUTPUT_UNREADABLE);
    }
    deposit_amount = read_u64_le(raw_amount, 0);

    if (deposit_amount < HASHI_DEPOSIT_MINIMUM_SATS) {
        PRINTF("Deposit below the minimum\n");
        return refuse(dc, EC_HASHI_BELOW_MINIMUM);
    }

    // The output must pay the deposit address of the recipient, recomputed from the keys pinned
    // in the app. Nothing the host sends is trusted to build the address.
    uint8_t expected_program[P2TR_PROGRAM_LEN];
    if (0 != hashi_deposit_witness_program(HASHI_MPC_MASTER_KEY,
                                           HASHI_GUARDIAN_KEY,
                                           sui_recipient,
                                           expected_program)) {
        PRINTF("Failed to derive the deposit address\n");
        return refuse(dc, EC_HASHI_DERIVATION_FAILED);
    }
    if (memcmp(expected_program, scriptPubKey + 2, P2TR_PROGRAM_LEN) != 0) {
        PRINTF("The output is not the deposit address of the recipient\n");
        return refuse(dc, EC_HASHI_ADDRESS_MISMATCH);
    }

    return true;
}

/**
 * @brief Validates and displays the transaction's Clear Signing UX for user confirmation.
 *
 * This function is called during the signing process, and is responsible for validating
 * the transaction, and showing the appropriate Clear Signing UX.
 *
 * Inputs are considered internal if they belong to the wallet policy, and outputs are internal
 * if they are valid change outputs.
 *
 * It is the responsibility of this function to validate all the remaining inputs and outputs.
 * This function MUST fail if any unexpected inputs/outputs are found.
 *
 * This function must return false if the signing flow should not continue. In that case, an
 * error status word should be sent. If the function returns true, no status word should be sent,
 * and the signing flow will continue.
 *
 * @param dc Dispatcher context.
 * @param st PSBT signing state.
 * @param internal_inputs Bitvector representing internal inputs.
 * @param internal_outputs Bitvector representing internal outputs.
 * @return true if validated and displayed successfully, false otherwise.
 */
bool validate_and_display_transaction(dispatcher_context_t *dc,
                                      sign_psbt_state_t *st,
                                      const uint8_t internal_inputs[64],
                                      const uint8_t internal_outputs[64]) {
    if (!validate_transaction(dc, st, internal_inputs, internal_outputs)) {
        return false;
    }

    uint64_t fee = st->inputs_total_amount - st->outputs.total_amount;

    if (!display_transaction(dc, deposit_amount, sui_recipient, fee)) {
        SEND_SW(dc, SW_DENY);
        return false;
    }

    return true;
}

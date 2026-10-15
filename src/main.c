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
#include "read.h"

// Proprietary PSBT output field carrying the Sui recipient of the deposit:
// type 0xFC, identifier length 5, identifier "hashi", subtype 0x00 (BIP-174 proprietary type)
static const uint8_t PSBT_OUT_HASHI_SUI_RECIPIENT[] = {0xfc, 0x05, 'h', 'a', 's', 'h', 'i', 0x00};
// type and identifier of every Hashi proprietary key, whatever its subtype and key data
#define HASHI_KEY_PREFIX_LEN 7

#define P2TR_SCRIPTPUBKEY_LEN 34

// Hashi proprietary keys found in one output map
typedef struct {
    unsigned int n_hashi_keys;
    bool has_sui_recipient_key;
} hashi_keys_t;

static void hashi_output_keys_callback(dispatcher_context_t *dc,
                                       hashi_keys_t *hashi_keys,
                                       const merkleized_map_commitment_t *map_commitment,
                                       int index,
                                       buffer_t *data) {
    UNUSED(dc), UNUSED(map_commitment), UNUSED(index);

    size_t key_len = data->size - data->offset;
    const uint8_t *key = data->ptr + data->offset;
    if (key_len < HASHI_KEY_PREFIX_LEN ||
        memcmp(key, PSBT_OUT_HASHI_SUI_RECIPIENT, HASHI_KEY_PREFIX_LEN) != 0) {
        return;
    }
    ++hashi_keys->n_hashi_keys;
    if (key_len == sizeof(PSBT_OUT_HASHI_SUI_RECIPIENT) &&
        memcmp(key, PSBT_OUT_HASHI_SUI_RECIPIENT, key_len) == 0) {
        hashi_keys->has_sui_recipient_key = true;
    }
}
// records the external output's amount and Sui recipient across calls
static uint64_t deposit_amount;
static uint8_t sui_recipient[SUI_RECIPIENT_LEN];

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

// validation logic specific to the deposit transaction
static bool validate_transaction(dispatcher_context_t *dc,
                                 sign_psbt_state_t *st,
                                 const uint8_t internal_inputs[64],
                                 const uint8_t internal_outputs[64]) {
    // check that all inputs are internal
    for (unsigned int i = 0; i < st->n_inputs; i++) {
        if (bitvector_get(internal_inputs, i) == 0) {
            PRINTF("External input found\n");
            SEND_SW(dc, SW_INCORRECT_DATA);
            return false;
        }
    }

    // check that all outputs are internal (that is, change), except one: the deposit output

    int external_output_index = -1;
    for (unsigned int i = 0; i < st->n_outputs; i++) {
        if (bitvector_get(internal_outputs, i) == 0) {
            if (external_output_index != -1) {
                PRINTF("More than one external output found\n");
                SEND_SW(dc, SW_INCORRECT_DATA);
                return false;
            }
            external_output_index = i;
        }
    }

    if (external_output_index == -1) {
        PRINTF("No external output found\n");
        SEND_SW(dc, SW_INCORRECT_DATA);
        return false;
    }

    // Exactly one Hashi key in the whole PSBT: the Sui recipient key, on the deposit output. A Hashi
    // key with another subtype or with key data belongs to an address scheme this app does not
    // know, and a Hashi key on a change output is unexpected: both are refused.
    merkleized_map_commitment_t output_map;
    for (unsigned int i = 0; i < st->n_outputs; i++) {
        hashi_keys_t hashi_keys = {0};
        if (0 > call_get_merkleized_map_with_callback(
                    dc,
                    (void *) &hashi_keys,
                    st->outputs_root,
                    st->n_outputs,
                    i,
                    (merkle_tree_elements_callback_t) hashi_output_keys_callback,
                    &output_map)) {
            PRINTF("Failed to get output map\n");
            SEND_SW(dc, SW_INCORRECT_DATA);
            return false;
        }
        bool is_deposit_output = (int) i == external_output_index;
        if ((!is_deposit_output && hashi_keys.n_hashi_keys != 0) ||
            (is_deposit_output && hashi_keys.n_hashi_keys > 1)) {
            PRINTF("Unexpected Hashi key on output %d\n", i);
            SEND_SW(dc, SW_INCORRECT_DATA);
            return false;
        }
        if (is_deposit_output && hashi_keys.n_hashi_keys == 1 &&
            !hashi_keys.has_sui_recipient_key) {
            PRINTF("Unknown Hashi key on the deposit output\n");
            SEND_SW(dc, SW_INCORRECT_DATA);
            return false;
        }
    }

    // the deposit output is external. Verify that:
    // - it is a P2TR output
    // - its map carries the Sui recipient field, with a 32-byte value that is not all zeros

    // obtain the commitment to the deposit output's map
    if (0 > call_get_merkleized_map(dc,
                                    st->outputs_root,
                                    st->n_outputs,
                                    external_output_index,
                                    &output_map)) {
        PRINTF("Failed to get output map\n");
        SEND_SW(dc, SW_INCORRECT_DATA);
        return false;
    }

    // Read output amount
    uint8_t raw_amount[8];
    if (8 != call_get_merkleized_map_value(dc,
                                           &output_map,
                                           (uint8_t[]) {PSBT_OUT_AMOUNT},
                                           sizeof((uint8_t[]) {PSBT_OUT_AMOUNT}),
                                           raw_amount,
                                           sizeof(raw_amount))) {
        SEND_SW(dc, SW_INCORRECT_DATA);
        return false;
    }
    deposit_amount = read_u64_le(raw_amount, 0);

    // Read the output's scriptPubKey
    uint8_t scriptPubKey[P2TR_SCRIPTPUBKEY_LEN];
    int result_len = call_get_merkleized_map_value(dc,
                                                   &output_map,
                                                   (uint8_t[]) {PSBT_OUT_SCRIPT},
                                                   1,
                                                   scriptPubKey,
                                                   sizeof(scriptPubKey));
    if (result_len != P2TR_SCRIPTPUBKEY_LEN || scriptPubKey[0] != 0x51 ||
        scriptPubKey[1] != 0x20) {
        PRINTF("External output is not P2TR\n");
        SEND_SW(dc, SW_INCORRECT_DATA);
        return false;
    }

    // Read the Sui recipient: a shorter value, a longer one, or a missing field are all rejected
    result_len = call_get_merkleized_map_value(dc,
                                               &output_map,
                                               PSBT_OUT_HASHI_SUI_RECIPIENT,
                                               sizeof(PSBT_OUT_HASHI_SUI_RECIPIENT),
                                               sui_recipient,
                                               sizeof(sui_recipient));
    if (result_len != SUI_RECIPIENT_LEN) {
        PRINTF("Missing or invalid Sui recipient field: %d\n", result_len);
        SEND_SW(dc, SW_INCORRECT_DATA);
        return false;
    }

    uint8_t zero_address_bits = 0;
    for (size_t i = 0; i < SUI_RECIPIENT_LEN; i++) {
        zero_address_bits |= sui_recipient[i];
    }
    if (zero_address_bits == 0) {
        PRINTF("The Sui recipient is the all-zero address\n");
        SEND_SW(dc, SW_INCORRECT_DATA);
        return false;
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

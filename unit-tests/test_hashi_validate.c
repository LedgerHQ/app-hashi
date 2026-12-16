/**
 * Unit tests for the refusal paths of src/main.c that a well-behaved host cannot reach, so that no
 * functional test can cover them:
 *
 * - EC_HASHI_OUTPUT_UNREADABLE (0x800F): the host fails to send an output map, or the deposit
 *   output has no amount. The base app reads every output's amount before it calls the hook, so
 *   only a host that misbehaves on a later request can trigger it.
 * - EC_HASHI_DERIVATION_FAILED (0x800E): the SDK fails while the deposit address is recomputed.
 *
 * It also pins the minimum deposit of the network the test is built for.
 *
 * The host requests are replaced by a fake PSBT held in memory, and the address derivation by a
 * stub that can be told to fail. The rest of validate_transaction is the real code.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <setjmp.h>
#include <cmocka.h>

// validate_transaction is static: the file is included so that it can be called
#include "../src/main.c"

#define MAX_FAKE_OUTPUTS 3
#define MAX_FAKE_ENTRIES 4

typedef struct {
    const uint8_t *key;
    size_t key_len;
    const uint8_t *value;
    size_t value_len;
} fake_entry_t;

typedef struct {
    fake_entry_t entries[MAX_FAKE_ENTRIES];
    size_t n_entries;
} fake_output_t;

static fake_output_t fake_outputs[MAX_FAKE_OUTPUTS];
// 1-based number of the output-map request that fails; 0 if none fails
static int failing_map_request;
static int map_requests;
static bool derivation_fails;

static uint16_t sent_sw;
static uint8_t sent_data[2];
static size_t sent_data_len;
static bool displayed;

static const uint8_t KEY_SCRIPT[] = {PSBT_OUT_SCRIPT};
static const uint8_t KEY_AMOUNT[] = {PSBT_OUT_AMOUNT};

static const uint8_t RECIPIENT[SUI_ADDRESS_LEN] = {
    0x5f, 0x3a, 0x9c, 0x1e, 0x2b, 0x7d, 0x48, 0x06, 0xa1, 0xc3, 0xe5, 0xf7, 0x09, 0x2b, 0x4d, 0x6f,
    0x8a, 0x0c, 0x2e, 0x4f, 0x6b, 0x8d, 0x0a, 0x1c, 0x3e, 0x5f, 0x70, 0x81, 0x92, 0xa3, 0xb4, 0xc5};

// the program the derivation stub returns, and that the deposit output pays
static const uint8_t PROGRAM[P2TR_PROGRAM_LEN] = {
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01};

static uint8_t deposit_script[P2TR_SCRIPTPUBKEY_LEN];
// 1 BTC, above the minimum of both networks
#define DEPOSIT_AMOUNT 100000000ULL
static uint8_t deposit_amount_le[8];

static void set_amount(uint64_t amount) {
    for (size_t i = 0; i < sizeof(deposit_amount_le); i++) {
        deposit_amount_le[i] = (uint8_t) (amount >> (8 * i));
    }
}

/* Stubs of the host requests and of the address derivation */

int call_get_merkleized_map_with_callback(dispatcher_context_t *dc,
                                          void *callback_state,
                                          const uint8_t root[static 32],
                                          int size,
                                          int index,
                                          merkle_tree_elements_callback_t callback,
                                          merkleized_map_commitment_t *out_ptr) {
    UNUSED(root);
    ++map_requests;
    if (map_requests == failing_map_request || index < 0 || index >= size ||
        index >= MAX_FAKE_OUTPUTS) {
        return -1;
    }
    memset(out_ptr, 0, sizeof(*out_ptr));
    // the fake commitment records which output it is
    out_ptr->keys_root[0] = (uint8_t) index;
    const fake_output_t *output = &fake_outputs[index];
    out_ptr->size = output->n_entries;
    if (callback != NULL) {
        for (size_t i = 0; i < output->n_entries; i++) {
            buffer_t key = {.ptr = (uint8_t *) output->entries[i].key,
                            .size = output->entries[i].key_len,
                            .offset = 0};
            callback(dc, callback_state, out_ptr, (int) i, &key);
        }
    }
    return 0;
}

int call_get_merkleized_map_value(dispatcher_context_t *dc,
                                  const merkleized_map_commitment_t *map,
                                  const uint8_t *key,
                                  size_t key_len,
                                  uint8_t *out,
                                  size_t out_len) {
    UNUSED(dc);
    const fake_output_t *output = &fake_outputs[map->keys_root[0]];
    for (size_t i = 0; i < output->n_entries; i++) {
        const fake_entry_t *entry = &output->entries[i];
        if (entry->key_len == key_len && memcmp(entry->key, key, key_len) == 0) {
            if (entry->value_len > out_len) {
                return -1;
            }
            memcpy(out, entry->value, entry->value_len);
            return (int) entry->value_len;
        }
    }
    return -1;
}

int hashi_deposit_witness_program(const uint8_t master_key_sec1[static 33],
                                  const uint8_t guardian_xonly[static 32],
                                  const uint8_t sui_address[static SUI_ADDRESS_LEN],
                                  uint8_t program[static 32]) {
    UNUSED(master_key_sec1), UNUSED(guardian_xonly), UNUSED(sui_address);
    if (derivation_fails) {
        return -1;
    }
    memcpy(program, PROGRAM, sizeof(PROGRAM));
    return 0;
}

bool display_transaction(dispatcher_context_t *dc,
                         uint64_t amount,
                         const uint8_t recipient[static SUI_ADDRESS_LEN],
                         uint64_t fee) {
    UNUSED(dc), UNUSED(amount), UNUSED(recipient), UNUSED(fee);
    displayed = true;
    return true;
}

/* Fake dispatcher, recording the refusal */

static void add_to_response(const void *rdata, size_t rdata_len) {
    assert_true(sent_data_len + rdata_len <= sizeof(sent_data));
    memcpy(sent_data + sent_data_len, rdata, rdata_len);
    sent_data_len += rdata_len;
}

static void finalize_response(uint16_t sw) {
    sent_sw = sw;
}

static void send_response(void) {
}

static dispatcher_context_t dc = {.add_to_response = add_to_response,
                                  .finalize_response = finalize_response,
                                  .send_response = send_response};

/* Fixtures */

static sign_psbt_state_t st;
static uint8_t internal_inputs[64];
static uint8_t internal_outputs[64];

// One wallet input, and one deposit output paying PROGRAM to RECIPIENT: a valid deposit.
static int setup_valid_deposit(void **state) {
    (void) state;
    memset(fake_outputs, 0, sizeof(fake_outputs));
    failing_map_request = 0;
    map_requests = 0;
    derivation_fails = false;
    sent_sw = 0;
    sent_data_len = 0;
    displayed = false;

    deposit_script[0] = OP_1_OPCODE;
    deposit_script[1] = P2TR_PROGRAM_LEN;
    memcpy(deposit_script + 2, PROGRAM, sizeof(PROGRAM));
    set_amount(DEPOSIT_AMOUNT);

    fake_outputs[0] = (fake_output_t) {
        .entries = {{KEY_SCRIPT, sizeof(KEY_SCRIPT), deposit_script, sizeof(deposit_script)},
                    {KEY_AMOUNT, sizeof(KEY_AMOUNT), deposit_amount_le, sizeof(deposit_amount_le)},
                    {PSBT_OUT_HASHI_SUI_RECIPIENT,
                     sizeof(PSBT_OUT_HASHI_SUI_RECIPIENT),
                     RECIPIENT,
                     sizeof(RECIPIENT)}},
        .n_entries = 3};

    memset(&st, 0, sizeof(st));
    st.n_inputs = 1;
    st.n_outputs = 1;
    memset(internal_inputs, 0, sizeof(internal_inputs));
    memset(internal_outputs, 0, sizeof(internal_outputs));
    bitvector_set(internal_inputs, 0, 1);
    return 0;
}

static void remove_entry(fake_output_t *output, const uint8_t *key, size_t key_len) {
    for (size_t i = 0; i < output->n_entries; i++) {
        if (output->entries[i].key_len == key_len &&
            memcmp(output->entries[i].key, key, key_len) == 0) {
            output->entries[i] = output->entries[--output->n_entries];
            return;
        }
    }
    fail_msg("no such entry");
}

static void assert_refused_with(uint16_t error_code) {
    assert_int_equal(sent_sw, SW_INCORRECT_DATA);
    assert_int_equal(sent_data_len, 2);
    assert_int_equal(sent_data[0], error_code >> 8);
    assert_int_equal(sent_data[1], error_code & 0xff);
}

/* Tests */

static void test_valid_deposit_is_accepted(void **state) {
    (void) state;
    assert_true(validate_transaction(&dc, &st, internal_inputs, internal_outputs));
    assert_int_equal(sent_sw, 0);
    assert_int_equal(deposit_amount, DEPOSIT_AMOUNT);
    assert_memory_equal(sui_recipient, RECIPIENT, sizeof(RECIPIENT));
}

static void test_valid_deposit_is_displayed(void **state) {
    (void) state;
    assert_true(validate_and_display_transaction(&dc, &st, internal_inputs, internal_outputs));
    assert_true(displayed);
}

static void test_unreadable_output_map_while_scanning_outputs(void **state) {
    (void) state;
    failing_map_request = 1;
    assert_false(validate_transaction(&dc, &st, internal_inputs, internal_outputs));
    assert_refused_with(EC_HASHI_OUTPUT_UNREADABLE);
}

static void test_unreadable_deposit_output_map(void **state) {
    (void) state;
    // the first request scans the only output, the second reads the deposit output again
    failing_map_request = 2;
    assert_false(validate_transaction(&dc, &st, internal_inputs, internal_outputs));
    assert_refused_with(EC_HASHI_OUTPUT_UNREADABLE);
}

static void test_deposit_without_amount(void **state) {
    (void) state;
    remove_entry(&fake_outputs[0], KEY_AMOUNT, sizeof(KEY_AMOUNT));
    assert_false(validate_transaction(&dc, &st, internal_inputs, internal_outputs));
    assert_refused_with(EC_HASHI_OUTPUT_UNREADABLE);
}

static void test_derivation_failure(void **state) {
    (void) state;
    derivation_fails = true;
    assert_false(validate_transaction(&dc, &st, internal_inputs, internal_outputs));
    assert_refused_with(EC_HASHI_DERIVATION_FAILED);
}

static void test_refused_deposit_is_not_displayed(void **state) {
    (void) state;
    derivation_fails = true;
    assert_false(validate_and_display_transaction(&dc, &st, internal_inputs, internal_outputs));
    assert_false(displayed);
    assert_refused_with(EC_HASHI_DERIVATION_FAILED);
}

// the fake PSBT itself is checked: a wrong program is refused as a mismatch, not accepted
static void test_other_program_is_a_mismatch(void **state) {
    (void) state;
    deposit_script[2] ^= 0x01;
    assert_false(validate_transaction(&dc, &st, internal_inputs, internal_outputs));
    assert_refused_with(EC_HASHI_ADDRESS_MISMATCH);
}

// a BIP-322 message signing request is not a transaction: refused, and never displayed
static void test_bip322_message_signing_is_refused(void **state) {
    (void) state;
    st.bip322.is_message_signing = true;
    assert_false(validate_and_display_transaction(&dc, &st, internal_inputs, internal_outputs));
    assert_false(displayed);
    assert_int_equal(sent_sw, SW_NOT_SUPPORTED);
}

static void test_deposit_at_minimum_is_accepted(void **state) {
    (void) state;
    set_amount(HASHI_DEPOSIT_MINIMUM_SATS);
    assert_true(validate_transaction(&dc, &st, internal_inputs, internal_outputs));
    assert_int_equal(deposit_amount, HASHI_DEPOSIT_MINIMUM_SATS);
}

static void test_deposit_below_minimum_is_refused(void **state) {
    (void) state;
    set_amount(HASHI_DEPOSIT_MINIMUM_SATS - 1);
    assert_false(validate_transaction(&dc, &st, internal_inputs, internal_outputs));
    assert_refused_with(EC_HASHI_BELOW_MINIMUM);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_valid_deposit_is_accepted, setup_valid_deposit),
        cmocka_unit_test_setup(test_valid_deposit_is_displayed, setup_valid_deposit),
        cmocka_unit_test_setup(test_unreadable_output_map_while_scanning_outputs,
                               setup_valid_deposit),
        cmocka_unit_test_setup(test_unreadable_deposit_output_map, setup_valid_deposit),
        cmocka_unit_test_setup(test_deposit_without_amount, setup_valid_deposit),
        cmocka_unit_test_setup(test_derivation_failure, setup_valid_deposit),
        cmocka_unit_test_setup(test_refused_deposit_is_not_displayed, setup_valid_deposit),
        cmocka_unit_test_setup(test_other_program_is_a_mismatch, setup_valid_deposit),
        cmocka_unit_test_setup(test_bip322_message_signing_is_refused, setup_valid_deposit),
        cmocka_unit_test_setup(test_deposit_at_minimum_is_accepted, setup_valid_deposit),
        cmocka_unit_test_setup(test_deposit_below_minimum_is_refused, setup_valid_deposit),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

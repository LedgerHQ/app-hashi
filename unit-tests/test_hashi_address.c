/**
 * Unit tests for src/hashi_address.c, run against the C implementation of the BOLOS syscalls.
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <setjmp.h>
#include <cmocka.h>

// the static leaf builders are under test too
#include "../src/hashi_address.c"
#include "../src/hashi_config.h"

typedef struct {
    uint8_t master_key[33];
    uint8_t guardian_key[32];
    uint8_t sui_address[32];
    uint8_t child_key[32];
    uint8_t program[32];
} deposit_address_vector_t;

#include "deposit_address_vectors.inc.c"

#define N_VECTORS (sizeof(DEPOSIT_ADDRESS_VECTORS) / sizeof(DEPOSIT_ADDRESS_VECTORS[0]))

#ifdef HASHI_NETWORK_TESTNET
// clang-format off
// Sui address 0xe164...297f of a deposit confirmed on signet (txid 24a7a014...e360, output 0),
// whose address is tb1pmraa2txmcauv88fvxj6ev0wfemlyy3g0l2nkdtpf5df3npere30s7t0ntn
static const uint8_t frontend_sui_address[32] = {
    0xe1, 0x64, 0x18, 0x92, 0x45, 0xbd, 0x14, 0x59, 0xc2, 0x52, 0x9e, 0x58, 0x67, 0x03, 0x16, 0x81,
    0xd8, 0x7d, 0xb0, 0x3a, 0xae, 0xeb, 0x70, 0x55, 0x71, 0xc6, 0x30, 0xb1, 0x87, 0x69, 0x29, 0x7f};
static const uint8_t frontend_program[32] = {
    0xd8, 0xfb, 0xd5, 0x2c, 0xdb, 0xc7, 0x78, 0xc3, 0x9d, 0x2c, 0x34, 0xb5, 0x96, 0x3d, 0xc9, 0xce,
    0xfe, 0x42, 0x45, 0x0f, 0xfa, 0xa7, 0x66, 0xac, 0x29, 0xa3, 0x53, 0x19, 0x87, 0x23, 0xcc, 0x5f};
// the same deposit with the keys of the multi_a leaf in the wrong order
static const uint8_t frontend_program_swapped_keys[32] = {
    0x9c, 0x40, 0xba, 0xe1, 0xb3, 0x30, 0xaa, 0x78, 0x9e, 0x41, 0xd2, 0x79, 0x9a, 0xf1, 0xf5, 0x6d,
    0x37, 0xae, 0x08, 0xfd, 0xd3, 0x2c, 0x37, 0xea, 0x3c, 0x2c, 0x9d, 0xd0, 0xa7, 0xb2, 0x3b, 0x06};
static const uint8_t frontend_child_key[32] = {
    0xb9, 0x0c, 0x15, 0x25, 0x33, 0x74, 0x5e, 0x5e, 0x97, 0xf4, 0x8c, 0x14, 0x2d, 0x1b, 0x83, 0x3f,
    0xdb, 0xc6, 0x1b, 0x1f, 0x88, 0x08, 0x5a, 0xf6, 0xbd, 0xbb, 0x4a, 0xea, 0x7f, 0x24, 0x27, 0x6d};
// the same master key with the other y parity gives another child key
static const uint8_t frontend_child_key_flipped_parity[32] = {
    0xeb, 0x28, 0x0b, 0x73, 0xd9, 0x86, 0xd7, 0x92, 0x2b, 0xbe, 0xe0, 0x79, 0x3c, 0x94, 0xc0, 0xac,
    0x9d, 0x6c, 0xd8, 0x84, 0x0e, 0x9d, 0xd5, 0x6d, 0xca, 0xad, 0xa6, 0x2a, 0x5a, 0x25, 0xc3, 0xff};
// clang-format on
#else
// clang-format off
// Two deposits confirmed on Bitcoin mainnet and credited on Sui mainnet.
// Sui address 0xc4eb...818e, paid by txid 0a1cebae...7d667d, output 0
static const uint8_t mainnet_sui_address_a[32] = {
    0xc4, 0xeb, 0x66, 0xba, 0x50, 0xad, 0x33, 0x6e, 0x7a, 0x71, 0xa1, 0x52, 0x7c, 0x71, 0xb8, 0x1a,
    0x58, 0xbf, 0xf1, 0x89, 0x2d, 0xb2, 0x26, 0x98, 0xa9, 0x87, 0xbb, 0x2c, 0x31, 0x00, 0x81, 0x8e};
static const uint8_t mainnet_program_a[32] = {
    0x2a, 0x48, 0x2a, 0x59, 0x84, 0x0f, 0xbf, 0xc7, 0x68, 0xbf, 0xea, 0x7e, 0xbf, 0x85, 0x55, 0x5b,
    0xb0, 0xc0, 0x3b, 0x03, 0xd3, 0x75, 0xf9, 0x88, 0xe2, 0x7a, 0xe9, 0x9e, 0xeb, 0x91, 0x1f, 0x4a};
// Sui address 0xe164...297f, paid by txid 52c7ed83...d96bd4, output 1
static const uint8_t mainnet_sui_address_b[32] = {
    0xe1, 0x64, 0x18, 0x92, 0x45, 0xbd, 0x14, 0x59, 0xc2, 0x52, 0x9e, 0x58, 0x67, 0x03, 0x16, 0x81,
    0xd8, 0x7d, 0xb0, 0x3a, 0xae, 0xeb, 0x70, 0x55, 0x71, 0xc6, 0x30, 0xb1, 0x87, 0x69, 0x29, 0x7f};
static const uint8_t mainnet_program_b[32] = {
    0xb4, 0xd8, 0x83, 0x17, 0x0a, 0x3a, 0xb4, 0x17, 0x2c, 0xc5, 0xee, 0x09, 0x17, 0xe3, 0x10, 0xb0,
    0x8a, 0x28, 0x4b, 0xed, 0xd7, 0xce, 0x16, 0x84, 0xea, 0xc1, 0x7c, 0xc7, 0xfe, 0xf8, 0xf2, 0xfc};
// clang-format on
#endif

static void test_shared_vectors(void **state) {
    (void) state;
    for (size_t i = 0; i < N_VECTORS; i++) {
        const deposit_address_vector_t *v = &DEPOSIT_ADDRESS_VECTORS[i];
        uint8_t child[32], program[32];

        assert_int_equal(hashi_derive_child_key(v->master_key, v->sui_address, child), 0);
        assert_memory_equal(child, v->child_key, sizeof(child));

        assert_int_equal(
            hashi_deposit_witness_program(v->master_key, v->guardian_key, v->sui_address, program),
            0);
        assert_memory_equal(program, v->program, sizeof(program));
    }
}

static void test_shared_vectors_count(void **state) {
    (void) state;
    assert_int_equal(N_VECTORS, 16);
}

#ifdef HASHI_NETWORK_TESTNET
static void test_testnet_frontend_deposit(void **state) {
    (void) state;
    uint8_t program[32];
    assert_int_equal(hashi_deposit_witness_program(HASHI_MPC_MASTER_KEY,
                                                   HASHI_GUARDIAN_KEY,
                                                   frontend_sui_address,
                                                   program),
                     0);
    assert_memory_equal(program, frontend_program, sizeof(program));
}

static void test_swapped_key_order_gives_another_program(void **state) {
    (void) state;
    // the program of the swapped keys is what a wrongly ordered multi_a would produce
    uint8_t child[32], script[MULTI_A_LEAF_LEN], recovery[RECOVERY_LEAF_LEN];
    uint8_t leaf_a[32], leaf_b[32], root[32], program[32], parity;
    assert_int_equal(hashi_derive_child_key(HASHI_MPC_MASTER_KEY, frontend_sui_address, child), 0);
    build_multi_a_leaf(child, HASHI_GUARDIAN_KEY, script);
    build_recovery_leaf(child, recovery);
    assert_int_equal(tapleaf_hash(script, sizeof(script), leaf_a), 0);
    assert_int_equal(tapleaf_hash(recovery, sizeof(recovery), leaf_b), 0);
    crypto_tr_combine_taptree_hashes(leaf_a, leaf_b, root);
    assert_int_equal(
        crypto_tr_tweak_pubkey(NUMS_INTERNAL_KEY, root, sizeof(root), &parity, program),
        0);
    assert_memory_equal(program, frontend_program_swapped_keys, sizeof(program));
    assert_memory_not_equal(program, frontend_program, sizeof(program));
}

static void test_parity_of_master_key_matters(void **state) {
    (void) state;
    uint8_t flipped[33], child[32];
    memcpy(flipped, HASHI_MPC_MASTER_KEY, sizeof(flipped));
    flipped[0] = (uint8_t) (5 - flipped[0]);  // 02 <-> 03
    assert_int_equal(hashi_derive_child_key(HASHI_MPC_MASTER_KEY, frontend_sui_address, child), 0);
    assert_memory_equal(child, frontend_child_key, sizeof(child));
    assert_int_equal(hashi_derive_child_key(flipped, frontend_sui_address, child), 0);
    assert_memory_equal(child, frontend_child_key_flipped_parity, sizeof(child));
}
#else
static void test_mainnet_deposits(void **state) {
    (void) state;
    uint8_t program[32];
    assert_int_equal(hashi_deposit_witness_program(HASHI_MPC_MASTER_KEY,
                                                   HASHI_GUARDIAN_KEY,
                                                   mainnet_sui_address_a,
                                                   program),
                     0);
    assert_memory_equal(program, mainnet_program_a, sizeof(program));
    assert_int_equal(hashi_deposit_witness_program(HASHI_MPC_MASTER_KEY,
                                                   HASHI_GUARDIAN_KEY,
                                                   mainnet_sui_address_b,
                                                   program),
                     0);
    assert_memory_equal(program, mainnet_program_b, sizeof(program));
}

static void test_parity_of_mainnet_master_key_matters(void **state) {
    (void) state;
    uint8_t flipped[33], program[32];
    memcpy(flipped, HASHI_MPC_MASTER_KEY, sizeof(flipped));
    flipped[0] = (uint8_t) (5 - flipped[0]);  // 02 <-> 03
    assert_int_equal(
        hashi_deposit_witness_program(flipped, HASHI_GUARDIAN_KEY, mainnet_sui_address_a, program),
        0);
    assert_memory_not_equal(program, mainnet_program_a, sizeof(program));
}
#endif

static void test_leaf_scripts_bytes(void **state) {
    (void) state;
    uint8_t guardian[32], child[32], multi_a[MULTI_A_LEAF_LEN], recovery[RECOVERY_LEAF_LEN];
    memset(guardian, 0x11, sizeof(guardian));
    memset(child, 0x22, sizeof(child));

    build_multi_a_leaf(guardian, child, multi_a);
    // 20 <guardian> ac 20 <child> ba 52 9c, guardian first
    assert_int_equal(multi_a[0], 0x20);
    assert_memory_equal(multi_a + 1, guardian, 32);
    assert_int_equal(multi_a[33], 0xac);
    assert_int_equal(multi_a[34], 0x20);
    assert_memory_equal(multi_a + 35, child, 32);
    assert_int_equal(multi_a[67], 0xba);
    assert_int_equal(multi_a[68], 0x52);
    assert_int_equal(multi_a[69], 0x9c);

    build_recovery_leaf(child, recovery);
    // 03 8d 27 40 b2 69 20 <child> ac
    const uint8_t prefix[] = {0x03, 0x8d, 0x27, 0x40, 0xb2, 0x69, 0x20};
    assert_memory_equal(recovery, prefix, sizeof(prefix));
    assert_memory_equal(recovery + sizeof(prefix), child, 32);
    assert_int_equal(recovery[RECOVERY_LEAF_LEN - 1], 0xac);
}

static void test_nums_internal_key(void **state) {
    (void) state;
    // BIP-341: lift_x(0x50929b...3ac0) is the SHA-256 of the uncompressed generator
    uint8_t digest[32];
    assert_int_equal(cx_hash_sha256(secp256k1_generator, 65, digest, 32), 32);
    assert_memory_equal(digest, NUMS_INTERNAL_KEY, 32);
}

static void test_leaf_order_does_not_change_root(void **state) {
    (void) state;
    uint8_t a[32], b[32], root_ab[32], root_ba[32];
    memset(a, 0x01, sizeof(a));
    memset(b, 0x02, sizeof(b));
    crypto_tr_combine_taptree_hashes(a, b, root_ab);
    crypto_tr_combine_taptree_hashes(b, a, root_ba);
    assert_memory_equal(root_ab, root_ba, sizeof(root_ab));
}

static void test_invalid_master_key_is_rejected(void **state) {
    (void) state;
    uint8_t master[33] = {0x02};
    const uint8_t *sui = DEPOSIT_ADDRESS_VECTORS[0].sui_address;
    uint8_t child[32], program[32];
    // x = 5 is not the abscissa of a point of the curve
    master[32] = 0x05;
    assert_int_equal(hashi_derive_child_key(master, sui, child), -1);
    assert_int_equal(
        hashi_deposit_witness_program(master, sui, sui, program),
        -1);
    // not a SEC1 compressed prefix
    memcpy(master, DEPOSIT_ADDRESS_VECTORS[0].master_key, sizeof(master));
    master[0] = 0x04;
    assert_int_equal(hashi_derive_child_key(master, sui, child), -1);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_shared_vectors),
        cmocka_unit_test(test_shared_vectors_count),
#ifdef HASHI_NETWORK_TESTNET
        cmocka_unit_test(test_testnet_frontend_deposit),
        cmocka_unit_test(test_swapped_key_order_gives_another_program),
        cmocka_unit_test(test_parity_of_master_key_matters),
#else
        cmocka_unit_test(test_mainnet_deposits),
        cmocka_unit_test(test_parity_of_mainnet_master_key_matters),
#endif
        cmocka_unit_test(test_leaf_scripts_bytes),
        cmocka_unit_test(test_nums_internal_key),
        cmocka_unit_test(test_leaf_order_does_not_change_root),
        cmocka_unit_test(test_invalid_master_key_is_rejected),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

/**
 * Unit tests for src/hashi_hkdf.c.
 *
 * The expected values come from the Python standard library:
 *
 *   import hashlib, hmac
 *   def hkdf(ikm, length, salt=b""):
 *       prk = hmac.new(salt, ikm, hashlib.sha3_256).digest()
 *       okm, block = b"", b""
 *       for i in range(1, -(-length // 32) + 1):
 *           block = hmac.new(prk, block + bytes([i]), hashlib.sha3_256).digest()
 *           okm += block
 *       return okm[:length]
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <setjmp.h>
#include <cmocka.h>

// the static HMAC is under test too
#include "../src/hashi_hkdf.c"

// clang-format off
static const uint8_t okm_counting_ikm[64] = {
    0xca, 0xf6, 0x85, 0x05, 0x84, 0x41, 0xde, 0x13, 0x1b, 0xb8, 0x57, 0xee, 0x15, 0x49, 0xaf, 0x45,
    0xbb, 0x93, 0xb9, 0xc2, 0x74, 0x8b, 0xfc, 0x47, 0xa7, 0x2c, 0xe1, 0xab, 0xf7, 0x56, 0x3a, 0x7c,
    0x8b, 0x9d, 0xaf, 0x47, 0x41, 0x6a, 0x8e, 0x4c, 0xbb, 0x02, 0x68, 0xf9, 0x8a, 0x1e, 0xbf, 0xef,
    0x19, 0x13, 0xc3, 0x70, 0xab, 0x68, 0x7b, 0xcf, 0x8a, 0xd1, 0xfe, 0x1f, 0x40, 0x52, 0xef, 0x27};

static const uint8_t okm_ab_ikm[64] = {
    0xa1, 0xd8, 0x00, 0x0a, 0xae, 0x23, 0x61, 0x3a, 0x26, 0x90, 0x7b, 0xbb, 0x0e, 0xd5, 0xcc, 0x69,
    0xda, 0x95, 0x30, 0xeb, 0xa2, 0xac, 0x6e, 0x13, 0x68, 0xd2, 0x37, 0x8a, 0x83, 0xba, 0x89, 0x08,
    0x19, 0x58, 0xf7, 0xa7, 0x13, 0x04, 0xfd, 0xb0, 0x95, 0x82, 0xb1, 0x2b, 0xf9, 0x94, 0x2f, 0x4d,
    0x07, 0xe2, 0x7e, 0x81, 0x11, 0x3b, 0xbe, 0xff, 0x49, 0x23, 0xc9, 0xd9, 0x17, 0x94, 0xfc, 0x3a};

static const uint8_t okm_empty_ikm[32] = {
    0x03, 0x52, 0x87, 0x66, 0xef, 0x87, 0x6d, 0x43, 0x78, 0x0a, 0xa9, 0x18, 0x48, 0x29, 0xcf, 0x19,
    0xcc, 0xe9, 0x4d, 0xb8, 0x6a, 0xdd, 0x5c, 0x2a, 0xa3, 0xe1, 0xca, 0x27, 0x89, 0xa4, 0x90, 0x44};

static const uint8_t okm_counting_ikm_100[100] = {
    0xca, 0xf6, 0x85, 0x05, 0x84, 0x41, 0xde, 0x13, 0x1b, 0xb8, 0x57, 0xee, 0x15, 0x49, 0xaf, 0x45,
    0xbb, 0x93, 0xb9, 0xc2, 0x74, 0x8b, 0xfc, 0x47, 0xa7, 0x2c, 0xe1, 0xab, 0xf7, 0x56, 0x3a, 0x7c,
    0x8b, 0x9d, 0xaf, 0x47, 0x41, 0x6a, 0x8e, 0x4c, 0xbb, 0x02, 0x68, 0xf9, 0x8a, 0x1e, 0xbf, 0xef,
    0x19, 0x13, 0xc3, 0x70, 0xab, 0x68, 0x7b, 0xcf, 0x8a, 0xd1, 0xfe, 0x1f, 0x40, 0x52, 0xef, 0x27,
    0xe0, 0x02, 0xb1, 0x5a, 0xb0, 0xe9, 0x57, 0x98, 0xf4, 0xe2, 0x40, 0x6a, 0x53, 0xef, 0x5e, 0x91,
    0x23, 0x72, 0x41, 0xd4, 0x6c, 0x64, 0x44, 0x51, 0x6f, 0xf9, 0x8c, 0x9e, 0xd3, 0xbe, 0x9c, 0x9b,
    0xc5, 0x95, 0x5b, 0x52};
// clang-format on

static void fill_counting(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t) i;
    }
}

static void test_hkdf_counting_input(void **state) {
    (void) state;
    uint8_t ikm[64], okm[64];
    fill_counting(ikm, sizeof(ikm));
    assert_int_equal(hashi_hkdf_sha3_256(ikm, sizeof(ikm), okm, sizeof(okm)), 0);
    assert_memory_equal(okm, okm_counting_ikm, sizeof(okm));
}

static void test_hkdf_constant_input(void **state) {
    (void) state;
    uint8_t ikm[64], okm[64];
    memset(ikm, 0xab, sizeof(ikm));
    assert_int_equal(hashi_hkdf_sha3_256(ikm, sizeof(ikm), okm, sizeof(okm)), 0);
    assert_memory_equal(okm, okm_ab_ikm, sizeof(okm));
}

static void test_hkdf_empty_ikm_single_block(void **state) {
    (void) state;
    uint8_t okm[32];
    assert_int_equal(hashi_hkdf_sha3_256(NULL, 0, okm, sizeof(okm)), 0);
    assert_memory_equal(okm, okm_empty_ikm, sizeof(okm));
}

static void test_hkdf_partial_last_block(void **state) {
    (void) state;
    uint8_t ikm[64], okm[100];
    fill_counting(ikm, sizeof(ikm));
    assert_int_equal(hashi_hkdf_sha3_256(ikm, sizeof(ikm), okm, sizeof(okm)), 0);
    assert_memory_equal(okm, okm_counting_ikm_100, sizeof(okm));
}

static void test_hkdf_empty_salt_equals_zero_salt(void **state) {
    (void) state;
    // an empty salt gives the same pseudo-random key as a salt of 32 zero bytes (RFC 5869)
    uint8_t ikm[64], prk_empty[32], prk_zero[32];
    const uint8_t zero_salt[32] = {0};
    const part_t parts[] = {{.data = ikm, .len = sizeof(ikm)}};
    fill_counting(ikm, sizeof(ikm));
    assert_int_equal(hmac_sha3_256(NULL, 0, parts, 1, prk_empty), 0);
    assert_int_equal(hmac_sha3_256(zero_salt, sizeof(zero_salt), parts, 1, prk_zero), 0);
    assert_memory_equal(prk_empty, prk_zero, sizeof(prk_empty));
}

static void test_hkdf_rejects_too_long_output(void **state) {
    (void) state;
    uint8_t ikm[64] = {0};
    static uint8_t okm[HASHI_HKDF_MAX_OKM_LEN + 1];
    memset(okm, 0xff, sizeof(okm));
    assert_int_equal(hashi_hkdf_sha3_256(ikm, sizeof(ikm), okm, HASHI_HKDF_MAX_OKM_LEN + 1), -1);
    // the longest allowed output is produced
    assert_int_equal(hashi_hkdf_sha3_256(ikm, sizeof(ikm), okm, HASHI_HKDF_MAX_OKM_LEN), 0);
}

static void test_hkdf_rejects_invalid_arguments(void **state) {
    (void) state;
    uint8_t ikm[64] = {0}, okm[64];
    assert_int_equal(hashi_hkdf_sha3_256(ikm, sizeof(ikm), NULL, sizeof(okm)), -1);
    assert_int_equal(hashi_hkdf_sha3_256(ikm, sizeof(ikm), okm, 0), -1);
    assert_int_equal(hashi_hkdf_sha3_256(NULL, 1, okm, sizeof(okm)), -1);
}

static void test_hmac_rejects_key_longer_than_block(void **state) {
    (void) state;
    uint8_t key[SHA3_256_BLOCK_LEN + 1] = {0}, out[32];
    const uint8_t msg[1] = {0};
    const part_t parts[] = {{.data = msg, .len = sizeof(msg)}};
    assert_int_equal(hmac_sha3_256(key, SHA3_256_BLOCK_LEN + 1, parts, 1, out), -1);
    assert_int_equal(hmac_sha3_256(key, SHA3_256_BLOCK_LEN, parts, 1, out), 0);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_hkdf_counting_input),
        cmocka_unit_test(test_hkdf_constant_input),
        cmocka_unit_test(test_hkdf_empty_ikm_single_block),
        cmocka_unit_test(test_hkdf_partial_last_block),
        cmocka_unit_test(test_hkdf_empty_salt_equals_zero_salt),
        cmocka_unit_test(test_hkdf_rejects_too_long_output),
        cmocka_unit_test(test_hkdf_rejects_invalid_arguments),
        cmocka_unit_test(test_hmac_rejects_key_longer_than_block),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}

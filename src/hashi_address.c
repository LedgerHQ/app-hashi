#include <stdbool.h>
#include <string.h>

#include "cx.h"

#include "../bitcoin_app_base/src/crypto.h"
#include "../bitcoin_app_base/src/secp256k1.h"

#include "hashi_address.h"
#include "hashi_hkdf.h"

#define OP_CHECKSIG    0xac
#define OP_CHECKSIGADD 0xba
#define OP_2           0x52
#define OP_NUMEQUAL    0x9c
#define OP_CSV         0xb2
#define OP_VERIFY      0x69
// push of 32 bytes
#define PUSH_32 0x20
// push of 3 bytes
#define PUSH_3 0x03

// BIP-68 relative time lock of 10125 units of 512 seconds (60 days), as a 3-byte script number
// (the value is 0x0040278D, whose 4th byte is zero)
#define HASHI_RECOVERY_CSV_DELAY 0x0040278D

#define TAPSCRIPT_LEAF_VERSION 0xC0

#define MULTI_A_LEAF_LEN  70
#define RECOVERY_LEAF_LEN 40
#define HKDF_IKM_LEN      64
#define HKDF_OKM_LEN      64

// BIP-341 internal key without known discrete logarithm
static const uint8_t NUMS_INTERNAL_KEY[32] = {
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0};

int hashi_derive_child_key(const uint8_t master_key_sec1[static 33],
                           const uint8_t sui_address[static SUI_ADDRESS_LEN],
                           uint8_t child_xonly[static 32]) {
    uint8_t ikm[HKDF_IKM_LEN];
    uint8_t okm[HKDF_OKM_LEN];
    uint8_t parent[65];
    uint8_t tweak_point[65];
    int ret = -1;

    // the parent keeps its y parity: the same x with the other parity gives another child
    if (0 > crypto_get_uncompressed_pubkey(master_key_sec1, parent)) {
        goto end;
    }

    memcpy(ikm, master_key_sec1 + 1, 32);
    memcpy(ikm + 32, sui_address, SUI_ADDRESS_LEN);
    if (0 != hashi_hkdf_sha3_256(ikm, sizeof(ikm), okm, sizeof(okm))) {
        goto end;
    }

    // the tweak is the 64-byte output reduced modulo the curve order: it is the low 32 bytes
    if (CX_OK != cx_math_modm_no_throw(okm, sizeof(okm), secp256k1_n, sizeof(secp256k1_n))) {
        goto end;
    }
    const uint8_t *tweak = okm + 32;
    if (is_array_all_zeros(tweak, 32)) {
        goto end;
    }

    memcpy(tweak_point, secp256k1_generator, sizeof(tweak_point));
    if (CX_OK != cx_ecfp_scalar_mult_no_throw(CX_CURVE_SECP256K1, tweak_point, tweak, 32)) {
        goto end;
    }
    // fails on the point at infinity
    if (CX_OK != cx_ecfp_add_point_no_throw(CX_CURVE_SECP256K1, parent, parent, tweak_point)) {
        goto end;
    }
    memcpy(child_xonly, parent + 1, 32);
    ret = 0;

end:
    explicit_bzero(ikm, sizeof(ikm));
    explicit_bzero(okm, sizeof(okm));
    return ret;
}

// <first> OP_CHECKSIG <second> OP_CHECKSIGADD OP_2 OP_NUMEQUAL
static void build_multi_a_leaf(const uint8_t first[static 32],
                               const uint8_t second[static 32],
                               uint8_t script[static MULTI_A_LEAF_LEN]) {
    size_t n = 0;
    script[n++] = PUSH_32;
    memcpy(script + n, first, 32);
    n += 32;
    script[n++] = OP_CHECKSIG;
    script[n++] = PUSH_32;
    memcpy(script + n, second, 32);
    n += 32;
    script[n++] = OP_CHECKSIGADD;
    script[n++] = OP_2;
    script[n++] = OP_NUMEQUAL;
}

// <delay> OP_CHECKSEQUENCEVERIFY OP_VERIFY <key> OP_CHECKSIG
static void build_recovery_leaf(const uint8_t key[static 32],
                                uint8_t script[static RECOVERY_LEAF_LEN]) {
    size_t n = 0;
    script[n++] = PUSH_3;
    script[n++] = HASHI_RECOVERY_CSV_DELAY & 0xff;
    script[n++] = (HASHI_RECOVERY_CSV_DELAY >> 8) & 0xff;
    script[n++] = (HASHI_RECOVERY_CSV_DELAY >> 16) & 0xff;
    script[n++] = OP_CSV;
    script[n++] = OP_VERIFY;
    script[n++] = PUSH_32;
    memcpy(script + n, key, 32);
    n += 32;
    script[n++] = OP_CHECKSIG;
}

static int tapleaf_hash(const uint8_t *script, size_t script_len, uint8_t out[static 32]) {
    cx_sha256_t ctx;
    crypto_tr_tapleaf_hash_init(&ctx);
    if (CX_OK != crypto_hash_update_u8(&ctx.header, TAPSCRIPT_LEAF_VERSION) ||
        CX_OK != crypto_hash_update_varint(&ctx.header, script_len) ||
        CX_OK != crypto_hash_update(&ctx.header, script, script_len) ||
        CX_OK != crypto_hash_digest(&ctx.header, out, 32)) {
        return -1;
    }
    return 0;
}

int hashi_deposit_witness_program(const uint8_t master_key_sec1[static 33],
                                  const uint8_t guardian_xonly[static 32],
                                  const uint8_t sui_address[static SUI_ADDRESS_LEN],
                                  uint8_t program[static 32]) {
    uint8_t child[32];
    uint8_t multi_a_script[MULTI_A_LEAF_LEN];
    uint8_t recovery_script[RECOVERY_LEAF_LEN];
    uint8_t multi_a_hash[32];
    uint8_t recovery_hash[32];
    uint8_t root[32];
    uint8_t parity;

    if (0 != hashi_derive_child_key(master_key_sec1, sui_address, child)) {
        return -1;
    }

    // the Guardian key comes first: swapping the keys gives an address the bridge cannot spend
    build_multi_a_leaf(guardian_xonly, child, multi_a_script);
    build_recovery_leaf(child, recovery_script);

    if (0 != tapleaf_hash(multi_a_script, sizeof(multi_a_script), multi_a_hash) ||
        0 != tapleaf_hash(recovery_script, sizeof(recovery_script), recovery_hash)) {
        return -1;
    }
    // sorts the two hashes: the order of the leaves does not matter
    crypto_tr_combine_taptree_hashes(multi_a_hash, recovery_hash, root);

    // rejects a tweak that is not smaller than the curve order
    return crypto_tr_tweak_pubkey(NUMS_INTERNAL_KEY, root, sizeof(root), &parity, program);
}

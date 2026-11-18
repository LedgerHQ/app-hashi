#include <stdbool.h>
#include <string.h>

#include "cx.h"

#include "hashi_hkdf.h"

#define SHA3_256_BITS       256
#define SHA3_256_DIGEST_LEN 32
// rate of SHA3-256, in bytes: (1600 - 2 * 256) / 8
#define SHA3_256_BLOCK_LEN 136

#define HMAC_INNER_PAD 0x36
#define HMAC_OUTER_PAD 0x5c

typedef struct {
    const uint8_t *data;
    size_t len;
} part_t;

// Hashes the pad followed by the parts, and writes the 32-byte digest.
static int padded_hash(uint8_t pad_byte,
                       const uint8_t *key,
                       size_t key_len,
                       const part_t *parts,
                       size_t n_parts,
                       uint8_t out[static SHA3_256_DIGEST_LEN]) {
    uint8_t pad[SHA3_256_BLOCK_LEN];
    cx_sha3_t ctx;
    int ret = -1;

    memset(pad, pad_byte, sizeof(pad));
    for (size_t i = 0; i < key_len; i++) {
        pad[i] ^= key[i];
    }

    if (CX_OK != cx_sha3_init_no_throw(&ctx, SHA3_256_BITS)) {
        goto end;
    }
    if (CX_OK != cx_hash_no_throw((cx_hash_t *) &ctx, 0, pad, sizeof(pad), NULL, 0)) {
        goto end;
    }
    for (size_t i = 0; i < n_parts; i++) {
        if (parts[i].len == 0) {
            continue;
        }
        if (CX_OK !=
            cx_hash_no_throw((cx_hash_t *) &ctx, 0, parts[i].data, parts[i].len, NULL, 0)) {
            goto end;
        }
    }
    if (CX_OK != cx_hash_no_throw((cx_hash_t *) &ctx, CX_LAST, NULL, 0, out, SHA3_256_DIGEST_LEN)) {
        goto end;
    }
    ret = 0;

end:
    explicit_bzero(pad, sizeof(pad));
    explicit_bzero(&ctx, sizeof(ctx));
    return ret;
}

// HMAC-SHA3-256 (RFC 2104) of the concatenation of the parts. The key must not be longer than
// the block: a longer key would have to be hashed first, and no caller needs it.
static int hmac_sha3_256(const uint8_t *key,
                         size_t key_len,
                         const part_t *parts,
                         size_t n_parts,
                         uint8_t out[static SHA3_256_DIGEST_LEN]) {
    uint8_t inner[SHA3_256_DIGEST_LEN];
    const part_t outer_parts[] = {{.data = inner, .len = sizeof(inner)}};
    int ret = -1;

    if (key_len > SHA3_256_BLOCK_LEN) {
        return -1;
    }

    if (0 != padded_hash(HMAC_INNER_PAD, key, key_len, parts, n_parts, inner)) {
        goto end;
    }
    if (0 != padded_hash(HMAC_OUTER_PAD, key, key_len, outer_parts, 1, out)) {
        goto end;
    }
    ret = 0;

end:
    explicit_bzero(inner, sizeof(inner));
    return ret;
}

int hashi_hkdf_sha3_256(const uint8_t *ikm, size_t ikm_len, uint8_t *okm, size_t okm_len) {
    uint8_t prk[SHA3_256_DIGEST_LEN];
    uint8_t block[SHA3_256_DIGEST_LEN];
    const part_t ikm_parts[] = {{.data = ikm, .len = ikm_len}};
    size_t produced = 0;
    size_t previous_len = 0;
    int ret = -1;

    if (okm == NULL || okm_len == 0 || okm_len > HASHI_HKDF_MAX_OKM_LEN ||
        (ikm == NULL && ikm_len != 0)) {
        return -1;
    }

    // Extract: an empty salt is a key of zero bytes, which HMAC pads to the block size.
    if (0 != hmac_sha3_256(NULL, 0, ikm_parts, 1, prk)) {
        goto end;
    }

    // Expand, with an empty info string: T(i) = HMAC(PRK, T(i-1) || i)
    for (uint8_t counter = 1; produced < okm_len; counter++) {
        const part_t parts[] = {{.data = block, .len = previous_len}, {.data = &counter, .len = 1}};
        if (0 != hmac_sha3_256(prk, sizeof(prk), parts, 2, block)) {
            goto end;
        }
        previous_len = sizeof(block);
        size_t n = okm_len - produced;
        if (n > sizeof(block)) {
            n = sizeof(block);
        }
        memcpy(okm + produced, block, n);
        produced += n;
    }
    ret = 0;

end:
    explicit_bzero(prk, sizeof(prk));
    explicit_bzero(block, sizeof(block));
    if (ret != 0 && okm != NULL && okm_len <= HASHI_HKDF_MAX_OKM_LEN) {
        explicit_bzero(okm, okm_len);
    }
    return ret;
}

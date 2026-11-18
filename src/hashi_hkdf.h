#pragma once

#include <stddef.h>
#include <stdint.h>

// Longest output HKDF can produce with SHA3-256: 255 blocks of 32 bytes.
#define HASHI_HKDF_MAX_OKM_LEN (255 * 32)

/**
 * HKDF (RFC 5869) over HMAC-SHA3-256, with an empty salt and an empty info string.
 *
 * The SDK has no HMAC over SHA3: its HMAC and HKDF functions reject that digest. HMAC (RFC 2104,
 * block size 136 bytes, the rate of SHA3-256) is therefore built here on the SDK's SHA3-256.
 * This module is the only place in the app that implements it, so that an SDK primitive can
 * replace it without touching the callers.
 *
 * @param[in]  ikm      Input keying material.
 * @param[in]  ikm_len  Length of the input keying material.
 * @param[out] okm      Output keying material.
 * @param[in]  okm_len  Number of output bytes, at most HASHI_HKDF_MAX_OKM_LEN.
 *
 * @return 0 on success, -1 on invalid arguments or any SDK error. On failure the content of okm
 *         is cleared.
 */
int hashi_hkdf_sha3_256(const uint8_t *ikm, size_t ikm_len, uint8_t *okm, size_t okm_len);

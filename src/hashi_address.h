#pragma once

#include <stdint.h>

#define SUI_ADDRESS_LEN 32

/**
 * Derives the child key of the bridge for a Sui address:
 *   h = x(P + (HKDF-SHA3-256(x(P) || sui_address, L = 64) mod n) * G)
 *
 * @param[in]  master_key_sec1  Master key P, SEC1 compressed. Its y parity is used.
 * @param[in]  sui_address      32-byte Sui address.
 * @param[out] child_xonly      x-only child key h.
 *
 * @return 0 on success, -1 if P is not a valid point or on any SDK error.
 */
int hashi_derive_child_key(const uint8_t master_key_sec1[static 33],
                           const uint8_t sui_address[static SUI_ADDRESS_LEN],
                           uint8_t child_xonly[static 32]);

/**
 * Computes the witness program of the deposit address of a Sui address, the output key of
 * tr(NUMS, {multi_a(2, G_btc, h), and_v(v:older(4204429), pk(h))}).
 *
 * @return 0 on success, -1 on any error.
 */
int hashi_deposit_witness_program(const uint8_t master_key_sec1[static 33],
                                  const uint8_t guardian_xonly[static 32],
                                  const uint8_t sui_address[static SUI_ADDRESS_LEN],
                                  uint8_t program[static 32]);

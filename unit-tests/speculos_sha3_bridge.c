/**
 * Binds the SDK's SHA3 init name to the speculos implementation, which the base app's bridge does
 * not cover. The hash updates and the final step go through cx_hash_no_throw, which the base app's
 * bridge already provides.
 *
 * Only speculos code reads or writes the context fields, so it lays the context out consistently;
 * the SDK context the application allocates is at least as large as the speculos one.
 */

#include <stddef.h>

#include "bolos/cxlib.h"

cx_err_t cx_sha3_init_no_throw(cx_sha3_t *hash, size_t size) {
    // speculos throws on an unsupported size, which aborts the test
    if (cx_sha3_init(hash, (unsigned int) size) != CX_SHA3) {
        return CX_INVALID_PARAMETER;
    }
    return CX_OK;
}

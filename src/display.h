#pragma once

#include <stdbool.h>

#include "../bitcoin_app_base/src/boilerplate/dispatcher.h"

#define SUI_RECIPIENT_LEN 32

bool display_transaction(dispatcher_context_t *dc,
                         uint64_t amount,
                         const uint8_t sui_recipient[static SUI_RECIPIENT_LEN],
                         uint64_t fee);

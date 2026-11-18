#pragma once

#include <stdbool.h>

#include "../bitcoin_app_base/src/boilerplate/dispatcher.h"

#include "hashi_address.h"

bool display_transaction(dispatcher_context_t *dc,
                         uint64_t amount,
                         const uint8_t sui_recipient[static SUI_ADDRESS_LEN],
                         uint64_t fee);

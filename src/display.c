#include "display.h"

#include "../bitcoin_app_base/src/ui/display.h"
#include "../bitcoin_app_base/src/ui/menu.h"
#include "io_ext.h"
#include "nbgl_use_case.h"

static void review_choice(bool approved) {
    set_ux_flow_response(approved);  // sets the return value of io_ui_process

    if (approved) {
        // nothing to do in this case; after signing, the responsibility to show the main menu
        // goes back to the base app's handler
    } else {
        nbgl_useCaseReviewStatus(STATUS_TYPE_TRANSACTION_REJECTED, ui_menu_main);
    }
}

#define MAX_N_PAIRS 4

// These are kept static rather than on the stack because the NBGL library
// stores pointers to them that must remain valid long term.
static nbgl_layoutTagValue_t pairs[MAX_N_PAIRS];
static nbgl_layoutTagValueList_t pairList;
static char amount_str[32], hbtc_str[32], fee_str[32];
// "0x" followed by 2 lowercase hex characters per byte, and the terminating null
static char sui_recipient_str[2 + 2 * SUI_ADDRESS_LEN + 1];

static void format_sui_address(const uint8_t address[static SUI_ADDRESS_LEN],
                               char out[static sizeof(sui_recipient_str)]) {
    static const char hex_digits[] = "0123456789abcdef";
    out[0] = '0';
    out[1] = 'x';
    for (int i = 0; i < SUI_ADDRESS_LEN; i++) {
        out[2 + 2 * i] = hex_digits[address[i] >> 4];
        out[2 + 2 * i + 1] = hex_digits[address[i] & 0x0f];
    }
    out[2 + 2 * SUI_ADDRESS_LEN] = '\0';
}

bool display_transaction(dispatcher_context_t *dc,
                         uint64_t amount,
                         const uint8_t sui_recipient[static SUI_ADDRESS_LEN],
                         uint64_t fee) {
    format_sats_amount(COIN_COINID_SHORT, amount, amount_str);
    // hBTC is credited 1:1 against the deposited BTC, with the same 8 decimals: the bridge mints
    // exactly the deposited amount and takes no deposit fee (MystenLabs/hashi,
    // packages/hashi/sources/btc/deposit.move and design/docs/fees.mdx)
    format_sats_amount("hBTC", amount, hbtc_str);
    format_sui_address(sui_recipient, sui_recipient_str);
    format_sats_amount(COIN_COINID_SHORT, fee, fee_str);

    int n_pairs = 0;
    pairs[n_pairs++] = (nbgl_layoutTagValue_t) {
        .item = "Amount",
        .value = amount_str,
    };

    pairs[n_pairs++] = (nbgl_layoutTagValue_t) {
        .item = "To",
        .value = sui_recipient_str,
    };

    pairs[n_pairs++] = (nbgl_layoutTagValue_t) {
        .item = "hBTC received",
        .value = hbtc_str,
    };

    pairs[n_pairs++] = (nbgl_layoutTagValue_t) {
        .item = "Fees",
        .value = fee_str,
    };

    assert(n_pairs <= MAX_N_PAIRS);

    // Setup list
    pairList.nbMaxLinesForValue = 0;
    pairList.nbPairs = n_pairs;
    pairList.pairs = pairs;

    nbgl_useCaseReview(TYPE_TRANSACTION,
                       &pairList,
                       &ICON_APP_ACTION,
                       "Review transaction\nto deposit to Hashi",
                       NULL,
                       "Sign transaction\nto deposit to Hashi?",
                       review_choice);

    // blocking call until the user approves or rejects the transaction
    bool result = io_ui_process(dc);
    if (!result) {
        SEND_SW(dc, SW_DENY);
        return false;
    }

    return true;
}

/***************************************************************************
 *   Copyright (C) 2002-2026 by Victor Julien                              *
 *   victor@vuurmuur.org                                                   *
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  *
 *   it under the terms of the GNU General Public License as published by  *
 *   the Free Software Foundation; either version 2 of the License, or     *
 *   (at your option) any later version.                                   *
 *                                                                         *
 *   This program is distributed in the hope that it will be useful,       *
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of        *
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the         *
 *   GNU General Public License for more details.                          *
 *                                                                         *
 *   You should have received a copy of the GNU General Public License     *
 *   along with this program; if not, write to the                         *
 *   Free Software Foundation, Inc.,                                       *
 *   59 Temple Place - Suite 330, Boston, MA  02111-1307, USA.             *
 ***************************************************************************/

/* Tier 0: vrmr_list_remove_top() and vrmr_list_remove_bot() on an empty list.
 * Both wrappers passed the NULL head/tail into vrmr_list_remove_node(), whose
 * assert aborted the process instead of returning the documented -1 error.
 * No root, no config, plain list operations. */

#include "config.h"
#include "vuurmuur.h"

#include <stdlib.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static int payload_freed = 0;

static void payload_remove(void *data)
{
    payload_freed++;
    free(data);
}

static struct vrmr_list_node *append_payload(struct vrmr_list *list)
{
    int *payload = malloc(sizeof(*payload));
    struct vrmr_list_node *node = NULL;

    if (payload == NULL)
        return NULL;

    *payload = 42;

    node = vrmr_list_append(list, payload);
    if (node == NULL)
        free(payload);

    return node;
}

int main(void)
{
    struct vrmr_list list;

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    vrmr_list_setup(&list, payload_remove);

    /* an empty list answers with the same -1 error as remove_node() does,
     * and stays empty */
    (void)tap_int_eq("empty list starts at len 0", (long)list.len, 0);
    (void)tap_int_eq("empty list: remove_top returns -1",
            vrmr_list_remove_top(&list), -1);
    (void)tap_int_eq("empty list: remove_bot returns -1",
            vrmr_list_remove_bot(&list), -1);
    (void)tap_int_eq("empty list: nothing was freed", payload_freed, 0);
    (void)tap_int_eq("empty list: len is still 0", (long)list.len, 0);
    (void)tap_is_null("empty list: top is still NULL", list.top);
    (void)tap_is_null("empty list: bot is still NULL", list.bot);

    /* the non-empty remove_top path still works and frees the payload */
    (void)tap_non_null("top: append one node", append_payload(&list));
    (void)tap_int_eq("top: len is 1", (long)list.len, 1);
    (void)tap_int_eq("top: remove_top returns 0", vrmr_list_remove_top(&list), 0);
    (void)tap_int_eq("top: len is 0 after remove_top", (long)list.len, 0);
    (void)tap_is_null("top: top is NULL after remove_top", list.top);
    (void)tap_is_null("top: bot is NULL after remove_top", list.bot);
    (void)tap_int_eq("top: payload was freed once", payload_freed, 1);
    (void)tap_int_eq("top: empty remove_top returns -1 again",
            vrmr_list_remove_top(&list), -1);
    (void)tap_int_eq("top: empty remove_bot returns -1 again",
            vrmr_list_remove_bot(&list), -1);

    /* and the same for remove_bot */
    (void)tap_non_null("bot: append one node", append_payload(&list));
    (void)tap_int_eq("bot: len is 1", (long)list.len, 1);
    (void)tap_int_eq("bot: remove_bot returns 0", vrmr_list_remove_bot(&list), 0);
    (void)tap_int_eq("bot: len is 0 after remove_bot", (long)list.len, 0);
    (void)tap_is_null("bot: top is NULL after remove_bot", list.top);
    (void)tap_is_null("bot: bot is NULL after remove_bot", list.bot);
    (void)tap_int_eq("bot: payload was freed twice", payload_freed, 2);
    (void)tap_int_eq("bot: empty remove_top returns -1 again",
            vrmr_list_remove_top(&list), -1);
    (void)tap_int_eq("bot: empty remove_bot returns -1 again",
            vrmr_list_remove_bot(&list), -1);

    vrmr_test_teardown();

    return tap_finish();
}

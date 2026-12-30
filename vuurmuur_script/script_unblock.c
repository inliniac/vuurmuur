/***************************************************************************
 *   Copyright (C) 2005-2019 by Victor Julien                              *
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

#include "vuurmuur_script.h"

/* unblock written by Adi Kriegish */

/*  remove_leading_part

    This function strips of the leading string "block " from a rule string
    and copies the result to a new string.

    Returnvalues:
        on success: returns a newly created string
        NULL: the input is not a well-formed "block <target>" rule
        on allocation failure: exits immediately
*/

char *remove_leading_part(char *input)
{
    assert(input);

    if (strncmp(input, "block ", 6) != 0)
        return (NULL);

    const char *p = input + 6;
    while (*p == ' ' || *p == '\t')
        p++;

    size_t len = strlen(p);
    while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t'))
        len--;
    if (len == 0)
        return (NULL);

    char *output = malloc(len + 1);
    if (output == NULL) {
        vrmr_error(
                VRS_ERR_MALLOC, VR_ERR, "malloc failed: %s", strerror(errno));
        exit(VRS_ERR_MALLOC);
    }
    memcpy(output, p, len);
    output[len] = '\0';
    return (output);
}

/*  script_unblock

    This function iterates through the blocklist and removes a user specified
   item from this list if it was found.

    Returncodes:
        VRS_SUCCESS: success, item was removed
        VRS_ERR_COMMAND_FAILED: saving the blocklist in backend failed
        VRS_ERR_COMMANDLINE: item not found in blocklist

 */
int script_unblock(struct vuurmuur_script *vr_script)
{
    char removed = FALSE;            /* used to track if we really removed the
                                        object */
    char matched[sizeof(vr_script->bdat)] = ""; /* the raw entry that matched */
    struct vrmr_blocklist blocklist; /* "new" blocklist (object to be removed
                            will not be added to this list) */
    int retval = VRS_SUCCESS;

    memset(&blocklist, 0, sizeof(blocklist));
    vrmr_list_setup(&blocklist.list, free);

    int r = 0;
    while ((r = vr_script->vctx.rf->ask(vr_script->vctx.rule_backend,
                       "blocklist", "RULE", vr_script->bdat,
                       sizeof(vr_script->bdat), VRMR_TYPE_RULE, 1)) == 1) {
        vrmr_rules_encode_rule(vr_script->bdat, sizeof(vr_script->bdat));

        char *str = remove_leading_part(vr_script->bdat);
        if (str == NULL) {
            vrmr_warning("Warning", "ignoring malformed blocklist rule '%s'.",
                    vr_script->bdat);
            continue;
        }

        if (strcmp(vr_script->set, str)) {
            /* ok, no match; keep it in the list and hand over ownership */
            if (vrmr_list_append(&blocklist.list, str) == NULL) {
                vrmr_error(VRS_ERR_INTERNAL, VR_ERR, "vrmr_list_append failed");
                free(str);
                vrmr_list_cleanup(&blocklist.list);
                return (VRS_ERR_INTERNAL);
            }
        } else {
            /* we want to remove it: so lets just not put it in the list! */
            removed = TRUE; /* this means, we have something changed in
                       the blocklist */
            (void)strlcpy(matched, vr_script->bdat, sizeof(matched));
            free(str);
        }
    }

    /* end of the list and a failed read are not the same thing: saving what we
     * managed to read would unblock everything behind the failure */
    if (r < 0) {
        vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                "reading the blocklist failed - the blocklist is left alone");
        vrmr_list_cleanup(&blocklist.list);
        return (VRS_ERR_COMMAND_FAILED);
    }

    if (removed == TRUE) {
        if (vrmr_blocklist_save_list(
                    &vr_script->vctx, &vr_script->vctx.conf, &blocklist) != 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "could not save updated blocklist");
            vrmr_list_cleanup(&blocklist.list);
            return (VRS_ERR_COMMAND_FAILED);
        }
        logchange(vr_script, "item '%s' removed from the blocklist.", matched);
    } else {
        vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                "item '%s' not found in the blocklist", vr_script->set);
        retval = VRS_ERR_COMMANDLINE;
    }

    vrmr_list_cleanup(&blocklist.list);
    return (retval);
}

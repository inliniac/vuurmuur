/***************************************************************************
 *   Copyright (C) 2002-2019 by Victor Julien                              *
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

#include "config.h"
#include "vuurmuur.h"
#include "icmp.h"

int vrmr_get_icmp_name_short(int protocol, int type, int code, char *name,
        size_t size, int only_code)
{
    int i = 0, k = 0;
    const struct vrmr_icmp_types_ *types = vrmr_icmp_types;
    const struct vrmr_icmp_codes_ *codes = vrmr_icmp_codes;

    assert(name);

    /* type validation */
    if (type < 0 || type > 255) {
        snprintf(name, size, "illegal icmp (%d.%d)", type, code);
        return (0);
    }

#ifdef IPV6_ENABLED
    if (protocol == 58) {
        types = vrmr_icmpv6_types;
        codes = vrmr_icmpv6_codes;
    } else if (type > 40) {
        snprintf(name, size, "reserved icmp (%d.%d)", type, code);
        return (0);
    }
#else
    if (type > 40) {
        snprintf(name, size, "reserved icmp (%d.%d)", type, code);
        return (0);
    }
    if (protocol == 58) {
        snprintf(name, size, "unknown icmp (%d.%d)", type, code);
        return (0);
    }
#endif /* IPV6_ENABLED */

    /* loop trough the selected table until we reach the end (-1) */
    for (i = 0; types[i].type != -1; i++) {
        if (types[i].type == type) {
            if (types[i].has_code == 1) {
                /*
                    if we called with code == -1, it means we don't want to know
                   about the code
                */
                if (code == -1) {
                    (void)strlcpy(name, types[i].short_name, size);
                    return (0);
                }

                /*
                    now look for the code
                */
                for (k = 0; codes[k].type != -1; k++) {
                    if (codes[k].type == type) {
                        if (codes[k].code == code) {
                            if (only_code == 0) {
                                snprintf(name, size, "%s(%s)",
                                        types[i].short_name,
                                        codes[k].short_name);
                            } else {
                                (void)strlcpy(name, codes[k].short_name, size);
                            }

                            return (0);
                        }
                    }
                }
                /* if we get here, the code was not found */
                snprintf(name, size, "%s(err:%d)", types[i].short_name, code);
                return (0);
            } else {
                (void)strlcpy(name, types[i].short_name, size);
                return (0);
            }
        }
    }
    snprintf(name, size, "unknown icmp (%d.%d)", type, code);

    return (0);
}

// return 1 if found
//        0 if done
int vrmr_list_icmp_types(int protocol, int *type, int *has_code, int *number)
{
    const struct vrmr_icmp_types_ *types = vrmr_icmp_types;

#ifdef IPV6_ENABLED
    if (protocol == 58)
        types = vrmr_icmpv6_types;
#else
    if (protocol == 58)
        return (0);
#endif /* IPV6_ENABLED */

    if (types[*number].type != -1) {
        *type = types[*number].type;
        *has_code = types[*number].has_code;

        *number = *number + 1;

        return (1);
    } else
        return (0);
}

// return 1 if found
//        0 if done
int vrmr_list_icmp_codes(int protocol, int type, int *code, int *number)
{
    const struct vrmr_icmp_codes_ *codes = vrmr_icmp_codes;

#ifdef IPV6_ENABLED
    if (protocol == 58)
        codes = vrmr_icmpv6_codes;
#else
    if (protocol == 58)
        return (0);
#endif /* IPV6_ENABLED */

    // find the first of our type
    if (codes[*number].type < type) {
        while (codes[*number].type != type && codes[*number].type != -1)
            *number = *number + 1;
    }

    if (codes[*number].type != -1) {
        if (codes[*number].type == type) {
            *code = codes[*number].code;

            *number = *number + 1;

            return (1);
        }

        return (0);
    } else
        return (0);
}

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

/* Tier 0: vrmr_interfaces_check() must report and deactivate an interface
 * whose configured DEVICE is not present in /proc/net/dev, instead of leaving
 * it active with an unvalidated address. */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "../lib/vrmr_exec_priv.h"

static char root[PATH_MAX];
static char net_dir[PATH_MAX];
static char dev_file[PATH_MAX];
static char warnings[1024];

static int capture_warning(const char *head ATTR_UNUSED, char *fmt, ...)
        ATTR_FMT_PRINTF(2, 3);
static int capture_warning(const char *head ATTR_UNUSED, char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    (void)vsnprintf(warnings, sizeof(warnings), fmt, ap);
    va_end(ap);
    return 0;
}

static int setup_proc_fixture(void)
{
    const char *tmp = getenv("TMPDIR");
    FILE *fp;

    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    if (snprintf(root, sizeof(root), "%s/vuurmuur-ifacecheck-XXXXXX", tmp) >=
                    (int)sizeof(root) ||
            mkdtemp(root) == NULL)
        return -1;
    if (snprintf(net_dir, sizeof(net_dir), "%s/net", root) >=
                    (int)sizeof(net_dir) ||
            mkdir(net_dir, 0700) != 0)
        return -1;
    if (snprintf(dev_file, sizeof(dev_file), "%s/dev", net_dir) >=
                    (int)sizeof(dev_file))
        return -1;
    fp = fopen(dev_file, "w");
    if (fp == NULL)
        return -1;
    (void)fputs("Inter-| Receive | Transmit\n"
                " face |bytes packets errs drop fifo frame compressed "
                "multicast|bytes packets errs drop fifo colls carrier "
                "compressed\n"
                "  eth0: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n",
            fp);
    (void)fclose(fp);
    vrmr_set_proc_prefix(root);
    return 0;
}

static void cleanup_proc_fixture(void)
{
    vrmr_set_proc_prefix(NULL);
    if (dev_file[0] != '\0')
        (void)unlink(dev_file);
    if (net_dir[0] != '\0')
        (void)rmdir(net_dir);
    if (root[0] != '\0')
        (void)rmdir(root);
}

static void init_iface(struct vrmr_interface *iface, const char *device)
{
    memset(iface, 0, sizeof(*iface));
    (void)strlcpy(iface->name, "lan", sizeof(iface->name));
    (void)strlcpy(iface->device, device, sizeof(iface->device));
    (void)strlcpy(iface->ipv4.ipaddress, "10.0.0.1",
            sizeof(iface->ipv4.ipaddress));
    iface->active = TRUE;
    iface->up = FALSE;
    iface->dynamic = FALSE;
    iface->device_virtual = FALSE;
}

static void test_missing_and_present_device(void)
{
    struct vrmr_interface iface;
    int r = 0;
    int (*saved_warning)(const char *head, char *fmt, ...) = vrprint.warning;

    vrprint.warning = capture_warning;

    warnings[0] = '\0';
    init_iface(&iface, "nosuchdev9");
    r = vrmr_interfaces_check(&iface);
    (void)tap_int_eq("iface-check: a missing device deactivates the interface",
            r, 0);
    (void)tap_ok(strstr(warnings, "nosuchdev9") != NULL &&
                    strstr(warnings, "does not exist") != NULL,
            "iface-check: the missing device is reported");

    warnings[0] = '\0';
    init_iface(&iface, "eth0");
    r = vrmr_interfaces_check(&iface);
    (void)tap_int_eq("iface-check: a present device is not deactivated", r, 1);
    (void)tap_ok(strstr(warnings, "does not exist") == NULL,
            "iface-check: no missing-device warning for eth0");

    vrprint.warning = saved_warning;
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }
    vrmr_set_iface_probe_config(0);

    if (setup_proc_fixture() != 0) {
        tap_ok(0, "iface-check: proc fixture setup failed");
    } else {
        test_missing_and_present_device();
        cleanup_proc_fixture();
    }

    vrmr_test_teardown();
    return tap_finish();
}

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

/* Tier 0: script_list_devices() must report socket/ioctl failures instead of
 * returning success, must not carry one interface's addresses into the next
 * entry, and must not call create_network_ip() with failed fields. The
 * socket/ioctl calls are wrapped so the failure paths are deterministic. */

#include "config.h"
#include "vuurmuur.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../vuurmuur_script/vuurmuur_script.h"
#include "../lib/tap.h"

enum scenario {
    SCEN_SOCKET_FAIL = 0,
    SCEN_CONF_FAIL,
    SCEN_ONE_IFACE,
    SCEN_TWO_IFACES,
    SCEN_SECOND_FAILS,
};

struct fake_iface {
    const char *name;
    const char *addr;
    const char *mask;
    const char *broadcast;
    int fail;
};

static enum scenario scenario = SCEN_ONE_IFACE;
static int error_count = 0;
static char error_text[1024] = "";

static const struct fake_iface one_iface[] = {
        {"eth0", "172.17.0.11", "255.255.0.0", "172.17.255.255", 0},
};
static const struct fake_iface two_ifaces[] = {
        {"eth0", "172.17.0.11", "255.255.0.0", "172.17.255.255", 0},
        {"ghost1", "10.0.0.5", "255.255.255.0", "10.0.0.255", 0},
};
static const struct fake_iface second_fails[] = {
        {"eth0", "172.17.0.11", "255.255.0.0", "172.17.255.255", 0},
        {"ghost1", "10.0.0.5", "255.255.255.0", "10.0.0.255", 1},
};

static const struct fake_iface *fake_ifaces(const struct fake_iface **list,
        int *count)
{
    switch (scenario) {
        case SCEN_TWO_IFACES:
            *list = two_ifaces;
            *count = 2;
            break;
        case SCEN_SECOND_FAILS:
            *list = second_fails;
            *count = 2;
            break;
        default:
            *list = one_iface;
            *count = 1;
            break;
    }
    return *list;
}

static int stub_error(int errorlevel, const char *head, char *fmt, ...)
{
    va_list ap;
    char msg[512] = "";
    size_t used = strlen(error_text);
    int n = 0;

    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    error_count++;
    if (used < sizeof(error_text) - 1) {
        n = snprintf(error_text + used, sizeof(error_text) - used, "%s (%d): %s",
                head != NULL ? head : "", errorlevel, msg);
        if (n < 0)
            error_text[used] = '\0';
    }
    return 0;
}

static int stub_debug(const char *head, char *fmt, ...)
{
    (void)head;
    (void)fmt;
    return 0;
}

static int stub_audit(char *fmt, ...)
{
    (void)fmt;
    return 0;
}

static int stub_warning(const char *head, char *fmt, ...)
{
    (void)head;
    (void)fmt;
    return 0;
}

int __wrap_socket(int domain, int type, int protocol)
{
    (void)domain;
    (void)type;
    (void)protocol;

    if (scenario == SCEN_SOCKET_FAIL) {
        errno = EACCES;
        return -1;
    }
    return 42;
}

static int wrap_ioctl_impl(int fd, unsigned long request, va_list ap)
{
    void *arg = NULL;

    (void)fd;
    arg = va_arg(ap, void *);

    if (scenario == SCEN_CONF_FAIL && request == SIOCGIFCONF) {
        errno = EPERM;
        return -1;
    }

    if (request == SIOCGIFCONF) {
        struct ifconf *ifc = arg;
        struct ifreq *ifr = (struct ifreq *)ifc->ifc_buf;
        const struct fake_iface *list = NULL;
        int count = 0;

        (void)fake_ifaces(&list, &count);
        for (int i = 0; i < count; i++) {
            (void)memset(&ifr[i], 0, sizeof(ifr[i]));
            (void)strlcpy(ifr[i].ifr_name, list[i].name,
                    sizeof(ifr[i].ifr_name));
        }
        ifc->ifc_len = count * (int)sizeof(struct ifreq);
        return 0;
    }

    if (request == SIOCGIFADDR || request == SIOCGIFNETMASK ||
            request == SIOCGIFBRDADDR) {
        struct ifreq *ifr = arg;
        const struct fake_iface *list = NULL;
        int count = 0;
        const struct fake_iface *entry = NULL;

        (void)fake_ifaces(&list, &count);
        for (int i = 0; i < count; i++) {
            if (strcmp(list[i].name, ifr->ifr_name) == 0)
                entry = &list[i];
        }
        if (entry == NULL || entry->fail) {
            errno = ENODEV;
            return -1;
        }

        struct sockaddr_in *sin = NULL;
        if (request == SIOCGIFADDR)
            sin = (struct sockaddr_in *)&ifr->ifr_addr;
        else if (request == SIOCGIFNETMASK)
            sin = (struct sockaddr_in *)&ifr->ifr_netmask;
        else
            sin = (struct sockaddr_in *)&ifr->ifr_broadaddr;

        (void)memset(sin, 0, sizeof(*sin));
        sin->sin_family = AF_INET;
        const char *value = request == SIOCGIFADDR ? entry->addr :
                            request == SIOCGIFNETMASK ? entry->mask :
                                                        entry->broadcast;
        if (inet_pton(AF_INET, value, &sin->sin_addr) != 1) {
            errno = EINVAL;
            return -1;
        }
        return 0;
    }

    errno = ENOTTY;
    return -1;
}

int __wrap_ioctl(int fd, unsigned long request, ...)
{
    va_list ap;
    int rc = 0;

    va_start(ap, request);
    rc = wrap_ioctl_impl(fd, request, ap);
    va_end(ap);
    return rc;
}

/* glibc time64 redirects ioctl() to __ioctl_time64 on 32-bit targets. */
int __wrap___ioctl_time64(int fd, unsigned long request, ...)
{
    va_list ap;
    int rc = 0;

    va_start(ap, request);
    rc = wrap_ioctl_impl(fd, request, ap);
    va_end(ap);
    return rc;
}

static void reset_capture(void)
{
    error_count = 0;
    error_text[0] = '\0';
}

static int capture_devices(char *buf, size_t size)
{
    FILE *tmp = tmpfile();
    int saved = -1;
    size_t n = 0;
    int rc = 0;

    if (tmp == NULL)
        return -1;
    (void)fflush(stdout);
    saved = dup(STDOUT_FILENO);
    if (saved < 0) {
        (void)fclose(tmp);
        return -1;
    }
    if (dup2(fileno(tmp), STDOUT_FILENO) < 0) {
        (void)close(saved);
        (void)fclose(tmp);
        return -1;
    }

    reset_capture();
    rc = script_list_devices();

    (void)fflush(stdout);
    (void)dup2(saved, STDOUT_FILENO);
    (void)close(saved);
    rewind(tmp);
    n = fread(buf, 1, size - 1, tmp);
    buf[n] = '\0';
    (void)fclose(tmp);
    return rc;
}

int main(void)
{
    char out[4096] = "";
    int rc = 0;

    vrprint.error = stub_error;
    vrprint.warning = stub_warning;
    vrprint.debug = stub_debug;
    vrprint.info = stub_warning;
    vrprint.audit = stub_audit;
    vrmr_debug_level = 0;

    scenario = SCEN_SOCKET_FAIL;
    rc = capture_devices(out, sizeof(out));
    (void)tap_ok(rc < 0, "socket failure returns error");
    (void)tap_ok(error_count > 0, "socket failure reports an error");
    (void)tap_ok(out[0] == '\0', "socket failure prints no device line");

    scenario = SCEN_CONF_FAIL;
    rc = capture_devices(out, sizeof(out));
    (void)tap_ok(rc < 0, "SIOCGIFCONF failure returns error");
    (void)tap_ok(error_count > 0, "SIOCGIFCONF failure reports an error");
    (void)tap_ok(out[0] == '\0', "SIOCGIFCONF failure prints no device line");

    scenario = SCEN_ONE_IFACE;
    rc = capture_devices(out, sizeof(out));
    (void)tap_int_eq("one interface listing returns 0", rc, 0);
    (void)tap_ok(strstr(out,
                        "eth0 172.17.0.11 255.255.0.0 172.17.0.0 "
                        "172.17.255.255 ") != NULL,
            "one interface line is complete");

    scenario = SCEN_TWO_IFACES;
    rc = capture_devices(out, sizeof(out));
    (void)tap_int_eq("two interfaces listing returns 0", rc, 0);
    (void)tap_ok(strstr(out,
                        "eth0 172.17.0.11 255.255.0.0 172.17.0.0 "
                        "172.17.255.255 ") != NULL &&
                        strstr(out,
                                "ghost1 10.0.0.5 255.255.255.0 10.0.0.0 "
                                "10.0.0.255 ") != NULL,
            "each interface uses its own address fields");

    scenario = SCEN_SECOND_FAILS;
    rc = capture_devices(out, sizeof(out));
    (void)tap_ok(rc < 0, "second interface failure fails the listing");
    (void)tap_ok(strstr(out, "ghost1 error error error error ") != NULL,
            "failed interface prints no stale address fields");
    (void)tap_ok(strstr(out, "ghost1 error error 172.17.0.0") == NULL,
            "failed interface does not inherit the previous network");

    return tap_finish() != 0 ? 1 : 0;
}

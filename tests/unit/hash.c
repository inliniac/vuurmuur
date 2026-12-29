/***************************************************************************
 *   Copyright (C) 2002-2026 by Victor Julien                              *
 *   victor@vuurmuur.org                                                   *
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  *
 *   it under the terms of the GNU General Public License as published by   *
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

/* Tier 0: hash table helpers. vrmr_print_table_service() looped while the
 * row count was non-zero and indexed past its table; building the services
 * hash returned +1 when an insert failed although every caller checks < 0,
 * leaving a silently partial table behind. */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static int fail_malloc_at = -1;
static int malloc_calls = 0;

void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size)
{
    malloc_calls++;
    if (fail_malloc_at > 0 && malloc_calls == fail_malloc_at) {
        errno = ENOMEM;
        return NULL;
    }
    return __real_malloc(size);
}

static void reset_malloc_fault(int fail_at)
{
    malloc_calls = 0;
    fail_malloc_at = fail_at;
}

static int capture_begin(FILE **fp_out, int *saved_out)
{
    FILE *fp = tmpfile();

    if (fp == NULL)
        return -1;
    (void)fflush(stdout);
    *saved_out = dup(STDOUT_FILENO);
    if (*saved_out < 0) {
        (void)fclose(fp);
        return -1;
    }
    if (dup2(fileno(fp), STDOUT_FILENO) < 0) {
        (void)close(*saved_out);
        (void)fclose(fp);
        return -1;
    }
    *fp_out = fp;
    return 0;
}

static size_t capture_end(FILE *fp, int saved, char *buf, size_t size)
{
    size_t n = 0;

    (void)fflush(stdout);
    (void)dup2(saved, STDOUT_FILENO);
    (void)close(saved);
    rewind(fp);
    if (size > 0) {
        n = fread(buf, 1, size - 1, fp);
        buf[n] = '\0';
    }
    (void)fclose(fp);
    return n;
}

static int count_substr(const char *haystack, const char *needle)
{
    int count = 0;
    const char *p = haystack;

    while ((p = strstr(p, needle)) != NULL) {
        count++;
        p += strlen(needle);
    }
    return count;
}

static void test_print_table(void)
{
    struct vrmr_hash_table ht;
    FILE *fp = NULL;
    int saved = -1;
    char output[4096] = "";
    const char *word = "alpha";

    (void)memset(&ht, 0, sizeof(ht));
    if (vrmr_hash_setup(&ht, 3, vrmr_hash_string, vrmr_compare_string, NULL) !=
            0) {
        (void)tap_ok(0, "hash: table setup works");
        return;
    }
    (void)tap_int_eq("hash: one entry is inserted",
            vrmr_hash_insert(&ht, word) == 0 ? 0 : -1, 0);

    if (capture_begin(&fp, &saved) != 0) {
        (void)tap_ok(0, "hash: stdout can be captured");
        (void)vrmr_hash_cleanup(&ht);
        return;
    }
    vrmr_print_table_service(&ht);
    (void)capture_end(fp, saved, output, sizeof(output));

    (void)tap_int_eq("hash: print emits exactly one line per row",
            count_substr(output, "Row["), 3);
    (void)tap_ok(strstr(output, "Row[000]") != NULL,
            "hash: print starts at row 0");
    (void)tap_ok(strstr(output, "Row[002]") != NULL,
            "hash: print reaches the last row");
    (void)tap_ok(strstr(output, "Row[003]") == NULL,
            "hash: print does not index past the table");

    vrmr_print_table_service(NULL);
    (void)tap_ok(1, "hash: print with a NULL table returns harmlessly");

    (void)vrmr_hash_cleanup(&ht);
}

static void init_service(struct vrmr_service *svc, struct vrmr_portdata *pd,
        const char *name, int proto, int dst_low, int dst_high)
{
    (void)memset(svc, 0, sizeof(*svc));
    (void)memset(pd, 0, sizeof(*pd));
    vrmr_list_setup(&svc->PortrangeList, NULL);
    (void)snprintf(svc->name, sizeof(svc->name), "%s", name);
    pd->protocol = proto;
    pd->dst_low = dst_low;
    pd->dst_high = dst_high;
    (void)vrmr_list_append(&svc->PortrangeList, pd);
}

static void test_services_insert_failure(void)
{
    struct vrmr_list services;
    struct vrmr_service svc1, svc2;
    struct vrmr_portdata pd1, pd2;
    struct vrmr_hash_table ht;
    int rc = 0;

    vrmr_list_setup(&services, NULL);
    init_service(&svc1, &pd1, "http", 6, 80, 0);
    init_service(&svc2, &pd2, "https", 6, 443, 0);
    (void)vrmr_list_append(&services, &svc1);
    (void)vrmr_list_append(&services, &svc2);

    /* call 1 allocates the rows, call 2 inserts svc1, call 3 fails svc2 */
    (void)memset(&ht, 0, sizeof(ht));
    reset_malloc_fault(3);
    rc = vrmr_init_services_hashtable(10, &services, vrmr_hash_port,
            vrmr_compare_ports, &ht);
    fail_malloc_at = -1;

    (void)tap_int_eq("hash: a failed insert returns -1", rc, -1);
    (void)tap_int_eq("hash: the failed insert leaves the current port clear",
            svc2.vrmr_hash_port, 0);
    (void)tap_ok(ht.table == NULL, "hash: no partial table is left behind");
    (void)tap_int_eq("hash: no rows are left behind", ht.rows, 0);
    (void)tap_int_eq("hash: no cells are left behind", ht.cells, 0);
    (void)vrmr_hash_cleanup(&ht);

    vrmr_list_cleanup(&services);
    vrmr_list_cleanup(&svc1.PortrangeList);
    vrmr_list_cleanup(&svc2.PortrangeList);
}

static void test_range_insert_failure(void)
{
    struct vrmr_list services;
    struct vrmr_service svc;
    struct vrmr_portdata pd;
    struct vrmr_hash_table ht;
    int rc = 0;

    vrmr_list_setup(&services, NULL);
    init_service(&svc, &pd, "range", 6, 100, 102);
    (void)vrmr_list_append(&services, &svc);

    /* rows, port 100, then the second port entry fails */
    (void)memset(&ht, 0, sizeof(ht));
    reset_malloc_fault(3);
    rc = vrmr_init_services_hashtable(10, &services, vrmr_hash_port,
            vrmr_compare_ports, &ht);
    fail_malloc_at = -1;

    (void)tap_int_eq("hash: a range insert failure returns -1", rc, -1);
    (void)tap_int_eq("hash: the range failure clears the hash port",
            svc.vrmr_hash_port, 0);
    (void)tap_ok(ht.table == NULL,
            "hash: no partial range table is left behind");
    (void)tap_int_eq("hash: no range cells are left behind", ht.cells, 0);

    vrmr_list_cleanup(&services);
    vrmr_list_cleanup(&svc.PortrangeList);
}

static void test_icmp_insert_failure(void)
{
    struct vrmr_list services;
    struct vrmr_service svc;
    struct vrmr_portdata pd;
    struct vrmr_hash_table ht;
    int rc = 0;

    vrmr_list_setup(&services, NULL);
    init_service(&svc, &pd, "echo", 1, 8, 0);
    (void)vrmr_list_append(&services, &svc);

    (void)memset(&ht, 0, sizeof(ht));
    reset_malloc_fault(2);
    rc = vrmr_init_services_hashtable(10, &services, vrmr_hash_port,
            vrmr_compare_ports, &ht);
    fail_malloc_at = -1;

    (void)tap_int_eq("hash: an ICMP insert failure returns -1", rc, -1);
    (void)tap_int_eq("hash: the ICMP failure clears the hash port",
            svc.vrmr_hash_port, 0);
    (void)tap_ok(ht.table == NULL,
            "hash: no partial ICMP table is left behind");

    vrmr_list_cleanup(&services);
    vrmr_list_cleanup(&svc.PortrangeList);
}

static void test_zonedata_insert_failure(void)
{
    struct vrmr_list zones;
    struct vrmr_zone zone;
    struct vrmr_hash_table ht;
    int rc = 0;

    (void)memset(&zone, 0, sizeof(zone));
    zone.type = VRMR_TYPE_HOST;
    (void)snprintf(zone.name, sizeof(zone.name), "host1");
    (void)snprintf(zone.ipv4.ipaddress, sizeof(zone.ipv4.ipaddress), "10.0.0.1");

    vrmr_list_setup(&zones, NULL);
    (void)vrmr_list_append(&zones, &zone);

    (void)memset(&ht, 0, sizeof(ht));
    reset_malloc_fault(2);
    rc = vrmr_init_zonedata_hashtable(10, &zones, vrmr_hash_ipaddress,
            vrmr_compare_ipaddress, &ht);
    fail_malloc_at = -1;

    (void)tap_int_eq("hash: sibling zonedata insert failure also returns -1",
            rc, -1);
    if (ht.table != NULL)
        (void)vrmr_hash_cleanup(&ht);
    vrmr_list_cleanup(&zones);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    test_print_table();
    test_services_insert_failure();
    test_range_insert_failure();
    test_icmp_insert_failure();
    test_zonedata_insert_failure();

    vrmr_test_teardown();
    return tap_finish();
}

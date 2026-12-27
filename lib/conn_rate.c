/***************************************************************************
 *   Copyright (C) 2026 by Victor Julien                                   *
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
#include "conn_rate.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct vrmr_conn_rate_entry {
    char *key;
    uint64_t src_packets;
    uint64_t src_bytes;
    uint64_t dst_packets;
    uint64_t dst_bytes;
    uint64_t src_bps;
    uint64_t dst_bps;
    uint64_t src_pps;
    uint64_t dst_pps;
    uint64_t sample_ns;
    bool src_changed;
    bool dst_changed;
    bool src_pps_changed;
    bool dst_pps_changed;
    bool seen;
};

struct vrmr_conn_rate_table {
    struct vrmr_conn_rate_entry **slots;
    size_t capacity;
    size_t count;
};

#define CONN_RATE_INITIAL_SLOTS 256
#define CONN_RATE_NS_PER_SEC 1000000000ULL

static uint64_t conn_rate_per_sec(uint64_t delta, uint64_t elapsed_ns)
{
    double rate = 0.0;

    if (delta == 0 || elapsed_ns == 0)
        return 0;
    rate = (double)delta * (double)CONN_RATE_NS_PER_SEC / (double)elapsed_ns;
    if (rate >= (double)UINT64_MAX)
        return UINT64_MAX;
    if (rate <= 0.0)
        return 0;
    return (uint64_t)rate;
}

static void conn_rate_set_outputs(uint64_t *src_bps, uint64_t *dst_bps,
        uint64_t *src_pps, uint64_t *dst_pps, bool *src_changed,
        bool *dst_changed, bool *src_pps_changed, bool *dst_pps_changed,
        uint64_t sb, uint64_t db, uint64_t sp, uint64_t dp, bool sc, bool dc,
        bool spc, bool dpc)
{
    if (src_bps != NULL)
        *src_bps = sb;
    if (dst_bps != NULL)
        *dst_bps = db;
    if (src_pps != NULL)
        *src_pps = sp;
    if (dst_pps != NULL)
        *dst_pps = dp;
    if (src_changed != NULL)
        *src_changed = sc;
    if (dst_changed != NULL)
        *dst_changed = dc;
    if (src_pps_changed != NULL)
        *src_pps_changed = spc;
    if (dst_pps_changed != NULL)
        *dst_pps_changed = dpc;
}

static uint64_t conn_rate_hash(const char *key)
{
    uint64_t hash = 1469598103934665603ULL;

    while (*key != '\0') {
        hash ^= (unsigned char)*key++;
        hash *= 1099511628211ULL;
    }
    return hash;
}

static size_t conn_rate_slot(const char *key, size_t capacity)
{
    return (size_t)(conn_rate_hash(key) & (capacity - 1));
}

static struct vrmr_conn_rate_entry *conn_rate_find(
        const struct vrmr_conn_rate_table *table, const char *key)
{
    size_t slot = conn_rate_slot(key, table->capacity);

    for (size_t i = 0; i < table->capacity; i++) {
        struct vrmr_conn_rate_entry *entry =
                table->slots[(slot + i) & (table->capacity - 1)];

        if (entry == NULL)
            return NULL;
        if (strcmp(entry->key, key) == 0)
            return entry;
    }
    return NULL;
}

static struct vrmr_conn_rate_table *conn_rate_alloc_table(size_t capacity)
{
    struct vrmr_conn_rate_table *table = calloc(1, sizeof(*table));

    if (table == NULL)
        return NULL;
    table->slots = calloc(capacity, sizeof(*table->slots));
    if (table->slots == NULL) {
        free(table);
        return NULL;
    }
    table->capacity = capacity;
    return table;
}

static int conn_rate_insert_slot(
        struct vrmr_conn_rate_table *table, struct vrmr_conn_rate_entry *entry)
{
    size_t slot = conn_rate_slot(entry->key, table->capacity);

    for (size_t i = 0; i < table->capacity; i++) {
        size_t idx = (slot + i) & (table->capacity - 1);

        if (table->slots[idx] == NULL) {
            table->slots[idx] = entry;
            table->count++;
            return 0;
        }
    }
    return -1;
}

static int conn_rate_grow(struct vrmr_conn_rate_table *table)
{
    size_t new_capacity = table->capacity * 2;
    struct vrmr_conn_rate_entry **old_slots = table->slots;
    size_t old_capacity = table->capacity;

    if (new_capacity < table->capacity)
        return -1;
    table->slots = calloc(new_capacity, sizeof(*table->slots));
    if (table->slots == NULL) {
        table->slots = old_slots;
        return -1;
    }
    table->capacity = new_capacity;
    table->count = 0;
    for (size_t i = 0; i < old_capacity; i++) {
        if (old_slots[i] != NULL &&
                conn_rate_insert_slot(table, old_slots[i]) != 0) {
            free(old_slots);
            return -1;
        }
    }
    free(old_slots);
    return 0;
}

struct vrmr_conn_rate_table *vrmr_conn_rate_setup(void)
{
    return conn_rate_alloc_table(CONN_RATE_INITIAL_SLOTS);
}

static void conn_rate_clear_entries(struct vrmr_conn_rate_table *table)
{
    for (size_t i = 0; i < table->capacity; i++) {
        struct vrmr_conn_rate_entry *entry = table->slots[i];

        if (entry != NULL) {
            free(entry->key);
            free(entry);
            table->slots[i] = NULL;
        }
    }
    table->count = 0;
}

void vrmr_conn_rate_cleanup(struct vrmr_conn_rate_table *table)
{
    if (table == NULL)
        return;
    conn_rate_clear_entries(table);
    free(table->slots);
    free(table);
}

void vrmr_conn_rate_reset(struct vrmr_conn_rate_table *table)
{
    if (table == NULL)
        return;
    conn_rate_clear_entries(table);
}

void vrmr_conn_rate_begin(struct vrmr_conn_rate_table *table)
{
    if (table == NULL)
        return;
    for (size_t i = 0; i < table->capacity; i++) {
        if (table->slots[i] != NULL)
            table->slots[i]->seen = false;
    }
}

void vrmr_conn_rate_prune(struct vrmr_conn_rate_table *table)
{
    struct vrmr_conn_rate_entry **new_slots = NULL;
    size_t kept = 0;

    if (table == NULL)
        return;
    new_slots = calloc(table->capacity, sizeof(*new_slots));
    if (new_slots == NULL)
        return;
    for (size_t i = 0; i < table->capacity; i++) {
        struct vrmr_conn_rate_entry *entry = table->slots[i];

        if (entry == NULL)
            continue;
        if (!entry->seen) {
            free(entry->key);
            free(entry);
            continue;
        }
        size_t slot = conn_rate_slot(entry->key, table->capacity);
        while (new_slots[slot] != NULL)
            slot = (slot + 1) & (table->capacity - 1);
        new_slots[slot] = entry;
        kept++;
    }
    free(table->slots);
    table->slots = new_slots;
    table->count = kept;
}

unsigned int vrmr_conn_rate_count(const struct vrmr_conn_rate_table *table)
{
    if (table == NULL)
        return 0;
    return (unsigned int)table->count;
}

int vrmr_conn_rate_update(struct vrmr_conn_rate_table *table, const char *key,
        uint64_t src_packets, uint64_t src_bytes, uint64_t dst_packets,
        uint64_t dst_bytes, uint64_t now_ns, bool sample, uint64_t *src_bps,
        uint64_t *dst_bps, uint64_t *src_pps, uint64_t *dst_pps,
        bool *src_changed, bool *dst_changed, bool *src_pps_changed,
        bool *dst_pps_changed)
{
    struct vrmr_conn_rate_entry *entry = NULL;

    if (table == NULL || key == NULL) {
        conn_rate_set_outputs(src_bps, dst_bps, src_pps, dst_pps, src_changed,
                dst_changed, src_pps_changed, dst_pps_changed, 0, 0, 0, 0,
                false, false, false, false);
        return -1;
    }

    entry = conn_rate_find(table, key);
    if (entry == NULL) {
        if (!sample) {
            conn_rate_set_outputs(src_bps, dst_bps, src_pps, dst_pps,
                    src_changed, dst_changed, src_pps_changed, dst_pps_changed,
                    0, 0, 0, 0, false, false, false, false);
            return 0;
        }
        if ((table->count + 1) * 2 >= table->capacity &&
                conn_rate_grow(table) != 0)
            return -1;
        entry = calloc(1, sizeof(*entry));
        if (entry == NULL)
            return -1;
        entry->key = strdup(key);
        if (entry->key == NULL) {
            free(entry);
            return -1;
        }
        entry->src_packets = src_packets;
        entry->src_bytes = src_bytes;
        entry->dst_packets = dst_packets;
        entry->dst_bytes = dst_bytes;
        entry->sample_ns = now_ns;
        entry->seen = true;
        if (conn_rate_insert_slot(table, entry) != 0) {
            free(entry->key);
            free(entry);
            return -1;
        }
        conn_rate_set_outputs(src_bps, dst_bps, src_pps, dst_pps, src_changed,
                dst_changed, src_pps_changed, dst_pps_changed, 0, 0, 0, 0,
                false, false, false, false);
        return 0;
    }

    if (sample) {
        entry->seen = true;
        if (now_ns > entry->sample_ns) {
            const uint64_t elapsed_ns = now_ns - entry->sample_ns;
            const uint64_t src_b_delta = src_bytes >= entry->src_bytes
                                                 ? src_bytes - entry->src_bytes
                                                 : 0;
            const uint64_t dst_b_delta = dst_bytes >= entry->dst_bytes
                                                 ? dst_bytes - entry->dst_bytes
                                                 : 0;
            const uint64_t src_p_delta =
                    src_packets >= entry->src_packets
                            ? src_packets - entry->src_packets
                            : 0;
            const uint64_t dst_p_delta =
                    dst_packets >= entry->dst_packets
                            ? dst_packets - entry->dst_packets
                            : 0;
            const uint64_t new_src_bps =
                    conn_rate_per_sec(src_b_delta, elapsed_ns);
            const uint64_t new_dst_bps =
                    conn_rate_per_sec(dst_b_delta, elapsed_ns);
            const uint64_t new_src_pps =
                    conn_rate_per_sec(src_p_delta, elapsed_ns);
            const uint64_t new_dst_pps =
                    conn_rate_per_sec(dst_p_delta, elapsed_ns);

            entry->src_changed = src_bytes != entry->src_bytes ||
                                 new_src_bps != entry->src_bps;
            entry->dst_changed = dst_bytes != entry->dst_bytes ||
                                 new_dst_bps != entry->dst_bps;
            entry->src_pps_changed = src_packets != entry->src_packets ||
                                     new_src_pps != entry->src_pps;
            entry->dst_pps_changed = dst_packets != entry->dst_packets ||
                                     new_dst_pps != entry->dst_pps;
            entry->src_bps = new_src_bps;
            entry->dst_bps = new_dst_bps;
            entry->src_pps = new_src_pps;
            entry->dst_pps = new_dst_pps;
            entry->src_packets = src_packets;
            entry->src_bytes = src_bytes;
            entry->dst_packets = dst_packets;
            entry->dst_bytes = dst_bytes;
            entry->sample_ns = now_ns;
        } else {
            if (src_bytes != entry->src_bytes)
                entry->src_changed = true;
            if (dst_bytes != entry->dst_bytes)
                entry->dst_changed = true;
            if (src_packets != entry->src_packets)
                entry->src_pps_changed = true;
            if (dst_packets != entry->dst_packets)
                entry->dst_pps_changed = true;
        }
    }

    conn_rate_set_outputs(src_bps, dst_bps, src_pps, dst_pps, src_changed,
            dst_changed, src_pps_changed, dst_pps_changed, entry->src_bps,
            entry->dst_bps, entry->src_pps, entry->dst_pps, entry->src_changed,
            entry->dst_changed, entry->src_pps_changed, entry->dst_pps_changed);
    return 0;
}

static void conn_rate_format(
        uint64_t value, bool packets, char *buf, size_t size)
{
    static const char *const byte_units[] = {
            "B/s", "K/s", "M/s", "G/s", "T/s", "P/s", "E/s"};
    static const char *const packet_units[] = {
            "p/s", "Kp/s", "Mp/s", "Gp/s", "Tp/s", "Pp/s", "Ep/s"};
    const char *const *units = packets ? packet_units : byte_units;
    size_t unit = 0;
    double scaled = (double)value;

    if (buf == NULL || size == 0)
        return;
    if (value < 1024) {
        (void)snprintf(buf, size, "%" PRIu64 " %s", value, units[0]);
        return;
    }
    while (unit + 1 < sizeof(byte_units) / sizeof(byte_units[0]) &&
            scaled >= 1024.0) {
        scaled /= 1024.0;
        unit++;
    }
    /* Avoid rounding up to the next unit's boundary, which would exceed the
     * fixed-width display field. */
    if (scaled >= 999.5 &&
            unit + 1 < sizeof(byte_units) / sizeof(byte_units[0])) {
        scaled /= 1024.0;
        unit++;
    }
    if (scaled < 10.0)
        (void)snprintf(buf, size, "%.1f %s", scaled, units[unit]);
    else
        (void)snprintf(buf, size, "%.0f %s", scaled, units[unit]);
}

void vrmr_conn_rate_format_bps(uint64_t value, char *buf, size_t size)
{
    conn_rate_format(value, false, buf, size);
}

void vrmr_conn_rate_format_pps(uint64_t value, char *buf, size_t size)
{
    conn_rate_format(value, true, buf, size);
}

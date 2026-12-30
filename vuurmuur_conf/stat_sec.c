/***************************************************************************
 *   Copyright (C) 2003-2019 by Victor Julien                              *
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

#include "main.h"

struct shadow_ifac_ {
    char calc;

    uint64_t prev_recv_bytes;
    uint64_t prev_send_bytes;

    uint32_t prev_recv_packets;
    uint32_t prev_send_packets;

    uint64_t cur_recv_bytes;
    uint64_t cur_send_bytes;

    uint32_t cur_recv_packets;
    uint32_t cur_send_packets;

    uint64_t send_host, recv_host, send_host_packets, recv_host_packets,
            send_net, recv_net, send_net_packets, recv_net_packets;

    /* for the correction of the speed */
    struct timeval begin_tv;
    struct timeval end_tv;
};

struct stat_section_ctx {
    struct vrmr_config *cnf;
    struct vrmr_interfaces *interfaces;
    PANEL *panel;
    WINDOW *win;
    WINDOW *sub;
    FIELD **fields;
    FORM *form;
    size_t n_fields;
    unsigned int ifac_num;
    int height;
    int width;
    int starty;
    int startx;
    int maxy;
    bool have_geometry;

    struct vrmr_list shadow_list;
    bool shadow_ready;

    char hostname[60];
    char kernel[256];
    char conn_max[7];

    int update_interval;
    int slept_us;
    int retval;
    int (*saved_error)(int, const char *, char *, ...);
    bool error_swapped;

    struct ui_topbar topbar;
    const char *key_choices[2];
    const char *cmd_choices[2];
};

/*  get_sys_load

    Gets the systemload from /proc/loadavg

    Returncodes:
         0: ok
        -1: error
*/
static int get_sys_load(float *load_s, float *load_m, float *load_l)
{
    FILE *fp = NULL;
    const char proc_loadavg[] = "/proc/loadavg";
    char line[512] = "";

    if (!(fp = fopen(proc_loadavg, "r")))
        return (-1);

    if (fgets(line, (int)sizeof(line), fp) != NULL) {
        if (sscanf(line, "%f %f %f", load_s, load_m, load_l) != 3) {
            fclose(fp);
            return (-1);
        }
    } else {
        fclose(fp);
        return (-1);
    }

    if (fclose(fp) < 0)
        return (-1);
    return (0);
}

static int count_conntrack_conn(uint32_t *conntrack_count, uint32_t *tcp_count,
        uint32_t *udp_count, uint32_t *other_count)
{
    uint32_t tot = 0, tcp = 0, udp = 0, other = 0;

    if (vrmr_conn_count_connections_api(&tcp, &udp, &other) < 0)
        return (-1);

    tot = tcp + udp + other;

    *conntrack_count = tot;
    *tcp_count = tcp;
    *udp_count = udp;
    *other_count = other;

    return (0);
}

static int get_conntrack_max(uint32_t *conntrack_max)
{
    FILE *fp = NULL;
    char proc_ip_conntrack_max[] = "/proc/sys/net/ipv4/ip_conntrack_max",
         proc_nf_conntrack_max[] = "/proc/sys/net/nf_conntrack_max",
         line[16] = "";

    /* try to open the conntrack max file */
    if (!(fp = fopen(proc_nf_conntrack_max, "r"))) {
        if (!(fp = fopen(proc_ip_conntrack_max, "r"))) {
            return (-1);
        }
    }

    if (fgets(line, (int)sizeof(line), fp) != NULL) {
        int v = atoi(line);
        if (v >= 0 && v < 2000000000) {
            *conntrack_max = (uint32_t)v;
        }
    }

    (void)fclose(fp);
    return (0);
}

/*  get_meminfo

    Gets the info about the memory status of the system.

    Memory in kilobytes.

    Returncodes:
         0: ok
        -1: error
*/
static int get_meminfo(uint32_t *mem_total, uint32_t *mem_free,
        uint32_t *mem_cached, uint32_t *mem_buffers)
{
    FILE *fp = NULL;
    char proc_meminfo[] = "/proc/meminfo";
    char line[128] = "", variable[64] = "", value[64] = "";

    // open the proc entry
    if (!(fp = fopen(proc_meminfo, "r"))) {
        vrmr_error(-1, VR_ERR, gettext("opening '%s' failed: %s"), proc_meminfo,
                strerror(errno));
        return (-1);
    }

    // loop trough the file and get the info
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        if (strchr(line, '\n') == NULL) {
            int c = 0;
            while ((c = fgetc(fp)) != '\n' && c != EOF)
                ;
            (void)fclose(fp);
            return (-1);
        }
        if (sscanf(line, "%63s %63s", variable, value) != 2) {
            (void)fclose(fp);
            return (-1);
        }

        if (strcmp(variable, "MemTotal:") == 0)
            *mem_total = atoi(value);
        else if (strcmp(variable, "MemFree:") == 0)
            *mem_free = atoi(value);
        else if (strcmp(variable, "Buffers:") == 0)
            *mem_buffers = atoi(value);
        else if (strcmp(variable, "Cached:") == 0)
            *mem_cached = atoi(value);
    }

    if (fclose(fp) < 0)
        return (-1);

    return (0);
}

static int get_system_uptime(
        char *s_day, char *s_hour, char *s_minute, char *s_second)
{
    FILE *fp = NULL;
    char proc_uptime[] = "/proc/uptime", line[512] = "";
    int upt_i = 0, day = 0, hour = 0, min = 0, sec = 0;

    // param check

    if (!(fp = fopen(proc_uptime, "r")))
        return (-1);

    if (fgets(line, (int)sizeof(line), fp) == NULL ||
            sscanf(line, "%d", &upt_i) != 1) {
        (void)fclose(fp);
        return (-1);
    }

    day = upt_i / 86400;
    hour = (upt_i - (day * 86400)) / 3600;
    min = (upt_i - (day * 86400) - (hour * 3600)) / 60;
    sec = (upt_i - (day * 86400) - (hour * 3600) - (min * 60));

    if (fclose(fp) < 0)
        return (-1);

    if (!(day >= 0 && day <= 9999))
        day = -1;
    if (!(hour >= 0 && hour <= 24))
        hour = -1;
    if (!(min >= 0 && min <= 59))
        min = -1;
    if (!(sec >= 0 && sec <= 60)) // account for leap sec
        sec = -1;

    snprintf(s_day, 5, "%4d", day);
    snprintf(s_hour, 3, "%02d", hour);
    snprintf(s_minute, 3, "%02d", min);
    snprintf(s_second, 3, "%02d", sec);
    return (0);
}

/*  status_section_init

    This function creates the status section window and the fields inside it.
    It also draws - alot of - lines.

    Returncodes:
         0: ok
        -1: error
*/
static int status_section_init(struct stat_section_ctx *ctx, int height,
        int width, int starty, int startx, unsigned int ifac_num)
{
    int rows, cols;
    unsigned int ifac_fields = 0, ifacs = 0, ifac_start = 12;
    size_t i = 0;

    int maxy = getmaxy(stdscr);
    vrmr_gui_win_get_offset(
            -1, -1, height, width, starty, startx, &starty, &startx);

    {
        int max_ifaces = height - 14;
        if (max_ifaces < 0)
            max_ifaces = 0;
        if ((int)ifac_num > max_ifaces)
            ifac_num = (unsigned int)max_ifaces;
    }

    /* set the number of fields */
    ctx->n_fields = (size_t)(16 + (6 * ifac_num));

    /* alloc the needed memory */
    if (!(ctx->fields = (FIELD **)calloc(
                  ctx->n_fields + 1, sizeof(FIELD *)))) {
        vrmr_error(-1, VR_ERR, gettext("calloc failed: %s"), strerror(errno));
        return (-1);
    }

    /* create the fields */
    ctx->fields[0] = new_field_wrap(1, 5, 4, 13, 0, 1);
    set_field_buffer_wrap(ctx->fields[0], 1, "ld_s");
    ctx->fields[1] = new_field_wrap(1, 5, 4, 19, 0, 1);
    set_field_buffer_wrap(ctx->fields[1], 1, "ld_m");
    ctx->fields[2] = new_field_wrap(1, 5, 4, 25, 0, 1);
    set_field_buffer_wrap(ctx->fields[2], 1, "ld_l");

    ctx->fields[3] = new_field_wrap(1, 6, 4, 43, 0, 1);
    set_field_buffer_wrap(ctx->fields[3], 1, "mem_t");
    ctx->fields[4] = new_field_wrap(1, 6, 4, 51, 0, 1);
    set_field_buffer_wrap(ctx->fields[4], 1, "mem_f");
    ctx->fields[5] = new_field_wrap(1, 6, 4, 59, 0, 1);
    set_field_buffer_wrap(ctx->fields[5], 1, "mem_c");
    ctx->fields[6] = new_field_wrap(1, 6, 4, 67, 0, 1);
    set_field_buffer_wrap(ctx->fields[6], 1, "mem_b");

    ctx->fields[7] = new_field_wrap(1, 4, 1, 61, 0, 1);
    set_field_buffer_wrap(ctx->fields[7], 1, "up_d");
    ctx->fields[8] = new_field_wrap(1, 2, 1, 66, 0, 1);
    set_field_buffer_wrap(ctx->fields[8], 1, "uh");
    ctx->fields[9] = new_field_wrap(1, 2, 1, 69, 0, 1);
    set_field_buffer_wrap(ctx->fields[9], 1, "um");
    ctx->fields[10] = new_field_wrap(1, 2, 1, 72, 0, 1);
    set_field_buffer_wrap(ctx->fields[10], 1, "us");

    ctx->fields[11] = new_field_wrap(1, 6, 6, 23, 0, 1);
    set_field_buffer_wrap(ctx->fields[11], 1, "con_t");
    ctx->fields[12] = new_field_wrap(1, 6, 7, 23, 0, 1);
    set_field_buffer_wrap(ctx->fields[12], 1, "con_u");
    ctx->fields[13] = new_field_wrap(1, 6, 6, 41, 0, 1);
    set_field_buffer_wrap(ctx->fields[13], 1, "con_o");

    ctx->fields[14] = new_field_wrap(1, 6, 6, 59, 0, 1);
    set_field_buffer_wrap(ctx->fields[14], 1, "con_c");
    ctx->fields[15] = new_field_wrap(1, 6, 7, 59, 0, 1);
    set_field_buffer_wrap(ctx->fields[15], 1, "con_m");

    /* create iface stats fields */
    for (ifacs = 0, ifac_fields = 16; ifacs < ifac_num; ifacs++) {
        ctx->fields[ifac_fields] =
                new_field_wrap(1, 8, (int)(ifac_start + ifacs), 13, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "recv_s");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 8, (int)(ifac_start + ifacs), 22, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "send_s");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 10, (int)(ifac_start + ifacs), 31, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "rcv_ti");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 10, (int)(ifac_start + ifacs), 42, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "snd_to");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 10, (int)(ifac_start + ifacs), 53, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "rcv_tf");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 10, (int)(ifac_start + ifacs), 64, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "snd_tf");
        ifac_fields++;
    }

    /* terminate the field array */
    ctx->fields[ctx->n_fields] = NULL;

    /* create the window and the panel */
    if (!(ctx->win = create_newwin(height, width, starty, startx,
                  gettext("Status Section"), vccnf.color_win))) {
        vrmr_error(-1, VR_INTERR, "create_newwin() failed");
        return (-1);
    }
    if (!(ctx->panel = new_panel(ctx->win))) {
        vrmr_error(-1, VR_INTERR, "new_panel() failed");
        return (-1);
    }

    /* field options */
    for (i = 0; i < ctx->n_fields; i++) {
        if (vrmr_debug_level >= LOW)
            set_field_back(ctx->fields[i], vccnf.color_win_rev);
        else
            set_field_back(ctx->fields[i], vccnf.color_win);

        field_opts_off(ctx->fields[i], O_AUTOSKIP);
        /* set status to false */
        set_field_status(ctx->fields[i], FALSE);
    }

    /* Create the form and post it */
    if (!(ctx->form = new_form(ctx->fields))) {
        vrmr_error(-1, VR_INTERR, "new_form() failed");
        return (-1);
    }
    /* Calculate the area required for the form */
    scale_form(ctx->form, &rows, &cols);
    keypad(ctx->win, TRUE);
    /* Set main window and sub window */
    set_form_win(ctx->form, ctx->win);
    ctx->sub = derwin(ctx->win, rows, cols, 1, 2);
    if (ctx->sub == NULL) {
        vrmr_error(-1, VR_INTERR, "derwin() failed");
        return (-1);
    }
    set_form_sub(ctx->form, ctx->sub);

    if (post_form(ctx->form) != E_OK) {
        vrmr_error(-1, VR_INTERR, "post_form() failed");
        return (-1);
    }

    /* print the field labels */

    /* TRANSLATORS: max 11 chars. */
    mvwprintw(ctx->win, 1, 2, gettext("Hostname"));
    mvwprintw(ctx->win, 2, 2, "Kernel");

    /* TRANSLATORS: max 3 chars. */
    mvwprintw(ctx->win, 1, 64, gettext("day"));
    /* TRANSLATORS: this must be exactly the same regarding positions. */
    mvwprintw(ctx->win, 1, 68, gettext("h  m  s"));
    mvwprintw(ctx->win, 2, 70, ":");
    mvwprintw(ctx->win, 2, 73, ":");
    /* TRANSLATORS: max 6 chars. */
    mvwprintw(ctx->win, 2, 55, gettext("Uptime"));

    mvwprintw(ctx->win, 4, 15, "1m    5m    15m");

    /* TRANSLATORS: max 10 chars. */
    mvwprintw(ctx->win, 5, 2, gettext("Load"));
    /* TRANSLATORS: max 5 chars. */
    mvwprintw(ctx->win, 4, 46, gettext("Total"));
    /* TRANSLATORS: max 5 chars. */
    mvwprintw(ctx->win, 4, 54, gettext("Free"));
    /* TRANSLATORS: max 5 chars. */
    mvwprintw(ctx->win, 4, 62, gettext("Cache"));
    /* TRANSLATORS: max 6 chars. */
    mvwprintw(ctx->win, 4, 70, gettext("Buffer"));
    /* TRANSLATORS: max 9 chars. */
    mvwprintw(ctx->win, 5, 34, gettext("Memory(MB)"));

    /* TRANSLATORS: max 11 chars. */
    mvwprintw(ctx->win, 8, 2, gettext("Connections"));

    mvwprintw(ctx->win, 7, 16, "Tcp");
    mvwprintw(ctx->win, 8, 16, "Udp");

    /* TRANSLATORS: max 7 chars. */
    mvwprintw(ctx->win, 7, 34, gettext("Other"));

    /* TRANSLATORS: max 7 chars. */
    mvwprintw(ctx->win, 7, 52, gettext("Current"));
    /* TRANSLATORS: max 7 chars. */
    mvwprintw(ctx->win, 8, 52, gettext("Maximal"));

    /* TRANSLATORS: max 11 chars. */
    mvwprintw(ctx->win, 10, 15, gettext("Speed/s"));
    /* TRANSLATORS: max 11 chars. */
    mvwprintw(ctx->win, 10, 33, gettext("Firewall"));
    /* TRANSLATORS: max 11 chars. */
    mvwprintw(ctx->win, 10, 55, gettext("Forwarded"));

    /* TRANSLATORS: max 11 chars. */
    mvwprintw(ctx->win, 11, 2, gettext("Interfaces"));

    /* TRANSLATORS: max 6 chars. */
    mvwprintw(ctx->win, 11, 15, gettext("Down"));
    /* TRANSLATORS: max 6 chars. */
    mvwprintw(ctx->win, 11, 24, gettext("Up"));
    /* TRANSLATORS: max 6 chars. */
    mvwprintw(ctx->win, 11, 33, gettext("In"));
    /* TRANSLATORS: max 6 chars. */
    mvwprintw(ctx->win, 11, 44, gettext("Out"));
    /* TRANSLATORS: max 6 chars. */
    mvwprintw(ctx->win, 11, 55, gettext("Recv"));
    /* TRANSLATORS: max 6 chars. */
    mvwprintw(ctx->win, 11, 66, gettext("Send"));

    /*
        DRAW THE LINES
    */

    /* kernel and domainname */
    mvwvline(ctx->win, 1, 14, ACS_VLINE, 2);
    mvwvline(ctx->win, 1, 53, ACS_VLINE, 2);
    mvwvline(ctx->win, 1, 62, ACS_VLINE, 2);

    /* T-pieces on top */
    mvwaddch(ctx->win, 0, 14, ACS_TTEE);
    mvwaddch(ctx->win, 0, 53, ACS_TTEE);
    mvwaddch(ctx->win, 0, 62, ACS_TTEE);

    mvwhline(ctx->win, 3, 1, ACS_HLINE, 76);
    mvwaddch(ctx->win, 3, 0, ACS_LTEE);
    mvwaddch(ctx->win, 3, 77, ACS_RTEE);

    mvwaddch(ctx->win, 3, 14, ACS_PLUS);
    mvwaddch(ctx->win, 3, 20, ACS_TTEE);
    mvwaddch(ctx->win, 3, 26, ACS_TTEE);
    mvwaddch(ctx->win, 3, 32, ACS_TTEE);
    mvwaddch(ctx->win, 3, 44, ACS_TTEE);
    mvwaddch(ctx->win, 3, 52, ACS_TTEE);
    mvwaddch(ctx->win, 3, 53, ACS_BTEE);
    mvwaddch(ctx->win, 3, 60, ACS_TTEE);
    mvwaddch(ctx->win, 3, 62, ACS_BTEE);
    mvwaddch(ctx->win, 3, 68, ACS_TTEE);

    /* load fields */
    mvwvline(ctx->win, 4, 14, ACS_VLINE, 2);
    mvwvline(ctx->win, 4, 20, ACS_VLINE, 2);
    mvwvline(ctx->win, 4, 26, ACS_VLINE, 2);
    mvwvline(ctx->win, 4, 32, ACS_VLINE, 2);

    /* memory */
    mvwvline(ctx->win, 4, 44, ACS_VLINE, 2);
    mvwvline(ctx->win, 4, 52, ACS_VLINE, 2);
    mvwvline(ctx->win, 4, 60, ACS_VLINE, 2);
    mvwvline(ctx->win, 4, 68, ACS_VLINE, 2);

    mvwhline(ctx->win, 6, 1, ACS_HLINE, 76);
    mvwaddch(ctx->win, 6, 0, ACS_LTEE);
    mvwaddch(ctx->win, 6, 77, ACS_RTEE);

    mvwaddch(ctx->win, 6, 14, ACS_PLUS);

    mvwaddch(ctx->win, 6, 20, ACS_BTEE);
    mvwaddch(ctx->win, 6, 26, ACS_BTEE);
    mvwaddch(ctx->win, 6, 32, ACS_PLUS);
    mvwaddch(ctx->win, 6, 44, ACS_BTEE);
    mvwaddch(ctx->win, 6, 50, ACS_TTEE);
    mvwaddch(ctx->win, 6, 52, ACS_BTEE);

    mvwaddch(ctx->win, 6, 60, ACS_BTEE);
    mvwaddch(ctx->win, 6, 68, ACS_PLUS);

    /* uptime fields */
    mvwvline(ctx->win, 7, 14, ACS_VLINE, 2);
    mvwvline(ctx->win, 7, 32, ACS_VLINE, 2);
    mvwvline(ctx->win, 7, 50, ACS_VLINE, 2);
    mvwvline(ctx->win, 7, 68, ACS_VLINE, 2);

    /* connection fields */
    mvwhline(ctx->win, 9, 1, ACS_HLINE, 76);
    mvwaddch(ctx->win, 9, 0, ACS_LTEE);
    mvwaddch(ctx->win, 9, 77, ACS_RTEE);

    mvwvline(ctx->win, 10, 14, ACS_VLINE, 2);
    mvwvline(ctx->win, 10, 32, ACS_VLINE, 2);
    mvwvline(ctx->win, 10, 54, ACS_VLINE, 2);
    // mvwvline(ctx->win, 10, 68, ACS_VLINE, 2);

    mvwaddch(ctx->win, 9, 14, ACS_PLUS);
    mvwaddch(ctx->win, 9, 32, ACS_PLUS);
    mvwaddch(ctx->win, 9, 50, ACS_BTEE);
    mvwaddch(ctx->win, 9, 54, ACS_TTEE);
    mvwaddch(ctx->win, 9, 68, ACS_BTEE);

    /* interface fields */
    mvwhline(ctx->win, (int)ifac_start, 14, ACS_HLINE, 63);
    mvwaddch(ctx->win, (int)ifac_start, 77, ACS_RTEE);
    mvwhline(ctx->win, (int)(ifac_start + ifac_num + 1), 1, ACS_HLINE,
            76);
    if (!(maxy - 4 == height))
        mvwaddch(
                ctx->win, (int)(ifac_start + ifac_num + 1), 0, ACS_LTEE);
    if (!(maxy - 4 == height))
        mvwaddch(ctx->win, (int)(ifac_start + ifac_num + 1), 77,
                ACS_RTEE);

    mvwaddch(ctx->win, (int)ifac_start, 14, ACS_LTEE);
    // mvwaddch(ctx->win, ifac_start, 68, ACS_RTEE);

    mvwaddch(ctx->win, (int)(ifac_start + ifac_num + 1), 14, ACS_BTEE);
    // mvwaddch(ctx->win, ifac_start+ifac_num+1, 68, ACS_BTEE);

    mvwvline(ctx->win, (int)(ifac_start + 1), 14, ACS_VLINE,
            (int)ifac_num);

    mvwaddch(ctx->win, (int)ifac_start, 23, ACS_TTEE);
    mvwvline(ctx->win, (int)(ifac_start + 1), 23, ACS_VLINE,
            (int)ifac_num);
    mvwaddch(ctx->win, (int)(ifac_start + ifac_num + 1), 23, ACS_BTEE);

    mvwaddch(ctx->win, (int)ifac_start, 32, ACS_PLUS);
    mvwvline(ctx->win, (int)(ifac_start + 1), 32, ACS_VLINE,
            (int)ifac_num);
    mvwaddch(ctx->win, (int)(ifac_start + ifac_num + 1), 32, ACS_BTEE);

    mvwaddch(ctx->win, (int)ifac_start, 43, ACS_TTEE);
    mvwvline(ctx->win, (int)(ifac_start + 1), 43, ACS_VLINE,
            (int)ifac_num);
    mvwaddch(ctx->win, (int)(ifac_start + ifac_num + 1), 43, ACS_BTEE);

    mvwaddch(ctx->win, (int)ifac_start, 54, ACS_PLUS);
    mvwvline(ctx->win, (int)(ifac_start + 1), 54, ACS_VLINE,
            (int)ifac_num);
    mvwaddch(ctx->win, (int)(ifac_start + ifac_num + 1), 54, ACS_BTEE);

    mvwaddch(ctx->win, (int)ifac_start, 65, ACS_TTEE);
    mvwvline(ctx->win, (int)(ifac_start + 1), 65, ACS_VLINE,
            (int)ifac_num);
    mvwaddch(ctx->win, (int)(ifac_start + ifac_num + 1), 65, ACS_BTEE);

    // mvwvline(ctx->win, ifac_start+1, 68, ACS_VLINE, ifac_num);

    return (0);
}

static void status_section_cleanup_widgets(struct stat_section_ctx *ctx)
{
    if (ctx == NULL)
        return;
    if (ctx->form != NULL) {
        (void)unpost_form(ctx->form);
        (void)free_form(ctx->form);
        ctx->form = NULL;
    }
    if (ctx->fields != NULL) {
        for (size_t i = 0; i < ctx->n_fields; i++) {
            if (ctx->fields[i] != NULL)
                (void)free_field(ctx->fields[i]);
        }
        free(ctx->fields);
        ctx->fields = NULL;
    }
    if (ctx->sub != NULL) {
        (void)ui_delwin(ctx->sub);
        ctx->sub = NULL;
    }
    if (ctx->panel != NULL) {
        (void)del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->win != NULL) {
        (void)ui_delwin(ctx->win);
        ctx->win = NULL;
    }
    ctx->n_fields = 0;
}

static void status_section_cleanup(struct stat_section_ctx *ctx)
{
    if (ctx == NULL)
        return;
    status_section_cleanup_widgets(ctx);
    if (ctx->shadow_ready) {
        vrmr_list_cleanup(&ctx->shadow_list);
        ctx->shadow_ready = false;
    }
    if (ctx->error_swapped) {
        vrprint.error = ctx->saved_error;
        ctx->error_swapped = false;
    }
}

static void bytes_to_string(const uint64_t bytes, char *str, size_t size)
{
#define M 1048576ULL
#define B 1073741824ULL
#define T 1099511627776ULL
    if ((bytes / B) >= 1000ULL) {
        snprintf(str, size, "%7.2f T", (double)bytes / (double)T);
    } else if ((bytes / M) >= 1000) {
        snprintf(str, size, "%7.2f G", (double)bytes / (double)B);
    } else if ((bytes / M) < 1) {
        snprintf(str, size, "%7.2f K", (double)bytes / 1024.0);
    } else {
        snprintf(str, size, "%7.2f M", (double)bytes / (double)M);
    }
#undef T
#undef B
#undef M
}

/*  status_section

    This section shows information about the system.

    Returncodes:
        0: ok
        -1: error
*/
static int status_quiet_error(
        int errorlevel, const char *head, char *fmt, ...)
{
    va_list ap;
    char msg[512] = "";

    // coverity[uninit:FALSE] false positive: va_start initializes ap
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    vrmr_debug(LOW, "status: %s (%d): %s", head ? head : "", errorlevel, msg);
    return (0);
}

static int status_section_refresh(
        struct ui_view *view, struct stat_section_ctx *ctx)
{
    FIELD *cur = NULL;
    int y = 0;
    unsigned int cur_interface = 0;

    uint32_t conntrack_conn_total = 0, conntrack_conn_tcp = 0,
             conntrack_conn_udp = 0, conntrack_conn_other = 0;
    uint32_t mem_total = 0, mem_free = 0, mem_cached = 0, mem_bufferd = 0;

    char load_str[6] = "", mem_str[7] = "", interfacename[32] = "",
         upt_day[5] = "", upt_hour[3] = "", upt_minute[3] = "",
         upt_second[3] = "", conn_total[7] = "", conn_tcp[7] = "",
         conn_udp[7] = "", conn_other[7] = "", recv_host[11] = "",
         send_host[11] = "", recv_net[11] = "", send_net[11] = "",
         recv_speed[9] = "", send_speed[9] = "";

    uint64_t recv_bytes = 0, trans_bytes = 0, delta_bytes = 0;
    double speed_bytes = 0;
    float load_s = 0, load_m = 0, load_l = 0;

    struct shadow_ifac_ *shadow_ptr = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_list_node *shadow_node = NULL;

    double elapse = 0;
    double correction = 0;

    (void)view;
    ctx->slept_us = 0;

    vrmr_debug(LOW, "slept_us: %d, update_interval: %d.", ctx->slept_us,
            ctx->update_interval);

    vrmr_debug(HIGH, "slept_so_far: %d -> now print.", ctx->slept_us);

    /*  update the information */
    if (get_sys_load(&load_s, &load_m, &load_l) < 0) {
        vrmr_error(-1, VR_INTERR, "get_sys_load() failed");
        return (-1);
    }

    if (get_meminfo(&mem_total, &mem_free, &mem_cached, &mem_bufferd) < 0) {
        vrmr_error(-1, VR_INTERR, "get_meminfo() failed");
        return (-1);
    }

    if (get_system_uptime(upt_day, upt_hour, upt_minute, upt_second) < 0) {
        vrmr_error(-1, VR_INTERR, "get_system_uptime() failed");
        return (-1);
    }

    if (count_conntrack_conn(&conntrack_conn_total, &conntrack_conn_tcp,
                &conntrack_conn_udp, &conntrack_conn_other) < 0) {
        snprintf(conn_total, sizeof(conn_total), gettext("error"));
        snprintf(conn_tcp, sizeof(conn_tcp), gettext("error"));
        snprintf(conn_udp, sizeof(conn_udp), gettext("error"));
        snprintf(conn_other, sizeof(conn_other), gettext("error"));
    } else {
        conntrack_conn_total = MIN(conntrack_conn_total, 999999);
        conntrack_conn_tcp = MIN(conntrack_conn_tcp, 999999);
        conntrack_conn_udp = MIN(conntrack_conn_udp, 999999);
        conntrack_conn_other = MIN(conntrack_conn_other, 999999);

        snprintf(conn_total, sizeof(conn_total), "%6u", conntrack_conn_total);
        snprintf(conn_tcp, sizeof(conn_tcp), "%6u", conntrack_conn_tcp);
        snprintf(conn_udp, sizeof(conn_udp), "%6u", conntrack_conn_udp);
        snprintf(conn_other, sizeof(conn_other), "%6u", conntrack_conn_other);
    }

    /* loop trough the fields and update the information */
    for (size_t i = 0; i < ctx->n_fields; i++) {
        FIELD *cf = ctx->fields[i];

        if (strncmp(field_buffer(cf, 1), "ld_s", 4) == 0) {
            if (load_s > 2 && load_s < 5)
                set_field_fore(cf, vccnf.color_win_yellow | A_BOLD);
            else if (load_s >= 5)
                set_field_fore(cf, vccnf.color_win_red | A_BOLD);
            else
                set_field_fore(cf, vccnf.color_win);

            (void)snprintf(load_str, sizeof(load_str), "%2.2f", load_s);
            set_field_buffer_wrap(cf, 0, load_str);
        } else if (strncmp(field_buffer(cf, 1), "ld_m", 4) == 0) {
            if (load_m > 2 && load_m < 5)
                set_field_fore(cf, vccnf.color_win_yellow | A_BOLD);
            else if (load_m >= 5)
                set_field_fore(cf, vccnf.color_win_red | A_BOLD);
            else
                set_field_fore(cf, vccnf.color_win);

            (void)snprintf(load_str, sizeof(load_str), "%2.2f", load_m);
            set_field_buffer_wrap(cf, 0, load_str);
        } else if (strncmp(field_buffer(cf, 1), "ld_l", 4) == 0) {
            if (load_l > 2 && load_l < 5)
                set_field_fore(cf, vccnf.color_win_yellow | A_BOLD);
            else if (load_l >= 5)
                set_field_fore(cf, vccnf.color_win_red | A_BOLD);
            else
                set_field_fore(cf, vccnf.color_win);

            (void)snprintf(load_str, sizeof(load_str), "%2.2f", load_l);
            set_field_buffer_wrap(cf, 0, load_str);
        } else if (strncmp(field_buffer(cf, 1), "mem_t", 5) == 0) {
            uint32_t mem = (uint32_t)(mem_total / 1024);
            mem = MIN(mem, 999999UL);
            snprintf(mem_str, sizeof(mem_str), "%6u", mem);
            set_field_buffer_wrap(cf, 0, mem_str);
        } else if (strncmp(field_buffer(cf, 1), "mem_f", 5) == 0) {
            uint32_t mem = (uint32_t)(mem_free / 1024);
            mem = MIN(mem, 999999UL);
            snprintf(mem_str, sizeof(mem_str), "%6u", mem);
            set_field_buffer_wrap(cf, 0, mem_str);
        } else if (strncmp(field_buffer(cf, 1), "mem_c", 5) == 0) {
            uint32_t mem = (uint32_t)(mem_cached / 1024);
            mem = MIN(mem, 999999UL);
            snprintf(mem_str, sizeof(mem_str), "%6u", mem);
            set_field_buffer_wrap(cf, 0, mem_str);
        } else if (strncmp(field_buffer(cf, 1), "mem_b", 5) == 0) {
            uint32_t mem = (uint32_t)(mem_bufferd / 1024);
            mem = MIN(mem, 999999UL);
            snprintf(mem_str, sizeof(mem_str), "%6u", mem);
            set_field_buffer_wrap(cf, 0, mem_str);
        } else if (strncmp(field_buffer(cf, 1), "up_d", 4) == 0) {
            set_field_buffer_wrap(cf, 0, upt_day);
        } else if (strncmp(field_buffer(cf, 1), "uh", 2) == 0) {
            set_field_buffer_wrap(cf, 0, upt_hour);
        } else if (strncmp(field_buffer(cf, 1), "um", 2) == 0) {
            set_field_buffer_wrap(cf, 0, upt_minute);
        } else if (strncmp(field_buffer(cf, 1), "us", 2) == 0) {
            set_field_buffer_wrap(cf, 0, upt_second);
        } else if (strncmp(field_buffer(cf, 1), "con_m", 5) == 0) {
            set_field_buffer_wrap(cf, 0, ctx->conn_max);
        } else if (strncmp(field_buffer(cf, 1), "con_c", 5) == 0) {
            set_field_buffer_wrap(cf, 0, conn_total);
        } else if (strncmp(field_buffer(cf, 1), "con_t", 5) == 0) {
            set_field_buffer_wrap(cf, 0, conn_tcp);
        } else if (strncmp(field_buffer(cf, 1), "con_u", 5) == 0) {
            set_field_buffer_wrap(cf, 0, conn_udp);
        } else if (strncmp(field_buffer(cf, 1), "con_o", 5) == 0) {
            set_field_buffer_wrap(cf, 0, conn_other);
        }
    }

    /* print interfaces, starting at line 13 */
    for (cur_interface = 0, y = 13, d_node = ctx->interfaces->list.top,
        shadow_node = ctx->shadow_list.top;
            d_node && y < ctx->height - 1 && shadow_node;
            d_node = d_node->next, shadow_node = shadow_node->next) {
        uint64_t tmp;

        iface_ptr = d_node->data;
        vrmr_fatal_if_null(iface_ptr);
        shadow_ptr = shadow_node->data;
        vrmr_fatal_if_null(shadow_ptr);

        /* only show real interfaces */
        if (iface_ptr->device_virtual == TRUE) {
            continue;
        }
        /* get the counters for determining speed */
        vrmr_get_iface_stats(iface_ptr->device, &recv_bytes, NULL, &trans_bytes,
                NULL);

        /* get the real counters from iptables */
        vrmr_get_iface_stats_from_ipt(ctx->cnf, iface_ptr->device, "INPUT",
                &shadow_ptr->recv_host_packets, &shadow_ptr->recv_host, &tmp,
                &tmp);
        vrmr_get_iface_stats_from_ipt(ctx->cnf, iface_ptr->device, "OUTPUT",
                &tmp, &tmp, &shadow_ptr->send_host_packets,
                &shadow_ptr->send_host);
        vrmr_get_iface_stats_from_ipt(ctx->cnf, iface_ptr->device, "FORWARD",
                &shadow_ptr->recv_net_packets, &shadow_ptr->recv_net,
                &shadow_ptr->send_net_packets, &shadow_ptr->send_net);

        /* RECV host/firewall */
        bytes_to_string(shadow_ptr->recv_host, recv_host, sizeof(recv_host));
        bytes_to_string(shadow_ptr->send_host, send_host, sizeof(send_host));
        bytes_to_string(shadow_ptr->recv_net, recv_net, sizeof(recv_net));
        bytes_to_string(shadow_ptr->send_net, send_net, sizeof(send_net));

        /* store the number of bytes */
        shadow_ptr->cur_recv_bytes = recv_bytes;
        shadow_ptr->cur_send_bytes = trans_bytes;

        /* get the time we needed for our run */
        gettimeofday(&shadow_ptr->end_tv, 0);
        elapse = (double)shadow_ptr->end_tv.tv_sec +
                 (double)shadow_ptr->end_tv.tv_usec * 1e-6;
        elapse -= (double)shadow_ptr->begin_tv.tv_sec +
                  (double)shadow_ptr->begin_tv.tv_usec * 1e-6;
        gettimeofday(&shadow_ptr->begin_tv, 0);

        /* this the correction value */
        correction = elapse;

        /* this is the value to be corrected: a counter reset reads as zero
         * instead of underflowing into a huge delta */
        delta_bytes = shadow_ptr->cur_recv_bytes >=
                               shadow_ptr->prev_recv_bytes
                               ? shadow_ptr->cur_recv_bytes -
                                         shadow_ptr->prev_recv_bytes
                               : 0;
        /* now we correct it */
        speed_bytes = correction > 0 ? (double)delta_bytes / correction : 0;

        vrmr_debug(HIGH, "bytes: %.0f, corrections: %f", speed_bytes,
                correction);

        /* calculating the current connection speed */
        if (iface_ptr->up == TRUE) {
            if (shadow_ptr->calc == 1)
                snprintf(recv_speed, sizeof(recv_speed), "calc");
            else if (speed_bytes < 1024)
                snprintf(recv_speed, sizeof(recv_speed), "%5.0f b",
                        speed_bytes);
            else if (speed_bytes >= 1024 * 1024)
                snprintf(recv_speed, sizeof(recv_speed), "%5.1f mb",
                        speed_bytes / (1024 * 1024));
            else
                snprintf(recv_speed, sizeof(recv_speed), "%5.1f kb",
                        speed_bytes / 1024);
        } else {
            snprintf(recv_speed, sizeof(recv_speed), "%5s", "-");
        }

        /* this is the value to be corrected */
        delta_bytes = shadow_ptr->cur_send_bytes >=
                               shadow_ptr->prev_send_bytes
                               ? shadow_ptr->cur_send_bytes -
                                         shadow_ptr->prev_send_bytes
                               : 0;
        /* now we correct it */
        speed_bytes = correction > 0 ? (double)delta_bytes / correction : 0;

        if (iface_ptr->up == TRUE) {
            if (shadow_ptr->calc == 1)
                snprintf(send_speed, sizeof(send_speed), "calc");
            else if (speed_bytes < 1024)
                snprintf(send_speed, sizeof(send_speed), "%5.0f b",
                        speed_bytes);
            else if (speed_bytes >= 1024 * 1024)
                snprintf(send_speed, sizeof(send_speed), "%5.1f mb",
                        speed_bytes / (1024 * 1024));
            else
                snprintf(send_speed, sizeof(send_speed), "%5.1f kb",
                        speed_bytes / 1024);
        } else {
            snprintf(send_speed, sizeof(send_speed), "%5s", "-");
        }

        /* set the fields to the form */
        size_t i;
        for (i = cur_interface; i < ctx->n_fields; i++) {
            cur = ctx->fields[i];

            if (strncmp(field_buffer(cur, 1), "recv_s", 6) == 0)
                set_field_buffer_wrap(cur, 0, recv_speed);
            else if (strncmp(field_buffer(cur, 1), "send_s", 6) == 0)
                set_field_buffer_wrap(cur, 0, send_speed);

            else if (strncmp(field_buffer(cur, 1), "rcv_ti", 6) == 0)
                set_field_buffer_wrap(cur, 0, recv_host);
            else if (strncmp(field_buffer(cur, 1), "snd_to", 6) == 0)
                set_field_buffer_wrap(cur, 0, send_host);

            else if (strncmp(field_buffer(cur, 1), "rcv_tf", 6) == 0)
                set_field_buffer_wrap(cur, 0, recv_net);
            else if (strncmp(field_buffer(cur, 1), "snd_tf", 6) == 0) {
                set_field_buffer_wrap(cur, 0, send_net);
                break;
            }
        }
        cur_interface = i + 1;

        /* draw the interface name */
        snprintf(interfacename, sizeof(interfacename), "%s", iface_ptr->name);

        if (iface_ptr->up == TRUE)
            wattron(ctx->win, vccnf.color_win | A_BOLD);

        mvwprintw(ctx->win, y, 2, "%s", interfacename);

        if (iface_ptr->up == TRUE)
            wattroff(ctx->win, vccnf.color_win | A_BOLD);

        /* store the number of bytes */
        shadow_ptr->prev_recv_bytes = recv_bytes;
        shadow_ptr->prev_send_bytes = trans_bytes;

        y++;

        /*  after the first run we are no
            longer calculating. */
        if (shadow_ptr->calc > 0)
            shadow_ptr->calc--;
    }
    return (0);
}

static int status_section_enter(struct ui_view *view, struct ui_app *app)
{
    struct stat_section_ctx *ctx = view->ctx;
    struct shadow_ifac_ *shadow_ptr = NULL;
    struct utsname uts_name;
    uint32_t conntrack_conn_max = 0;

    (void)app;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("back");
    ctx->topbar.title = gettext("System Status");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 2;
    ctx->update_interval = 1000000;
    ctx->slept_us = 0;

    /* first create our shadow list */
    vrmr_list_setup(&ctx->shadow_list, free);
    ctx->shadow_ready = true;

    for (unsigned int i = 0; i < ctx->interfaces->list.len; i++) {
        shadow_ptr = malloc(sizeof(struct shadow_ifac_));
        if (shadow_ptr == NULL) {
            ctx->retval = -1;
            view->result = -1;
            view->done = true;
            return 0;
        }
        memset(shadow_ptr, 0, sizeof(*shadow_ptr));
        shadow_ptr->calc = 1;
        gettimeofday(&shadow_ptr->begin_tv, 0);

        /* append to the list */
        if (vrmr_list_append(&ctx->shadow_list, shadow_ptr) == NULL) {
            free(shadow_ptr);
            ctx->retval = -1;
            view->result = -1;
            view->done = true;
            return 0;
        }
    }

    /* get the hostname of the system, or set to error on failure */
    if (gethostname(ctx->hostname, sizeof(ctx->hostname)) < 0)
        (void)strlcpy(ctx->hostname, gettext("error"), sizeof(ctx->hostname));

    /* uname - get some system information */
    if (uname(&uts_name) < 0)
        vrmr_error(-1, VR_ERR, "uname() failed.");
    (void)snprintf(ctx->kernel, sizeof(ctx->kernel), "%s %s", uts_name.sysname,
            uts_name.release);

    /* get the maximum connections */
    if (get_conntrack_max(&conntrack_conn_max) < 0)
        (void)snprintf(ctx->conn_max, sizeof(ctx->conn_max), gettext("error"));
    else {
        conntrack_conn_max = MIN(conntrack_conn_max, 999999);
        (void)snprintf(ctx->conn_max, sizeof(ctx->conn_max), "%6u",
                conntrack_conn_max);
    }

    /* sampling failures are reflected in the displayed fallback values and
     * must not open modal error windows */
    ctx->saved_error = vrprint.error;
    vrprint.error = status_quiet_error;
    ctx->error_swapped = true;
    return 0;
}

static void status_section_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct stat_section_ctx *ctx = view->ctx;
    int maxy = getmaxy(stdscr);
    int height = maxy - 8;
    int width = 78, starty = 4, startx = 1;
    int max_ifaces = 0;
    unsigned int ifac_num = (unsigned int)ctx->interfaces->list.len;

    (void)app;
    (void)area;

    if (height - 13 < (int)ctx->interfaces->list.len)
        height = maxy - 4;
    if (height > 15 + (int)ctx->interfaces->list.len)
        height = 15 + (int)ctx->interfaces->list.len;
    (void)vrmr_gui_win_get_offset(
            -1, -1, height, width, starty, startx, &starty, &startx);

    max_ifaces = height - 14;
    if (max_ifaces < 0)
        max_ifaces = 0;
    if ((int)ifac_num > max_ifaces)
        ifac_num = (unsigned int)max_ifaces;

    if (ctx->have_geometry && ctx->maxy == maxy && ctx->height == height &&
            ctx->width == width && ctx->starty == starty &&
            ctx->startx == startx && ctx->ifac_num == ifac_num)
        return;

    status_section_cleanup_widgets(ctx);
    ctx->maxy = maxy;
    ctx->height = height;
    ctx->width = width;
    ctx->starty = starty;
    ctx->startx = startx;
    ctx->ifac_num = ifac_num;
    ctx->have_geometry = true;

    if (status_section_init(ctx, height, width, starty, startx, ifac_num) < 0) {
        ctx->retval = -1;
        view->result = -1;
        view->done = true;
        return;
    }
    keypad(ctx->win, TRUE);

    mvwprintw(ctx->win, 1, 15, "%s", ctx->hostname);
    mvwprintw(ctx->win, 2, 15, "%s", ctx->kernel);

    if (status_section_refresh(view, ctx) < 0) {
        ctx->retval = -1;
        view->result = -1;
        view->done = true;
        return;
    }
}

static int status_section_tick(struct ui_view *view, struct ui_app *app)
{
    struct stat_section_ctx *ctx = view->ctx;

    if (ctx->slept_us < ctx->update_interval)
        ctx->slept_us += 100000;
    if (ctx->slept_us >= ctx->update_interval) {
        ctx->slept_us = 0;
        if (status_section_refresh(view, ctx) < 0) {
            ctx->retval = -1;
            view->result = -1;
            view->done = true;
        }
        ui_app_mark_dirty(app);
    }
    return 0;
}

static int status_section_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct stat_section_ctx *ctx = view->ctx;

    (void)app;
    switch (ch) {
        /* quit */
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
            view->result = ctx->retval;
            view->done = true;
            break;

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:STATUS]:");
            break;
        default:
            break;
    }
    return 0;
}

static const struct ui_topbar *status_section_topbar(struct ui_view *view)
{
    struct stat_section_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static WINDOW *status_section_focus_win(struct ui_view *view)
{
    struct stat_section_ctx *ctx = view->ctx;

    return ctx->win;
}

static void status_section_destroy(struct ui_view *view)
{
    struct stat_section_ctx *ctx = view->ctx;

    status_section_cleanup(ctx);
}

static const struct ui_view_ops status_section_ops = {
    .name = "status-section",
    .enter = status_section_enter,
    .layout = status_section_layout,
    .key = status_section_key,
    .tick = status_section_tick,
    .topbar = status_section_topbar,
    .focus_win = status_section_focus_win,
    .destroy = status_section_destroy,
};

/*  status_section

    This section shows information about the system.

    Returncodes:
        0: ok
        -1: error
*/
int status_section(struct vrmr_config *cnf, struct vrmr_interfaces *interfaces)
{
    struct ui_app *app = ui_app_current();
    struct stat_section_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized)
        return (-1);
    memset(&ctx, 0, sizeof(ctx));
    ctx.cnf = cnf;
    ctx.interfaces = interfaces;
    view = ui_view_new(&status_section_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    status_section_cleanup(&ctx);
    return ctx.retval;
}

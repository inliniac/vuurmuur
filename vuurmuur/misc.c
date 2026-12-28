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

char version_string[128];
struct cmd_line cmdline;

struct vrmr_shm_table *shm_table = NULL;
int sem_id;

static volatile sig_atomic_t sigint_count = 0;
static volatile sig_atomic_t sighup_count = 0;
static volatile sig_atomic_t sigterm_count = 0;

static void handle_sigint(int sig ATTR_UNUSED)
{
    sigint_count = 1;
    vrmr_stop_requested = 1;
}

static void handle_sigterm(int sig ATTR_UNUSED)
{
    sigterm_count = 1;
    vrmr_stop_requested = 1;
}

static void handle_sighup(int sig ATTR_UNUSED)
{
    sighup_count = 1;
}

static void setup_signal_handler(int sig, void (*handler)(int))
{
    struct sigaction action;

    memset(&action, 0, sizeof(action));
    action.sa_handler = handler;
    sigemptyset(&(action.sa_mask));
    sigaddset(&(action.sa_mask), sig);
    action.sa_flags = 0;
    (void)sigaction(sig, &action, 0);
}

void vrmr_signal_setup(void)
{
    sigint_count = 0;
    sighup_count = 0;
    sigterm_count = 0;
    vrmr_stop_requested = 0;

    setup_signal_handler(SIGINT, handle_sigint);
    setup_signal_handler(SIGTERM, handle_sigterm);
    setup_signal_handler(SIGHUP, handle_sighup);
}

int vrmr_shutdown_requested(void)
{
    return (sigint_count || sigterm_count) ? 1 : 0;
}

/* Consume a pending SIGHUP without losing one delivered during the check. */
int vrmr_sighup_take(void)
{
    sigset_t block, old;
    int pending;

    sigemptyset(&block);
    sigaddset(&block, SIGHUP);
    if (sigprocmask(SIG_BLOCK, &block, &old) != 0) {
        pending = (sighup_count != 0);
        sighup_count = 0;
        return pending;
    }

    pending = (sighup_count != 0);
    sighup_count = 0;
    (void)sigprocmask(SIG_SETMASK, &old, NULL);

    return pending;
}

void send_hup_to_vuurmuurlog(void)
{
    int i = 0;
    pid_t vuurmuur_pid;
    int result = 0;

    /* get the pid (the i is bogus) */
    vuurmuur_pid = get_vuurmuur_pid("/var/run/vuurmuur_log.pid", &i);
    if (vuurmuur_pid > 0) {
        /* send a signal to vuurmuur_log */
        result = kill(vuurmuur_pid, SIGHUP);
        if (result < 0) {
            vrmr_warning("Warning",
                    "sending SIGHUP to Vuurmuur_log failed (PID: %ld): %s.",
                    (long)vuurmuur_pid, strerror(errno));
        }
    } else {
        vrmr_warning("Warning",
                "sending SIGHUP to Vuurmuur_log failed: could not get pid.");
    }

    return;
}

int startup_load_blocklist(struct vrmr_ctx *vctx)
{
    if (vrmr_blocklist_init_list(vctx, &vctx->conf, &vctx->zones,
                &vctx->blocklist, /*load_ips*/ TRUE,
                /*no_refcnt*/ FALSE) < 0) {
        vrmr_error(-1, "Error",
                "initializing the blocklist failed, refusing to start with a "
                "partial blocklist.");
        vrmr_list_cleanup(&vctx->blocklist.list);
        return (-1);
    }

    return (0);
}

void cmdline_override_configfile(struct vrmr_config *conf)
{
    if (cmdline.configfile_set == TRUE) {
        strlcpy(conf->configfile, cmdline.configfile, sizeof(conf->configfile));
        vrmr_debug(NONE, "overriding configfile from commandline to %s.",
                conf->configfile);
    }
}

void cmdline_override_config(struct vrmr_config *conf)
{
    if (cmdline.vrmr_check_iptcaps_set == TRUE) {
        conf->vrmr_check_iptcaps = cmdline.vrmr_check_iptcaps;
        vrmr_debug(NONE,
                "overriding vrmr_check_iptcaps from commandline to %s.",
                conf->vrmr_check_iptcaps ? "TRUE" : "FALSE");
    }

    if (cmdline.verbose_out_set == TRUE) {
        conf->verbose_out = cmdline.verbose_out;
        vrmr_debug(NONE, "overriding verbose_out from commandline to %s.",
                conf->verbose_out ? "TRUE" : "FALSE");
    }

    cmdline_override_configfile(conf);
}

int sysctl_exec(struct vrmr_config *cnf, char *key, char *value, int bash_out)
{
    if (bash_out) {
        fprintf(stdout, "%s -w %s=%s\n", cnf->sysctl_location, key, value);
        return 0;
    }

    char line[1024];
    snprintf(line, sizeof(line), "%s=%s", key, value);

    const char *args[] = {cnf->sysctl_location, "-w", line, NULL};
    int result =
            libvuurmuur_exec_command(cnf, cnf->sysctl_location, args, NULL);
    if (result != 0) {
        // vrmr_error(result, "Error", "sysctl %s=%s failed", key, value);
        return -1;
    }
    return 0;
}

int logprint_error_bash(int errorlevel, const char *head, char *fmt, ...)
{
    va_list ap;
    char long_str[VRMR_MAX_LOGRULE_SIZE] = "",
         prnt_str[VRMR_MAX_LOGRULE_SIZE] = "";

    // coverity[uninit:FALSE] false positive: va_start initializes ap
    va_start(ap, fmt);
    vsnprintf(long_str, sizeof(long_str), fmt, ap);
    va_end(ap);

    if (snprintf(prnt_str, sizeof(prnt_str), "%s (%d): %s", head, errorlevel,
                long_str) >= (int)sizeof(prnt_str)) {
        return (-1);
    }

    /* print in the error log */
    vrmr_logprint(vrprint.errorlog, prnt_str);
    /* and in the info log */
    vrmr_logprint(vrprint.infolog, prnt_str);
    /* finally the bash out */
    fprintf(stdout, "# %s\n", prnt_str);
    return (0);
}

int logprint_warning_bash(const char *head, char *fmt, ...)
{
    va_list ap;
    char long_str[VRMR_MAX_LOGRULE_SIZE] = "",
         prnt_str[VRMR_MAX_LOGRULE_SIZE] = "";

    // coverity[uninit:FALSE] false positive: va_start initializes ap
    va_start(ap, fmt);
    vsnprintf(long_str, sizeof(long_str), fmt, ap);
    va_end(ap);

    if (snprintf(prnt_str, sizeof(prnt_str), "%s: %s", head, long_str) >=
            (int)sizeof(prnt_str)) {
        return (-1);
    }

    /* now print in the warning log */
    vrmr_logprint(vrprint.infolog, prnt_str);
    /* finally the bash out */
    fprintf(stdout, "# %s\n", prnt_str);
    return (0);
}

int logprint_info_bash(const char *head, char *fmt, ...)
{
    va_list ap;
    char long_str[VRMR_MAX_LOGRULE_SIZE] = "",
         prnt_str[VRMR_MAX_LOGRULE_SIZE] = "";

    // coverity[uninit:FALSE] false positive: va_start initializes ap
    va_start(ap, fmt);
    vsnprintf(long_str, sizeof(long_str), fmt, ap);
    va_end(ap);

    if (snprintf(prnt_str, sizeof(prnt_str), "%s: %s", head, long_str) >=
            (int)sizeof(prnt_str)) {
        return (-1);
    }

    vrmr_logprint(vrprint.infolog, prnt_str);
    /* finally the bash out */
    fprintf(stdout, "# %s\n", prnt_str);
    return (0);
}

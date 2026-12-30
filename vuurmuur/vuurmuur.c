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

#include "main.h"

/* the engine owns version_string, cmdline, shm_table and sem_id; they are
 * declared in main.h and defined in misc.c so tests can link the engine */

static void print_help(void);

static void exit_if_shutdown_requested(void)
{
    if (vrmr_stop_requested)
        exit(EXIT_SUCCESS);
}

/* release the IPC resources created so far when the daemon fails to start */
static void cleanup_ipc_resources(int shm_id, const char *shmp, int sem)
{
    union semun arg;

    memset(&arg, 0, sizeof(arg));
    if (sem >= 0)
        (void)semctl(sem, 0, IPC_RMID, arg);
    if (shmp != NULL && shmp != (char *)(-1))
        (void)shmdt(shmp);
    if (shm_id >= 0)
        (void)shmctl(shm_id, IPC_RMID, NULL);
}

/** \brief UP all interfaces in bash mode */
static void bash_enable_interfaces(struct vrmr_interfaces *ifaces)
{
    struct vrmr_list_node *node;
    struct vrmr_interface *iface_ptr = NULL;

    for (node = ifaces->list.top; node != NULL; node = node->next) {
        iface_ptr = (struct vrmr_interface *)node->data;
        if (iface_ptr->up == FALSE)
            iface_ptr->up = TRUE;
    }
}

static void diag_line(int bash, const char *fmt, ...) ATTR_FMT_PRINTF(2, 3);
static void diag_line(int bash, const char *fmt, ...)
{
    char msg[4096] = "";
    va_list ap;

    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    if (bash)
        fprintf(stdout, "# %s\n", msg);
    else
        fprintf(stdout, "%s\n", msg);
    fflush(stdout);
}

/* Detect -b/--bash before getopt so the script header can precede even the
 * warnings vrmr_init() prints while reading the compiled-in defaults. */
static int argv_has_bash(int argc, char **argv)
{
    int i;

    for (i = 1; i < argc; i++) {
        const char *arg = argv[i];
        const char *p;

        if (strcmp(arg, "--") == 0)
            break;
        if (arg[0] != '-' || arg[1] == '\0')
            continue;
        if (arg[1] == '-') {
            const char *name = arg + 2;

            if (strcmp(name, "bash") == 0)
                return 1;
            if ((strcmp(name, "debug") == 0 ||
                        strcmp(name, "configfile") == 0) &&
                    strchr(name, '=') == NULL && i + 1 < argc)
                i++;
            continue;
        }
        for (p = arg + 1; *p != '\0'; p++) {
            if (*p == 'b')
                return 1;
            if (*p == 'c' || *p == 'd' || *p == 'L') {
                if (p[1] == '\0' && i + 1 < argc)
                    i++;
                break;
            }
        }
    }
    return 0;
}

int main(int argc, char *argv[])
{
    struct vrmr_ctx vctx;
    int bash_output = 0;

    pid_t pid;
    char reload_shm = FALSE, reload_dyn = FALSE;
    unsigned int reload_shm_epoch = 0;

    /* clear vuurmur/all the iptables rules? */
    char clear_vuurmuur_rules = FALSE;
    char clear_all_rules = FALSE;

    int retval = 0, optch, result = 0, debug_level = 0;

    struct vrmr_traffic *traffic = NULL;
    time_t last_traffic_flush = 0;
    char traffic_warned = FALSE;

    unsigned int dynamic_wait_time =
            0;                  /* for checking the dynamic ipaddresses */
    unsigned int wait_time = 0; /* time in seconds we have waited for an
                                   VRMR_RR_RESULT_ACK when using SHM-IPC */
    static char optstring[] = "hd:bVlvnc:L:CFDtkfKX";
    struct option prog_opts[] = {
            {"help", no_argument, NULL, 'h'},
            {"debug", required_argument, NULL, 'd'},
            {"bash", no_argument, NULL, 'b'},
            {"version", no_argument, NULL, 'V'},
            {"verbose", no_argument, NULL, 'v'},
            {"foreground", no_argument, NULL, 'n'},
            {"configfile", required_argument, NULL, 'c'},
            {"clear-vuurmuur", no_argument, NULL, 'C'},
            {"killme", no_argument, NULL, 'K'},
            {"clear-all", no_argument, NULL, 'F'},
            {"daemon", no_argument, NULL, 'D'},
            {"no-check", no_argument, NULL, 't'},
            {"keep", no_argument, NULL, 'k'},
            {"force-start", no_argument, NULL, 'f'},
            {0, 0, 0, 0},
    };
    int option_index = 0;
    int shm_id;
    char *shmp;
    union semun semarg;
    ushort seminit[] = {1, 0};

    snprintf(version_string, sizeof(version_string),
            "%s (using libvuurmuur %s)", VUURMUUR_VERSION,
            libvuurmuur_get_version());

    bash_output = argv_has_bash(argc, argv);
    if (bash_output) {
        vrmr_set_stdout_bash(1);
        fprintf(stdout, "#!/bin/sh\n");
        fprintf(stdout, "# Firewall generated by Vuurmuur %s, %s\n",
                VUURMUUR_COPYRIGHT, version_string);
    }

    vrmr_init(&vctx, "vuurmuur");
    if (bash_output)
        vctx.conf.bash_out = TRUE;

    /* registering signals we use */
    vrmr_signal_setup();

    shm_table = NULL;
    sem_id = -1;
    memset(&cmdline, 0, sizeof(cmdline));

    /*  close the STDERR_FILENO because it gives us annoying "Broken
        Pipe" errors on some systems with bash3. */
    // close(STDERR_FILENO);

    /* Process commandline options */
    while ((optch = getopt_long(
                    argc, argv, optstring, prog_opts, &option_index)) != -1) {
        switch (optch) {
            case 'c':

                /* config file */
                if (cmdline.verbose_out == TRUE)
                    diag_line(vctx.conf.bash_out,
                            "Using this configfile: %s", optarg);

                if (strlcpy(cmdline.configfile, optarg,
                            sizeof(cmdline.configfile)) >=
                        sizeof(cmdline.configfile)) {
                    fprintf(stderr,
                            "Error: configfile (-c): argument too long (max: "
                            "%d).\n",
                            (int)sizeof(cmdline.configfile) - 1);
                    exit(EXIT_FAILURE);
                }

                cmdline.configfile_set = TRUE;
                break;

            case 'K':
                vrmr_debug(NONE, "%s asked to stop", SVCNAME);
                if (vrmr_check_pidfile(PIDFILE, &pid) == -1) {
                    if (pid > 1) {
                        diag_line(vctx.conf.bash_out,
                                "%s is running. Killing process %ld because "
                                "of -K",
                                SVCNAME, (long)pid);
                        kill(pid, 15);
                    }
                    exit(EXIT_SUCCESS);
                }
                fprintf(stderr, "Error: %s is not running.\n", SVCNAME);
                exit(EXIT_FAILURE);

            case 'd':

                /* debugging */
                diag_line(vctx.conf.bash_out,
                        "vuurmuur: debugging enabled.");

                /* convert the debug string and check the result */
                debug_level = atoi(optarg);
                if (debug_level < 0 || debug_level > HIGH) {
                    diag_line(vctx.conf.bash_out,
                            "Error: illegal debug level: %d (max: %d).",
                            debug_level, HIGH);
                    exit(EXIT_FAILURE);
                }
                vrmr_debug_level = debug_level;

                diag_line(vctx.conf.bash_out, "vuurmuur: debug level: %d",
                        debug_level);
                break;

            case 'b':

                /* bash output: the header was already emitted by the early
                 * pre-scan so it precedes every diagnostic */
                vctx.conf.bash_out = TRUE;
                vrmr_set_stdout_bash(1);

                cmdline.vrmr_check_iptcaps_set = TRUE;
                cmdline.vrmr_check_iptcaps = FALSE;
                break;

            case 't':

                /* no testing of capabilities */
                cmdline.vrmr_check_iptcaps_set = TRUE;
                cmdline.vrmr_check_iptcaps = FALSE;
                break;

            case 'h':

                print_help();
                break;

            case 'V':

                /* print version */
                fprintf(stdout, "Vuurmuur %s\n", version_string);
                fprintf(stdout, "%s\n", VUURMUUR_COPYRIGHT);

                exit(EXIT_SUCCESS);

            case 'l':
            case 'D':

                /* looping, daemon mode */
                cmdline.loop = TRUE;
                break;

            case 'v':

                /* verbose */
                diag_line(vctx.conf.bash_out, "verbose output");
                cmdline.verbose_out_set = TRUE;
                cmdline.verbose_out = TRUE;
                break;

            case 'n':

                /* dont daemonize */
                cmdline.nodaemon = TRUE;
                break;

            case 'C':

                /* clear vuurmuur rules */
                diag_line(vctx.conf.bash_out,
                        "Clearing vuurmuur rules...");
                clear_vuurmuur_rules = TRUE;
                break;

            case 'F':

                /* clear all rules */
                diag_line(vctx.conf.bash_out, "Clearing all rules...");
                clear_all_rules = TRUE;
                break;

            case 'k':

                /* keep rules file */
                diag_line(vctx.conf.bash_out, "Keeping rulesfiles...");
                cmdline.keep_file = TRUE;
                break;

            case 'f':

                /* start even if we have no rule (thus locking the
                 * box completely */
                cmdline.force_start = TRUE;
                break;

            default:
                // fprintf(stdout, "Error: unknown option '-%c'. See -h for
                // valid options.\n", optch);
                break;
        }
    }

    // TODO: do an options sanity check (eg. bash and loop dont play together)
    exit_if_shutdown_requested();

    /* check if were already running, but not if we want bash output */
    if (vctx.conf.bash_out == FALSE) {
        if (vrmr_check_pidfile(PIDFILE, &pid) == -1)
            exit(EXIT_FAILURE);
    }

    /*  exit if the user is not root. */
    if (vctx.user_data.user > 0 || vctx.user_data.group > 0) {
        diag_line(vctx.conf.bash_out, "Error: you are not root! Exitting.");
        exit(EXIT_FAILURE);
    }

    /* apply -c before the first config load, otherwise the initial settings
       come from the compiled-in default and only change on the first reload */
    cmdline_override_configfile(&vctx.conf);

    /* init the config */
    vrmr_debug(MEDIUM, "initializing config... calling vrmr_init_config()");

    result = vrmr_init_config(&vctx.conf);
    if (result >= VRMR_CNF_OK) {
        vrmr_debug(MEDIUM, "initializing config complete and succesful.");
    } else {
        diag_line(vctx.conf.bash_out, "Initializing config failed.");
        exit(EXIT_FAILURE);
    }

    /* now we know the logfile locations, so init the log functions */
    if (vctx.conf.bash_out) {
        vrprint.error = logprint_error_bash;
        vrprint.warning = logprint_warning_bash;
        vrprint.info = logprint_info_bash;
    } else if (cmdline.verbose_out) {
        vrprint.error = vrmr_logstdoutprint_error;
        vrprint.warning = vrmr_logstdoutprint_warning;
        vrprint.info = vrmr_logstdoutprint_info;
    } else {
        vrprint.error = vrmr_logprint_error;
        vrprint.warning = vrmr_logprint_warning;
        vrprint.info = vrmr_logprint_info;
    }
    vrprint.debug = vrmr_logprint_debug;
    vrprint.audit = vrmr_logprint_audit;

    /* commandline vars overriding the config */
    cmdline_override_config(&vctx.conf);

    /* dont check in bash mode */
    if (vctx.conf.bash_out == FALSE) {
        /* check the iptables command */
        if (!vrmr_check_iptables_command(&vctx.conf,
                    vctx.conf.iptables_location, VRMR_IPTCHK_VERBOSE)) {
            exit(EXIT_FAILURE);
        }
#ifdef IPV6_ENABLED
        if (!vrmr_check_ip6tables_command(&vctx.conf,
                    vctx.conf.ip6tables_location, VRMR_IPTCHK_VERBOSE)) {
            exit(EXIT_FAILURE);
        }
#endif
        if (!vrmr_check_iptablesrestore_command(&vctx.conf,
                    vctx.conf.iptablesrestore_location, VRMR_IPTCHK_VERBOSE)) {
            exit(EXIT_FAILURE);
        }
#ifdef IPV6_ENABLED
        if (!vrmr_check_ip6tablesrestore_command(&vctx.conf,
                    vctx.conf.ip6tablesrestore_location, VRMR_IPTCHK_VERBOSE)) {
            exit(EXIT_FAILURE);
        }
#endif
    }

    /* after the config we can remove the rules if we need to */
    if (clear_vuurmuur_rules == TRUE) {
        if (clear_vuurmuur_iptables_rules(&vctx.conf) < 0) {
            diag_line(vctx.conf.bash_out,
                    "Error: clearing vuumuur iptables rules failed.");
            exit(EXIT_FAILURE);
        }

        exit(EXIT_SUCCESS);
    }

    if (clear_all_rules == TRUE) {
        if (clear_all_iptables_rules(&vctx.conf) < 0) {
            diag_line(vctx.conf.bash_out,
                    "Error: clearing all iptables rules failed.");
            exit(EXIT_FAILURE);
        }

        exit(EXIT_SUCCESS);
    }

    /* check capabilities */
    if (vctx.conf.vrmr_check_iptcaps == TRUE) {
        if (vrmr_check_iptcaps(
                    &vctx.conf, &vctx.iptcaps, vctx.conf.load_modules) < 0) {
            diag_line(vctx.conf.bash_out,
                    "Error: checking for iptables-capabilities failed. "
                    "Please see error.log.");
            exit(EXIT_FAILURE);
        }
#ifdef IPV6_ENABLED
        if (vrmr_check_ip6tcaps(
                    &vctx.conf, &vctx.iptcaps, vctx.conf.load_modules) < 0) {
            if (vctx.conf.check_ipv6 == TRUE) {
                diag_line(vctx.conf.bash_out,
                        "Error: checking for ip6tables-capabilities "
                        "failed. Please see error.log.");
                exit(EXIT_FAILURE);
            }
        }
#endif
    } else {
        /* when not using the iptcap clear it just to be sure (and to please
         * splint) */
        memset(&vctx.iptcaps, 0, sizeof(struct vrmr_iptcaps));
    }
    exit_if_shutdown_requested();

    /* load the backends */
    result = vrmr_backends_load(&vctx.conf, &vctx);
    if (result < 0) {
        diag_line(vctx.conf.bash_out, "Error: loading backends failed");
        exit(EXIT_FAILURE);
    }

    vrmr_info("Info", "Vuurmuur %s", version_string);
    vrmr_info("Info", "%s", VUURMUUR_COPYRIGHT);
    vrmr_audit("Vuurmuur %s started by user %s.", version_string,
            vctx.user_data.realusername);

    /* load the services into memory */
    result = vrmr_services_load(&vctx, &vctx.services, &vctx.reg);
    if (result == -1)
        exit(EXIT_FAILURE);

    /* load the interfaces into memory */
    result = vrmr_interfaces_load(&vctx, &vctx.interfaces);
    if (result == -1)
        exit(EXIT_FAILURE);
    if (vctx.conf.bash_out) {
        bash_enable_interfaces(&vctx.interfaces);
    }

    /* load the zonedata into memory */
    result = vrmr_zones_load(&vctx, &vctx.zones, &vctx.interfaces, &vctx.reg);
    if (result == -1)
        exit(EXIT_FAILURE);

    /* load the blockfile if any; a failed/partial load is fatal like a failed
       rules load, so the daemon never starts with silently unblocked hosts */
    if (startup_load_blocklist(&vctx) < 0)
        exit(EXIT_FAILURE);

    /* load the rulesfile into memory */
    vrmr_info("Info", "Loading rulesfile...");
    result = vrmr_rules_init_list(&vctx, &vctx.conf, &vctx.rules, &vctx.reg);
    if (result == 0) {
        vrmr_info("Info", "Loading rulesfile succesfull.");
    } else {
        vrmr_error(-1, "Error", "initializing the rules failed.");
        exit(EXIT_FAILURE);
    }

    /* Check if we have rules. If not we won't start unless we are forced to. */
    if (vctx.rules.list.len == 0 && cmdline.force_start == FALSE) {
        vrmr_error(-1, "Error",
                "no rules defined, Vuurmuur will not start "
                "to prevent you from locking yourself out. Override by "
                "supplying "
                "--force-start on the commandline.");
        exit(EXIT_FAILURE);
    }

    exit_if_shutdown_requested();

    /* analyzing the rules */
    if (analyze_all_rules(&vctx, &vctx.rules) != 0) {
        vrmr_error(-1, "Error", "analizing the rules failed.");
        exit(EXIT_FAILURE);
    }

    if (vrmr_debug_level >= LOW)
        vrmr_rules_print_list(&vctx.rules);

    /* now create the rules */
    if (vctx.conf.bash_out == TRUE) {
        /* call with create_prerules == 1 */
        if (create_all_rules(&vctx, 1) != 0) {
            vrmr_error(-1, "Error", "creating rules failed.");
            exit(EXIT_FAILURE);
        }
    } else {
        if (vctx.rules.helpers.len > 0) {
            struct vrmr_list_node *n = NULL;
            for (n = vctx.rules.helpers.top; n; n = n->next) {
                const char *helper = n->data;
                vrmr_info("Info", "helper %s", helper);
            }
        }

        if (load_ruleset(&vctx) < 0) {
            if (vrmr_shutdown_requested())
                exit(EXIT_SUCCESS);
            vrmr_error(-1, "Error", "creating rules failed.");
            exit(EXIT_FAILURE);
        }
    }
    exit_if_shutdown_requested();

    // ** analyzing and creating rules done ** //

    /* enter the infinite loop... */
    if (cmdline.loop == TRUE) {
        /* if we going to enter the loop, make sure we dont are in bash-mode */
        if (vctx.conf.bash_out == FALSE) {
            /* leave console */
            if (cmdline.nodaemon == FALSE) {
                if (daemon(1, 1) < 0) {
                    vrmr_error(-1, "Error", "failed to daemonize: %s.",
                            strerror(errno));
                    exit(EXIT_FAILURE);
                } else
                    vrmr_info("Info",
                            "Entered daemon mode: obtained a new PID (%d).",
                            getpid());
            }

            shm_id = shmget(IPC_PRIVATE, sizeof(*shm_table), 0600);
            if (shm_id < 0) {
                vrmr_error(-1, "Error", "unable to create shared memory: %s.",
                        strerror(errno));
                exit(EXIT_FAILURE);
            }
            vrmr_info("Info", "Creating shared memory successfull: shm_id: %d.",
                    shm_id);

            /* now attach to the shared mem */
            if (shm_id >= 0) {
                shmp = shmat(shm_id, 0, 0);
                if (shmp == (char *)(-1)) {
                    vrmr_error(-1, "Error",
                            "unable to attach to shared memory: %s.",
                            strerror(errno));
                    cleanup_ipc_resources(shm_id, shmp, -1);
                    exit(EXIT_FAILURE);
                } else {
                    shm_table = (struct vrmr_shm_table *)shmp;
                    vrmr_info(
                            "Info", "Attaching to shared memory successfull.");
                }

                /* if all went well we create a semaphore */
                if (shm_table != NULL) {
                    sem_id = semget(IPC_PRIVATE, 2, 0600);
                    if (sem_id == -1) {
                        vrmr_error(-1, "Error",
                                "Unable to create semaphore: %s.",
                                strerror(errno));
                        cleanup_ipc_resources(shm_id, shmp, -1);
                        exit(EXIT_FAILURE);
                    } else {
                        vrmr_info("Info", "Creating a semaphore success: %d",
                                sem_id);
                    }

                    semarg.array = seminit;
                    if (semctl(sem_id, 0, SETALL, semarg) == -1) {
                        vrmr_error(-1, "Error",
                                "Unable to initialize semaphore: %s.",
                                strerror(errno));
                        cleanup_ipc_resources(shm_id, shmp, sem_id);
                        exit(EXIT_FAILURE);
                    } else {
                        vrmr_info("Info",
                                "Initializeing the semaphore successfull.");
                    }

                    /* now initialize the shared mem */
                    if (vrmr_lock(sem_id)) {
                        shm_table->sem_id = sem_id;
                        shm_table->backend_changed = 0;
                        shm_table->reload_result = VRMR_RR_READY;
                        shm_table->reload_progress = 0;
                        shm_table->reload_request_epoch = 0;
                        shm_table->reload_result_epoch = 0;

                        vrmr_unlock(sem_id);
                    }
                }
            }

            /* create a pidfile */
            result = vrmr_create_pidfile(PIDFILE, shm_id);
            if (result < 0) {
                vrmr_error(-1, "Error", "Unable to create pidfile.");
                /* TODO: is this really that serious? */
                cleanup_ipc_resources(shm_id, shmp, sem_id);
                exit(EXIT_FAILURE);
            }

            traffic = vrmr_traffic_new(&vctx.conf);
            if (traffic == NULL)
                vrmr_warning("Warning",
                        "unable to initialize traffic statistics");

            vrmr_info("Info", "Entering the loop... (interval %d seconds)",
                    LOOP_INT);

            while (retval == 0 && !vrmr_shutdown_requested()) {
                if (traffic != NULL) {
                    time_t now = time(NULL);
                    int flush_due = FALSE;
                    int traffic_ok = TRUE;

                    if (now == (time_t)-1) {
                        traffic_ok = FALSE;
                    } else {
                        if (vrmr_traffic_sample(traffic, now) < 0)
                            traffic_ok = FALSE;
                        if (last_traffic_flush == 0 ||
                                now < last_traffic_flush ||
                                now - last_traffic_flush >=
                                        TRAFFIC_FLUSH_INTERVAL) {
                            flush_due = TRUE;
                            if (vrmr_traffic_flush(traffic) < 0)
                                traffic_ok = FALSE;
                            last_traffic_flush = now;
                        }
                    }

                    if (!traffic_ok) {
                        if (!traffic_warned)
                            vrmr_warning("Warning",
                                    "collecting or storing traffic statistics "
                                    "failed");
                        traffic_warned = TRUE;
                    } else if (flush_due) {
                        traffic_warned = FALSE;
                    }
                }

                if (vrmr_lock(sem_id)) {
                    if (shm_table->configtool.connected == 1) {
                        vrmr_info("Info", "Configtool connected: %s.",
                                shm_table->configtool.name);
                        shm_table->configtool.connected = 2;
                    } else if (shm_table->configtool.connected == 3) {
                        vrmr_info("Info", "Configtool disconnected: %s.",
                                shm_table->configtool.name);
                        shm_table->configtool.connected = 0;
                    }

                    if (shm_table->backend_changed == TRUE) {
                        vrmr_audit(
                                "IPC-SHM: backend changed: reload (user: %s).",
                                shm_table->configtool.username);
                        reload_shm = TRUE;
                        reload_shm_epoch = shm_table->reload_request_epoch;
                        shm_table->backend_changed = FALSE;
                        shm_table->reload_result = VRMR_RR_READY;
                        shm_table->reload_result_epoch = reload_shm_epoch;

                        /* start at 0% */
                        shm_table->reload_progress = 0;
                    }

                    vrmr_unlock(sem_id);
                }

                /*  if we have one or more dynamic interfaces
                    we check if there we're changes.
                */
                if (vctx.conf.dynamic_changes_check == TRUE &&
                        vctx.interfaces.dynamic_interfaces == TRUE) {
                    dynamic_wait_time++;

                    if (dynamic_wait_time >=
                            vctx.conf.dynamic_changes_interval) {
                        vrmr_debug(LOW, "check the dynamic ipaddresses.");

                        if (check_for_changed_dynamic_ips(&vctx.interfaces)) {
                            reload_dyn = TRUE;
                        }

                        dynamic_wait_time = 0;
                    }
                }

                /*  well, we either recieved a SIGHUP or we want to reload
                   trough an IPC command, or we have an interface with a changed
                   ip.
                */
                if (vrmr_sighup_take() || reload_shm == TRUE ||
                        reload_dyn == TRUE) {
                    /* apply changes */
                    result = apply_changes(&vctx, &vctx.reg);
                    if (result < 0) {
                        vrmr_error(-1, "Error", "applying changes failed.");
                    }

                    /* if we are reloading because of an IPC command, we need to
                     * communicate with the caller */
                    if (reload_shm == TRUE) {
                        if (vrmr_lock(sem_id)) {
                            /* finished so 100% */
                            shm_table->reload_progress = 100;

                            /* tell the caller about the reload result */
                            if (result < 0) {
                                shm_table->reload_result = VRMR_RR_ERROR;
                            } else {
                                shm_table->reload_result = VRMR_RR_SUCCES;
                            }
                            shm_table->reload_result_epoch = reload_shm_epoch;
                            vrmr_unlock(sem_id);
                        }

                        vrmr_info("Info", "Waiting for an VRMR_RR_RESULT_ACK");

                        result = 0;
                        wait_time = 0;

                        /* now wait max 30 seconds for an ACK from the caller;
                         * stop waiting when shutdown is requested */
                        while (result == 0 && wait_time < 30 &&
                                !vrmr_shutdown_requested()) {
                            if (vrmr_lock(sem_id)) {
                                /* ah, we got one for this request */
                                if (shm_table->reload_result ==
                                                VRMR_RR_RESULT_ACK &&
                                        shm_table->reload_result_epoch ==
                                                reload_shm_epoch) {
                                    shm_table->reload_result = VRMR_RR_READY;
                                    shm_table->reload_progress = 0;
                                    shm_table->reload_result_epoch = 0;
                                    result = 1;

                                    vrmr_info("Info",
                                            "We got an VRMR_RR_RESULT_ACK!");
                                }
                                vrmr_unlock(sem_id);
                            }

                            wait_time++;
                            if (!vrmr_shutdown_requested())
                                sleep(1);
                        }

                        /* damn, we didn't get one */
                        if (result == 0 && !vrmr_shutdown_requested()) {
                            vrmr_info("Info",
                                    "We've waited for %u seconds for an "
                                    "VRMR_RR_RESULT_ACK, but got none. Setting "
                                    "to VRMR_RR_READY",
                                    wait_time);
                            if (vrmr_lock(sem_id)) {
                                shm_table->reload_result = VRMR_RR_READY;
                                shm_table->reload_progress = 0;
                                shm_table->reload_result_epoch = 0;
                                vrmr_unlock(sem_id);
                            } else {
                                vrmr_info("Info",
                                        "Hmmmm, failed to set to "
                                        "ready. Did the client crash?");
                            }
                        }
                    }

                    if (reload_dyn == TRUE && !vrmr_shutdown_requested()) {
                        /* notify vuurmuur_log */
                        send_hup_to_vuurmuurlog();
                    }

                    /* reset */
                    reload_shm = FALSE;
                    reload_dyn = FALSE;
                }

                if (!vrmr_shutdown_requested())
                    sleep(LOOP_INT);
            }

            if (traffic != NULL) {
                if (vrmr_traffic_flush(traffic) < 0)
                    vrmr_warning("Warning",
                            "flushing traffic statistics failed");
                vrmr_traffic_free(traffic);
                traffic = NULL;
            }

            if (vrmr_shutdown_requested())
                vrmr_debug(NONE, "killed by INT or TERM");

            vrmr_info("Info", "Destroying shared memory...");
            if (shmctl(shm_id, IPC_RMID, NULL) < 0) {
                vrmr_error(-1, "Error", "destroying shared memory failed: %s.",
                        strerror(errno));
                retval = -1;
            } else {
                vrmr_debug(MEDIUM, "shared memory destroyed.");
            }

            /* destroy semaphore */
            if (semctl(sem_id, 0, IPC_RMID, semarg) == -1) {
                vrmr_error(-1, "Error", "failed to remove semaphore.");
                retval = -1;
            }

            /* remove the pidfile */
            if (vrmr_remove_pidfile(PIDFILE) < 0) {
                vrmr_error(-1, "Error", "unable to remove pidfile: %s.",
                        strerror(errno));
                retval = -1;
            }

            vrmr_info("Info", "Loop shutting down...");
        } else {
            fprintf(stdout,
                    "# loop mode not supported when using -b (bash output).\n");
        }
    }

    /* unload the backends */
    result = vrmr_backends_unload(&vctx.conf, &vctx);
    if (result < 0) {
        diag_line(vctx.conf.bash_out, "Error: unloading backends failed.");
        exit(EXIT_FAILURE);
    }

    /*
        Destroy the data structures
    */

    /* destroy the ServicesList */
    vrmr_destroy_serviceslist(&vctx.services);

    /* destroy the ZonedataList */
    vrmr_destroy_zonedatalist(&vctx.zones);

    /* destroy the InterfacesList */
    vrmr_destroy_interfaceslist(&vctx.interfaces);

    /* destroy the QuerydataList */
    if (vrmr_rules_cleanup_list(&vctx.rules) < 0)
        retval = -1;

    vrmr_list_cleanup(&vctx.blocklist.list);

    vrmr_deinit(&vctx);

    vrmr_debug(MEDIUM, "** end **, return = %d", retval);
    return (retval);
}

static void print_help(void)
{
    fprintf(stdout, "Usage: vuurmuur [OPTION]\n");
    fprintf(stdout, "\n");
    fprintf(stdout, "Options:\n");
    fprintf(stdout, "-b, --bash\t\tgives a bashscript output\n");
    fprintf(stdout, "-d, --debug\t\tenables debugging (1 low, 3 high)\n");
    fprintf(stdout, "-c, --configfile\tuse the given configfile\n");
    fprintf(stdout, "-h, --help\t\tgives this help\n");
    fprintf(stdout, "-V, --version\t\tgives the version\n");
    fprintf(stdout, "-l\t\t\tdeprecated version of the -D option\n");
    fprintf(stdout,
            "-D, --daemon\t\tvuurmuur starts and goes into daemon-mode.\n");
    fprintf(stdout, "-K, --killme\t\tkill running daemon.\n");
    fprintf(stdout, "-v, --verbose\t\tverbose mode.\n");
    fprintf(stdout, "-n, --foreground\tfor use with -D, it goes into the loop "
                    "without daemonizing.\n");
    fprintf(stdout, "-C, --clear-vuurmuur\tflush all chains except PRE-VRMR-* "
                    "and set policy to ACCEPT. This also clears rules in the "
                    "built-in chains and chains of other software. Use with "
                    "care!\n");
    fprintf(stdout,
            "-F, --clear-all\t\tclear filter, nat and mangle rules (IPv6: "
            "filter and mangle) and set policy to ACCEPT. PRE-VRMR-CHAINS (and "
            "others) cleared; raw is not. Use with care!\n");
    fprintf(stdout, "-k, --keep\t\tkeep the iptables ruleset (tmp)file "
                    "iptables-restore loads into the system. Useful for "
                    "debugging. The file can be found in /tmp/\n");
    fprintf(stdout, "-t, --no-check\t\tdon't check for iptables capabilities, "
                    "asume all are supported.\n");
    fprintf(stdout, "-f, --force-start\toverride the test that prevents "
                    "Vuurmuur from starting when no rules are present\n");
    fprintf(stdout, "\n");

    exit(EXIT_SUCCESS);
}

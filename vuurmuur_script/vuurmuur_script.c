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

#include "vuurmuur_script.h"

char version_string[128];

/*@null@*/
struct vrmr_shm_table *shm_table;

/* semaphore id */
int sem_id;

/* we put this here, because we only use it here in main. */
static char sigint_recv = FALSE;
static char sighup_recv = FALSE;
static void catch_sigint(/*@unused@*/ int signo ATTR_UNUSED)
{
    sigint_recv = TRUE;
}
static void catch_sighup(/*@unused@*/ int signo ATTR_UNUSED)
{
    sighup_recv = TRUE;
}

static int script_stderrprint_error(
        int errorlevel, const char *head, char *fmt, ...)
{
    va_list ap;
    char long_str[VRMR_MAX_LOGRULE_SIZE] = "";

    va_start(ap, fmt);
    vsnprintf(long_str, sizeof(long_str), fmt, ap);
    va_end(ap);

    fprintf(stderr, "%s (%d): %s\n", head, errorlevel, long_str);
    fflush(stderr);

    return (0);
}

static int script_stderrprint_warning(const char *head, char *fmt, ...)
{
    va_list ap;
    char long_str[VRMR_MAX_LOGRULE_SIZE] = "";

    va_start(ap, fmt);
    vsnprintf(long_str, sizeof(long_str), fmt, ap);
    va_end(ap);

    fprintf(stderr, "%s: %s\n", head, long_str);
    fflush(stderr);

    return (0);
}

/* --list-devices is a machine-readable listing: diagnostics go to stderr so
 * they cannot be mistaken for a device line. */
static void script_handle_list_devices(void)
{
    vrprint.error = script_stderrprint_error;
    vrprint.warning = script_stderrprint_warning;

    if (script_list_devices() < 0)
        exit(VRS_ERR_INTERNAL);
    exit(EXIT_SUCCESS);
}

/* Recognize --list-devices before vrmr_init() so it stays a no-config fast
 * path like the wizard expects, while accepting it anywhere in the options. */
static int script_has_list_devices(int argc, char *argv[],
        const char *optstring, struct option long_options[])
{
    int opt = 0, longopt_index = 0, found = 0;
    int saved_opterr = opterr;

    opterr = 0;
    optind = 0;
    while ((opt = getopt_long(
                    argc, argv, optstring, long_options, &longopt_index)) >= 0) {
        if (opt == 'h' || opt == '?') {
            found = 0;
            break;
        }
        if (opt == 0 && long_options[longopt_index].flag == NULL &&
                strcmp(long_options[longopt_index].name, "list-devices") == 0) {
            found = 1;
            break;
        }
    }
    optind = 0;
    opterr = saved_opterr;
    return (found);
}

/* When -c selects another tree, the backend configuration has to come from
 * the same tree instead of the compiled-in etcdir. The datadir/plugdir stay
 * build-time values. */
static int script_derive_etcdir(struct vrmr_config *conf)
{
    char path[sizeof(conf->configfile)] = "";
    char *slash = NULL;
    size_t len = 0;

    if (strlcpy(path, conf->configfile, sizeof(path)) >= sizeof(path))
        return (-1);

    len = strlen(path);
    while (len > 1 && path[len - 1] == '/')
        path[--len] = '\0';

    slash = strrchr(path, '/');
    if (slash == NULL)
        (void)strlcpy(path, ".", sizeof(path));
    else if (slash == path)
        slash[1] = '\0';
    else
        *slash = '\0';

    slash = strrchr(path, '/');
    if (slash != NULL && strcmp(slash + 1, "vuurmuur") == 0) {
        if (slash == path)
            path[1] = '\0';
        else
            *slash = '\0';
    } else if (slash == NULL && strcmp(path, "vuurmuur") == 0) {
        (void)strlcpy(path, ".", sizeof(path));
    }

    if (strlcpy(conf->etcdir, path, sizeof(conf->etcdir)) >=
            sizeof(conf->etcdir))
        return (-1);
    return (0);
}

/* The daemon and TUI create a missing blocklist when they load; the script
 * has to do the same so fresh wizard trees can use the blocklist commands. */
static int script_ensure_blocklist(struct vuurmuur_script *vr_script)
{
    char name[1024] = "";
    int type = 0;
    char found = FALSE;

    while (vr_script->vctx.rf->list(vr_script->vctx.rule_backend, name, &type,
                   VRMR_BT_RULES) != NULL) {
        if (strcmp(name, "blocklist") == 0)
            found = TRUE;
    }

    if (found == TRUE)
        return (0);

    if (vr_script->vctx.rf->add(
                vr_script->vctx.rule_backend, "blocklist", VRMR_TYPE_RULE) < 0) {
        vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                "creating the blocklist ruleset failed");
        return (-1);
    }
    return (0);
}

int main(int argc, char *argv[])
{
    int retval = 0, result = 0;
    int debug_level = NONE;
    struct vuurmuur_script vr_script;
    struct vrmr_user user_data;

    static char optstring[] = "CRDMPLB:AOo:g:n:z:s:i:r:V:S:hc:d:v";
    static int version_flag = 0;
    static int list_paths_flag = 0;
    static int apply_flag = 0;
    static int no_apply_flag = 0;
    static int reload_flag = 0;
    static int print_linenum_flag = 0;
    char tmp_set[sizeof(vr_script.set)] = "";
    char *str = NULL;
    int block_opt = 0;
    int type_opt = 0;
    int var_opt = 0;
    int set_opt = 0;

    static struct option long_options[] = {/* commands */
            {"create", 0, NULL, 'C'}, {"delete", 0, NULL, 'D'},
            {"rename", 0, NULL, 'R'}, {"modify", 0, NULL, 'M'},
            {"print", 0, NULL, 'P'}, {"list", 0, NULL, 'L'},

            {"block", 1, NULL, 0}, {"unblock", 1, NULL, 0},
            {"list-blocked", 0, NULL, 0}, {"list-devices", 0, NULL, 0},
            {"list-paths", 0, NULL, 0},

            /* object name */
            {"variable", 1, NULL, 'V'}, {"set", 1, NULL, 'S'},

            {"append", 0, NULL, 'A'}, {"overwrite", 0, NULL, 'O'},

            /* object types */
            {"host", 1, NULL, 'o'}, /* h we use for help */
            {"group", 1, NULL, 'g'}, {"network", 1, NULL, 'n'},
            {"zone", 1, NULL, 'z'}, {"service", 1, NULL, 's'},
            {"interface", 1, NULL, 'i'}, {"rule", 1, NULL, 'r'},

            /* options */
            {"apply", 0, &apply_flag, 1}, {"no-apply", 0, &no_apply_flag, 1},
            {"reload", 0, &reload_flag, 1},

            /* print options */
            {"rule-numbers", 0, &print_linenum_flag, 1},

            {"verbose", 0, NULL, 'v'},
            {"configfile", required_argument, NULL, 'c'},
            {"debug", required_argument, NULL, 'd'},
            {"version", 0, &version_flag, 1}, {"help", 0, NULL, 'h'},
            {NULL, 0, NULL, 0}};
    int opt = 0, longopt_index = 0;

    /* initialize our central data structure */
    memset(&vr_script, 0, sizeof(vr_script));

    vr_script.overwrite = TRUE;

    /*  exit if the user is not root, unless the test harness opted in. */
    vrmr_user_get_info(&user_data);
    if ((user_data.user > 0 || user_data.group > 0) &&
            !vrmr_allow_unprivileged()) {
        fprintf(stdout, "Error: you are not root! Exitting.\n");
        exit(VRS_ERR_COMMANDLINE);
    }

    /* assemble version string */
    snprintf(version_string, sizeof(version_string),
            "%s (using libvuurmuur %s)", VUURMUUR_VERSION,
            libvuurmuur_get_version());

    /* init the print functions: all to stdout */
    vrprint.logger = "vuurmuur_scrp";
    vrprint.error = vrmr_stdoutprint_error;
    vrprint.warning = vrmr_stdoutprint_warning;
    vrprint.info = vrmr_stdoutprint_info;
    vrprint.debug = vrmr_stdoutprint_debug;
    vrprint.username = user_data.realusername;
    vrprint.audit = vrmr_stdoutprint_audit;

    /* registering signals we use */
    if (signal(SIGINT, &catch_sigint) == SIG_ERR) {
        fprintf(stdout, "Error: couldn't attach the signal SIGINT to the "
                        "signal handler.\n");
        exit(VRS_ERR_INTERNAL);
    }
    if (signal(SIGHUP, &catch_sighup) == SIG_ERR) {
        fprintf(stdout, "Error: couldn't attach the signal SIGHUP to the "
                        "signal handler.\n");
        exit(VRS_ERR_INTERNAL);
    }

    /* handle commandline options that don't require a config so they can be
     * used by the wizard. */
    if (script_has_list_devices(argc, argv, optstring, long_options))
        script_handle_list_devices();

    if (vrmr_init(&vr_script.vctx, "vuurmuur_scrp") < 0)
        exit(VRS_ERR_INTERNAL);

    /* prepare for later shm connection */
    shm_table = NULL;
    sem_id = 0;

    /* Process commandline options */
    longopt_index = 0;
    optind = 0; /* reset optind */
    while ((opt = getopt_long(argc, argv, optstring, long_options,
                    &longopt_index)) >= 0) {
        switch (opt) {
            /* first handle the longoption only options */
            case 0:
                /* If this option set a flag, do nothing else now. */

                if (long_options[longopt_index].flag != NULL)
                    break;
                if (strcmp(long_options[longopt_index].name, "block") == 0) {
                    /* block
                     *
                     * usage is vuurmuur_script --block 1.2.3.4
                     * this means we have to add a rule to the blocklist like
                     * this: vuurmuur_script -M -r blocklist -V RULE --set
                     * "block 1.2.3.4" --append --apply
                     */
                    vr_script.cmd =
                            CMD_BLK; /* we will change this to -M later */
                    block_opt = 1;

                    /* -V RULE */
                    if (strlcpy(vr_script.var, "RULE", sizeof(vr_script.var)) >=
                            sizeof(vr_script.var)) {
                        vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                                "could not set variable: internal argument "
                                "'RULE' too long (max: %d).",
                                (int)sizeof(vr_script.var) - 1);
                        exit(VRS_ERR_COMMANDLINE);
                    }

                    /* --set "block 1.2.3.4" */
                    if (snprintf(tmp_set, sizeof(tmp_set), "block %s",
                                optarg) >= (int)sizeof(tmp_set)) {
                        vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                                "could not set ip address: argument too long "
                                "(max: %d).",
                                (int)sizeof(tmp_set) - 1);
                        exit(VRS_ERR_COMMANDLINE);
                    }
                    if (strlcpy(vr_script.set, tmp_set,
                                sizeof(vr_script.set)) >=
                            sizeof(vr_script.set)) {
                        vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                                "could not set ip address: argument too long "
                                "(max: %d).",
                                (int)sizeof(vr_script.set) - 1);
                        exit(VRS_ERR_COMMANDLINE);
                    }

                    /* -r blocklist */
                    vr_script.type = VRMR_TYPE_RULE;

                    if (strlcpy(vr_script.name, "blocklist",
                                sizeof(vr_script.name)) >=
                            sizeof(vr_script.name)) {
                        vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                                "rule (-r/--rule): internal argument too long "
                                "(max: %d).",
                                (int)sizeof(vr_script.name) - 1);
                        exit(VRS_ERR_COMMANDLINE);
                    }

                    /* --apply */
                    vr_script.apply = TRUE;
                } else if (strcmp(long_options[longopt_index].name,
                                   "unblock") == 0) {
                    /* unblock an ip
                     * more difficult than blocking... for the logic see
                     * script_unblock.c!
                     */
                    vr_script.cmd = CMD_UBL;
                    block_opt = 1;

                    if (strlcpy(vr_script.set, optarg, sizeof(vr_script.set)) >=
                            sizeof(vr_script.set)) {
                        vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                                "could not set object to unblock: argument too "
                                "long (max: %d).",
                                (int)sizeof(vr_script.set) - 1);
                        exit(VRS_ERR_COMMANDLINE);
                    }

                    vr_script.type = VRMR_TYPE_RULE;

                    /* --apply */
                    vr_script.apply = TRUE;
                    break;
                } else if (strcmp(long_options[longopt_index].name,
                                   "list-blocked") == 0) {
                    vr_script.type = VRMR_TYPE_RULE;
                    vr_script.cmd = CMD_LBL;
                    break;
                } else if (strcmp(long_options[longopt_index].name,
                                   "list-devices") == 0) {
                    script_handle_list_devices();
                } else if (strcmp(long_options[longopt_index].name,
                                   "list-paths") == 0) {
                    list_paths_flag = 1;
                    break;
                } else {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "unknown option '%s'. See --help for valid "
                            "options.",
                            long_options[longopt_index].name);
                    exit(VRS_ERR_COMMANDLINE);
                }
                break;

            case 'c':

                /* config file */
                if (vr_script.vctx.conf.verbose_out == TRUE)
                    fprintf(stdout, "Using this configfile: %s\n", optarg);

                if (strlcpy(vr_script.vctx.conf.configfile, optarg,
                            sizeof(vr_script.vctx.conf.configfile)) >=
                        sizeof(vr_script.vctx.conf.configfile)) {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "configfile (-c): argument too long (max: %d).",
                            (int)sizeof(vr_script.vctx.conf.configfile) - 1);
                    exit(VRS_ERR_COMMANDLINE);
                }
                if (script_derive_etcdir(&vr_script.vctx.conf) < 0) {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "configfile (-c): could not derive the config "
                            "directory from '%s'.",
                            optarg);
                    exit(VRS_ERR_COMMANDLINE);
                }
                break;

            case 'd': {
                char *end = NULL;
                long level = 0;

                /* debugging */
                fprintf(stdout, "vuurmuur: debugging enabled.\n");

                /* convert the debug string and check the result */
                if (optarg == NULL || optarg[0] == '\0') {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "illegal debug level: '%s', max: %d",
                            optarg != NULL ? optarg : "", HIGH);
                    exit(VRS_ERR_COMMANDLINE);
                }
                errno = 0;
                level = strtol(optarg, &end, 10);
                if (end == optarg || *end != '\0') {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "illegal debug level: '%s', max: %d", optarg,
                            HIGH);
                    exit(VRS_ERR_COMMANDLINE);
                }
                if (errno != 0 || level < NONE || level > HIGH) {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "illegal debug level: %s, max: %d", optarg, HIGH);
                    exit(VRS_ERR_COMMANDLINE);
                }
                debug_level = (int)level;
                vrmr_debug_level = debug_level;

                fprintf(stdout, "vuurmuur: debug level: %d\n", debug_level);
                break;
            }

            case '?':

                /* getopt already explained the bad option or missing argument
                 * on stderr, so fail instead of printing the help and exiting
                 * as if the run had succeeded. */
                vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                        "invalid command line option. See --help for valid "
                        "options.");
                exit(VRS_ERR_COMMANDLINE);

            case 'h':

                /* help */
                fprintf(stdout, "Usage: vuurmuur_script [OPTIONS]\n");
                fprintf(stdout, "\n");
                fprintf(stdout, "Options:\n");
                fprintf(stdout,
                        " -d, --debug [1 - 3]\t\tenables debugging, 1 low, 3 "
                        "high\n");
                fprintf(stdout, " -h, --help\t\t\tgives this help\n");
                fprintf(stdout, " -v, --verbose\t\t\tverbose mode.\n");
                fprintf(stdout,
                        " -c, --configfile <file>\tuse the given configfile\n");
                fprintf(stdout, "\n");

                fprintf(stdout, "Commands:\n");
                fprintf(stdout, "     --block <name>\t\tblock host/group or "
                                "ipaddress.\n");
                fprintf(stdout, "     --unblock <name>\t\tunblock host/group "
                                "or ipaddress.\n");
                fprintf(stdout, "     --list-blocked\t\tlist the hosts/group "
                                "and ipaddresses that are blocked.\n");
                fprintf(stdout, "     --list-devices\t\tlist network "
                                "devices.\n");
                fprintf(stdout, "     --reload\t\t\tmake Vuurmuur reload it's "
                                "config\n");
                fprintf(stdout, "\n");
                fprintf(stdout, " -C, --create\t\t\tcreate object.\n");
                fprintf(stdout, " -D, --delete\t\t\tdelete object.\n");
                fprintf(stdout, " -R, --rename\t\t\trename object.\n");
                fprintf(stdout, " -M, --modify\t\t\tmodify object.\n");
                fprintf(stdout, " -L, --list  \t\t\tlist objects.\n");
                fprintf(stdout, " -P, --print \t\t\tprint data of object.\n");
                fprintf(stdout, "\n");

                fprintf(stdout, "Object:\n");
                fprintf(stdout, " -o, --host <name>\t\thost.\n");
                fprintf(stdout, " -g, --group <name>\t\tgroup.\n");
                fprintf(stdout, " -n, --network <name>\t\tnetwork.\n");
                fprintf(stdout, " -z, --zone <name>\t\tzone.\n");
                fprintf(stdout, " -s, --service <name>\t\tservice.\n");
                fprintf(stdout, " -i, --interface <name>\t\tinterface.\n");
                fprintf(stdout, " -r, --rule <name>\t\trule.\n");
                fprintf(stdout, "\n");

                fprintf(stdout, " -V, --variable <variable>\tvariable to "
                                "modify/print.\n");
                fprintf(stdout,
                        " -S, --set <value>\t\tvalue to set on modify,\n");
                fprintf(stdout,
                        "                  \t\tor new name when renaming.\n");
                fprintf(stdout, "\n");

                fprintf(stdout,
                        " -A, --append\t\t\tappend the variable on modify\n");
                fprintf(stdout, " -O, --overwrite\t\toverwrite the variable on "
                                "modify\n");
                fprintf(stdout, "\n");

                fprintf(stdout, "     --rule-numbers\t\tprint rule numbers\n");
                fprintf(stdout, "     --apply\t\t\ttry to apply the changes "
                                "directly to Vuurmuur\n");
                fprintf(stdout, "     --no-apply\t\t\tdon't try to apply the "
                                "changes to Vuurmuur\n");

                fprintf(stdout, "\n");

                exit(EXIT_SUCCESS);

            case 'v':

                /* verbose */
                vr_script.vctx.conf.verbose_out = TRUE;
                break;

            case 'C':
                vr_script.cmd = CMD_ADD;
                break;
            case 'D':
                vr_script.cmd = CMD_DEL;
                break;
            case 'R':
                vr_script.cmd = CMD_REN;
                break;
            case 'M':
                vr_script.cmd = CMD_MOD;
                break;
            case 'P':
                vr_script.cmd = CMD_PRT;
                break;
            case 'L':
                vr_script.cmd = CMD_LST;
                break;

            case 'o': /* host */

                vr_script.type = VRMR_TYPE_HOST;
                type_opt = 1;

                if (strlcpy(vr_script.name, optarg, sizeof(vr_script.name)) >=
                        sizeof(vr_script.name)) {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "host (-o/--host): argument too long (max: %d).",
                            (int)sizeof(vr_script.name) - 1);
                    exit(VRS_ERR_COMMANDLINE);
                }
                break;

            case 'g': /* group */

                vr_script.type = VRMR_TYPE_GROUP;
                type_opt = 1;

                if (strlcpy(vr_script.name, optarg, sizeof(vr_script.name)) >=
                        sizeof(vr_script.name)) {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "group (-g/--group): argument too long (max: %d).",
                            (int)sizeof(vr_script.name) - 1);
                    exit(VRS_ERR_COMMANDLINE);
                }
                break;

            case 'n': /* network */

                vr_script.type = VRMR_TYPE_NETWORK;
                type_opt = 1;

                if (strlcpy(vr_script.name, optarg, sizeof(vr_script.name)) >=
                        sizeof(vr_script.name)) {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "network (-n/--network): argument too long (max: "
                            "%d).",
                            (int)sizeof(vr_script.name) - 1);
                    exit(VRS_ERR_COMMANDLINE);
                }
                break;

            case 'z': /* zone */

                vr_script.type = VRMR_TYPE_ZONE;
                type_opt = 1;

                if (strlcpy(vr_script.name, optarg, sizeof(vr_script.name)) >=
                        sizeof(vr_script.name)) {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "zone (-z/--zone): argument too long (max: %d).",
                            (int)sizeof(vr_script.name) - 1);
                    exit(VRS_ERR_COMMANDLINE);
                }
                break;

            case 's': /* service */

                vr_script.type = VRMR_TYPE_SERVICE;
                type_opt = 1;

                if (strlcpy(vr_script.name, optarg, sizeof(vr_script.name)) >=
                        sizeof(vr_script.name)) {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "service (-s/--service): argument too long (max: "
                            "%d).",
                            (int)sizeof(vr_script.name) - 1);
                    exit(VRS_ERR_COMMANDLINE);
                }
                break;

            case 'i': /* interface */

                vr_script.type = VRMR_TYPE_INTERFACE;
                type_opt = 1;

                if (strlcpy(vr_script.name, optarg, sizeof(vr_script.name)) >=
                        sizeof(vr_script.name)) {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "host (-i/--interface): argument too long (max: "
                            "%d).",
                            (int)sizeof(vr_script.name) - 1);
                    exit(VRS_ERR_COMMANDLINE);
                }
                break;

            case 'r': /* rule */

                vr_script.type = VRMR_TYPE_RULE;
                type_opt = 1;

                if (strlcpy(vr_script.name, optarg, sizeof(vr_script.name)) >=
                        sizeof(vr_script.name)) {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "rule (-r/--rule): argument too long (max: %d).",
                            (int)sizeof(vr_script.name) - 1);
                    exit(VRS_ERR_COMMANDLINE);
                }
                break;

            case 'S':

                set_opt = 1;
                if (strlcpy(vr_script.set, optarg, sizeof(vr_script.set)) >=
                        sizeof(vr_script.set)) {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "set (-S/--set): argument too long (max: %d).",
                            (int)sizeof(vr_script.set) - 1);
                    exit(VRS_ERR_COMMANDLINE);
                }
                break;

            case 'V':

                var_opt = 1;
                if (strlcpy(vr_script.var, optarg, sizeof(vr_script.var)) >=
                        sizeof(vr_script.var)) {
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "var (-V/--var): argument too long (max: %d).",
                            (int)sizeof(vr_script.var) - 1);
                    exit(VRS_ERR_COMMANDLINE);
                }
                break;

            case 'O':

                vr_script.overwrite = TRUE;
                break;

            case 'A':

                vr_script.overwrite = FALSE;
                break;

            default:

                vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                        "unknown option '%c'. See --help for valid options.",
                        opt);
                exit(VRS_ERR_COMMANDLINE);
        }
    }

    if (version_flag == 1) {
        fprintf(stdout, "Vuurmuur_script %s\n", version_string);
        fprintf(stdout, "%s\n", VUURMUUR_COPYRIGHT);
        exit(VRS_SUCCESS);
    }

    if (list_paths_flag == 1) {
        printf("SYSCONFDIR %s\n", vr_script.vctx.conf.etcdir);
        printf("VUURMUURCONFDIR %s/vuurmuur\n", vr_script.vctx.conf.etcdir);
        printf("CONFIGFILE %s\n", vr_script.vctx.conf.configfile);
        printf("PLUGINDIR %s\n", vr_script.vctx.conf.plugdir);
        printf("DATADIR %s\n", vr_script.vctx.conf.datadir);
        exit(EXIT_SUCCESS);
    }

    /* --block and --unblock synthesize the variable, value and ruleset while
     * getopt is still walking argv. A later -r/-V/-S or object type option
     * would silently overwrite them, so treat the combination as conflicting
     * instead of writing the block rule into the wrong ruleset. */
    if (block_opt && (type_opt || var_opt || set_opt)) {
        vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                "the --block and --unblock options cannot be combined with "
                "object type, -r, -V or -S options.");
        exit(VRS_ERR_COMMANDLINE);
    }

    if (vr_script.vctx.conf.verbose_out == TRUE) {
        /* print some nice info about me being the coolest of 'm all ;-) */
        vrmr_info("Info", "Vuurmuur_script %s", version_string);
        vrmr_info("Info", "%s", VUURMUUR_COPYRIGHT);
    }

    /* apply and no-apply */
    if (apply_flag == 1)
        vr_script.apply = TRUE;
    if (no_apply_flag == 1)
        vr_script.apply = FALSE;

    /* reload the config */
    if (reload_flag == 1) {
        vr_script.cmd = CMD_RLD;
        vr_script.apply = TRUE;
    }

    /*
        handling the command
    */
    if (vr_script.cmd == CMD_UNSET) {
        vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                "missing command option, use --help to see a list of possible "
                "commands.");
        exit(VRS_ERR_COMMANDLINE);
    }

    if (vr_script.cmd == CMD_ADD) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "command 'add' selected.");
    } else if (vr_script.cmd == CMD_DEL) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "command 'delete' selected.");
    } else if (vr_script.cmd == CMD_MOD) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "command 'modify' selected.");
    } else if (vr_script.cmd == CMD_REN) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "command 'rename' selected.");
    } else if (vr_script.cmd == CMD_LST) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "command 'list' selected.");
    } else if (vr_script.cmd == CMD_PRT) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "command 'print' selected.");
    } else if (vr_script.cmd == CMD_BLK) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "command 'block' selected.");
    } else if (vr_script.cmd == CMD_UBL) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "command 'unblock' selected.");
    } else if (vr_script.cmd == CMD_LBL) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "command 'list-blocked' selected.");
    } else if (vr_script.cmd == CMD_RLD) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "command 'reload-config' selected.");
    } else {
        vrmr_error(VRS_ERR_INTERNAL, VR_INTERR, "unknown command option %d.",
                vr_script.cmd);
        exit(VRS_ERR_INTERNAL);
    }

    /*
        handling the type
    */
    if (vr_script.type == VRMR_TYPE_UNSET && vr_script.cmd != CMD_RLD) {
        vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                "type option not set. Please see --help for options.");
        exit(VRS_ERR_COMMANDLINE);
    }

    if (vr_script.type == VRMR_TYPE_HOST) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "type 'host' selected.");
    } else if (vr_script.type == VRMR_TYPE_GROUP) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "type 'group' selected.");
    } else if (vr_script.type == VRMR_TYPE_NETWORK) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "type 'network' selected.");
    } else if (vr_script.type == VRMR_TYPE_ZONE) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "type 'zone' selected.");
    } else if (vr_script.type == VRMR_TYPE_SERVICE) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "type 'service' selected.");
    } else if (vr_script.type == VRMR_TYPE_INTERFACE) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "type 'interface' selected.");
    } else if (vr_script.type == VRMR_TYPE_RULE) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "type 'rule' selected.");
    } else if (vr_script.cmd == CMD_RLD) {
        if (vr_script.vctx.conf.verbose_out == TRUE)
            vrmr_info(VR_INFO, "reload has no option.");
    } else {
        vrmr_error(VRS_ERR_INTERNAL, VR_INTERR, "unknown type option %d.",
                vr_script.type);
        exit(VRS_ERR_INTERNAL);
    }

    /*
        handling the name
    */
    if (vr_script.name[0] == '\0') {
        (void)strlcpy(vr_script.name, "any", sizeof(vr_script.name));
    } else if (strcasecmp(vr_script.name, "any") == 0) {
        /* ignore any */
    } else {
        if (vr_script.type == VRMR_TYPE_ZONE ||
                vr_script.type == VRMR_TYPE_NETWORK ||
                vr_script.type == VRMR_TYPE_HOST ||
                vr_script.type == VRMR_TYPE_GROUP) {
            /* validate and split the new name */
            if (vrmr_validate_zonename_for_type(vr_script.name,
                        vr_script.type, vr_script.name_zone,
                        vr_script.name_net, vr_script.name_host,
                        vr_script.vctx.reg.zonename, VRMR_VERBOSE) != 0) {
                if (vr_script.type == VRMR_TYPE_ZONE)
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "invalid zone name '%s'", vr_script.name);
                else if (vr_script.type == VRMR_TYPE_NETWORK)
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "invalid network name '%s'", vr_script.name);
                else if (vr_script.type == VRMR_TYPE_HOST)
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "invalid host name '%s'", vr_script.name);
                else if (vr_script.type == VRMR_TYPE_GROUP)
                    vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                            "invalid group name '%s'", vr_script.name);

                exit(VRS_ERR_COMMANDLINE);
            }
            vrmr_debug(HIGH,
                    "name: '%s': host/group '%s', net '%s', zone '%s'.",
                    vr_script.name, vr_script.name_host, vr_script.name_net,
                    vr_script.name_zone);
        } else if (vr_script.type == VRMR_TYPE_SERVICE) {
            if (vrmr_validate_servicename(
                        vr_script.name, vr_script.vctx.reg.servicename) != 0) {
                vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                        "invalid service name '%s'", vr_script.name);
                exit(VRS_ERR_COMMANDLINE);
            }
        } else if (vr_script.type == VRMR_TYPE_INTERFACE) {
            if (vrmr_validate_interfacename(vr_script.name,
                        vr_script.vctx.reg.interfacename) != 0) {
                vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                        "invalid interface name '%s'", vr_script.name);
                exit(VRS_ERR_COMMANDLINE);
            }
        } else if (vr_script.type == VRMR_TYPE_RULE) {
            if (strcmp(vr_script.name, "blocklist") == 0 ||
                    strcmp(vr_script.name, "rules") == 0) {
                /* ok */
            } else {
                /* error */
                vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                        "invalid ruleset name '%s'", vr_script.name);
                exit(VRS_ERR_COMMANDLINE);
            }
        } else {
            /* error */
            vrmr_error(VRS_ERR_INTERNAL, VR_INTERR, "unknown type option %d.",
                    vr_script.type);
            exit(VRS_ERR_INTERNAL);
        }
    }

    /* set var to any if var is empty */
    if (vr_script.var[0] == '\0')
        (void)strlcpy(vr_script.var, "any", sizeof(vr_script.var));

    /* see if we need to print rule numbers */
    if (print_linenum_flag == 1)
        vr_script.print_rule_numbers = TRUE;

    /* initialize the config from the config file */
    vrmr_debug(MEDIUM, "initializing config... calling vrmr_init_config()");

    result = vrmr_init_config(&vr_script.vctx.conf);
    if (result >= VRMR_CNF_OK) {
        vrmr_debug(MEDIUM, "initializing config complete and succesful.");
    } else {
        fprintf(stdout, "Initializing config failed.\n");
        exit(EXIT_FAILURE);
    }

    /* now we know the logfile locations, so init the log functions */
    if (vr_script.vctx.conf.verbose_out == TRUE) {
        /* if we use verbose output, we still print the logfiles as well */
        vrprint.error = vrmr_logstdoutprint_error;
        vrprint.warning = vrmr_logstdoutprint_warning;
        vrprint.info = vrmr_logstdoutprint_info;
        vrprint.debug = vrmr_logstdoutprint_debug;
    } else {
        vrprint.error = vrmr_logprint_error;
        vrprint.warning = vrmr_logprint_warning;
        vrprint.info = vrmr_logprint_info;
        vrprint.debug = vrmr_logprint_debug;
    }
    /* audit only to the log, no matter if we are in verbose mode or not
       because it prints: username: message... example:

       victor : interface 'abcd' added.
    */
    vrprint.audit = vrmr_logprint_audit;

    /* load the backends */
    result = vrmr_backends_load(&vr_script.vctx.conf, &vr_script.vctx);
    if (result < 0) {
        fprintf(stdout, "Error: loading backends failed\n");
        exit(EXIT_FAILURE);
    }

    /* main part: handle the different commands */
    if (vr_script.cmd == CMD_LST) {
        retval = script_list(&vr_script);
    } else if (vr_script.cmd == CMD_PRT) {
        if (strcasecmp(vr_script.name, "any") == 0) {
            vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                    "cannot use command 'print' on object 'any'.");
            retval = VRS_ERR_COMMANDLINE;
        } else {
            retval = script_print(&vr_script);
        }
    } else if (vr_script.cmd == CMD_ADD) {
        if (strcasecmp(vr_script.name, "any") == 0) {
            vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                    "cannot use command 'add' on object 'any'.");
            retval = VRS_ERR_COMMANDLINE;
        } else {
            retval = script_add(&vr_script);
        }
    } else if (vr_script.cmd == CMD_DEL) {
        if (strcasecmp(vr_script.name, "any") == 0) {
            vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                    "cannot use command 'del' on object 'any'.");
            retval = VRS_ERR_COMMANDLINE;
        } else {
            retval = script_delete(&vr_script);
        }
    } else if (vr_script.cmd == CMD_MOD || vr_script.cmd == CMD_BLK) {
        int block_error = 0;

        if (vr_script.cmd == CMD_BLK ||
                (vr_script.type == VRMR_TYPE_RULE &&
                        strcmp(vr_script.name, "blocklist") == 0)) {
            if (script_ensure_blocklist(&vr_script) < 0) {
                block_error = 1;
            }
        }

        /* workaround for the problem that we don't want to append into
         * append into an empty list then using --block */
        if (vr_script.cmd == CMD_BLK && block_error == 0) {
            /* append or overwrite mode (fix ticket #49) */
            result = vr_script.vctx.rf->ask(vr_script.vctx.rule_backend,
                    "blocklist", "RULE", vr_script.bdat,
                    sizeof(vr_script.bdat), VRMR_TYPE_RULE, 1);
            if (result == 1) {
                /* we got a rule from the backend so we have to append */
                vr_script.overwrite = FALSE;
            } else if (result == 0) {
                /* there are no rules in the backend so we overwrite */
                vr_script.overwrite = TRUE;
            } else {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "reading the blocklist failed");
                block_error = 1;
            }

            /* switch to mod here */
            vr_script.cmd = CMD_MOD;
        }

        if (block_error == 1) {
            retval = VRS_ERR_COMMAND_FAILED;
        } else if (strcasecmp(vr_script.name, "any") == 0) {
            vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                    "cannot use command 'modify' on object 'any'.");
            retval = VRS_ERR_COMMANDLINE;
        } else if (vr_script.var[0] == '\0' ||
                   strcasecmp(vr_script.var, "any") == 0) {
            vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                    "please set the variable to modify with --variable.");
            retval = VRS_ERR_COMMANDLINE;
        }
        /* allow empty 'set' if we overwrite, since that way we can clear
           variables */
        else if (vr_script.set[0] == '\0' && vr_script.overwrite == FALSE) {
            vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                    "please set the new value with --set.");
            retval = VRS_ERR_COMMANDLINE;
        } else {
            retval = script_modify(&vr_script);
        }
    } else if (vr_script.cmd == CMD_REN) {
        if (strcasecmp(vr_script.name, "any") == 0) {
            vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                    "cannot use command 'rename' on object 'any'.");
            retval = VRS_ERR_COMMANDLINE;
        } else if (strcasecmp(vr_script.set, "any") == 0) {
            vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                    "cannot rename a object to 'any'.");
            retval = VRS_ERR_COMMANDLINE;
        } else if (strncasecmp(vr_script.set, "firewall", 8) == 0) {
            vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                    "cannot rename a object to a name that starts with "
                    "'firewall'.");
            retval = VRS_ERR_COMMANDLINE;
        } else if (vr_script.set[0] == '\0') {
            vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                    "please set the new name with --set.");
            retval = VRS_ERR_COMMANDLINE;
        } else {
            retval = script_rename(&vr_script);
        }
    } else if (vr_script.cmd == CMD_UBL) {
        if (script_ensure_blocklist(&vr_script) < 0)
            retval = VRS_ERR_COMMAND_FAILED;
        else
            retval = script_unblock(&vr_script);
    } else if (vr_script.cmd == CMD_LBL) {
        if (script_ensure_blocklist(&vr_script) < 0) {
            retval = VRS_ERR_COMMAND_FAILED;
        } else {
            while ((result = vr_script.vctx.rf->ask(vr_script.vctx.rule_backend,
                            "blocklist", "RULE", vr_script.bdat,
                            sizeof(vr_script.bdat), VRMR_TYPE_RULE, 1)) == 1) {
                vrmr_rules_encode_rule(vr_script.bdat, sizeof(vr_script.bdat));
                str = remove_leading_part(vr_script.bdat);
                if (str == NULL) {
                    vrmr_warning("Warning",
                            "ignoring malformed blocklist rule '%s'.",
                            vr_script.bdat);
                    continue;
                }
                printf("%s\n", str);
                free(str);
            }
            /* check the result */
            if (result == 0)
                retval = 0;
            else
                retval = VRS_ERR_COMMAND_FAILED;
        }
    } else if (vr_script.cmd == CMD_RLD) {
        retval = VRS_SUCCESS;
    } else {
        printf("FIXME: command not implemented\n");
        retval = VRS_ERR_COMMANDLINE;
    }

    /* if all went well (retval == 0) we can apply now */
    if (vr_script.apply == TRUE && retval == VRS_SUCCESS) {
        retval = script_apply(&vr_script);
    }

    /* unload the backends */
    result = vrmr_backends_unload(&vr_script.vctx.conf, &vr_script.vctx);
    if (result < 0) {
        fprintf(stdout, "Error: unloading backends failed.\n");
        exit(EXIT_FAILURE);
    }

    /*
        Destroy the data structures
    */

    vrmr_deinit(&vr_script.vctx);
    vrmr_debug(HIGH, "** end **, return = %d", retval);
    return (retval);
}

/*  log a change to the audit log, and if we are in verbose mode, also to
    screen.
*/
void logchange(struct vuurmuur_script *vr_script, char *fmt, ...)
{
    va_list ap;
    char prnt_str[VRMR_MAX_LOGRULE_SIZE] = "";

    // coverity[uninit:FALSE] false positive: va_start initializes ap
    va_start(ap, fmt);
    vsnprintf(prnt_str, sizeof(prnt_str), fmt, ap);
    va_end(ap);

    vrmr_audit("%s", prnt_str);
    if (vr_script->vctx.conf.verbose_out == TRUE)
        vrmr_info("Info", "%s", prnt_str);
}

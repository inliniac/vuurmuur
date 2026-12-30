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

#include <ctype.h>
#include <limits.h>
#include <poll.h>

#include "vrmr_exec_priv.h"

/* The harness swaps these out; every call below falls through to the real
 * implementation when it is not installed. */
static int vrmr_real_pipe(
        struct vrmr_config *cnf ATTR_UNUSED, const char *command, char ignore_error);
static int vrmr_real_exec(struct vrmr_config *cnf, const char *path,
        const char *argv[], char *output[]);
static int vrmr_real_read(
        struct vrmr_config *cnf, const char *command, char *buf, size_t size);
static int vrmr_status_decode(int raw);

static const struct vrmr_exec_ops real_ops = {
        .pipe = vrmr_real_pipe,
        .exec = vrmr_real_exec,
        .read = vrmr_real_read,
};

static const struct vrmr_exec_ops *exec_ops = &real_ops;

static const char *tmpdir_override = NULL;
static char proc_prefix[PATH_MAX] = "";
static uid_t trusted_uid = 0;
static gid_t trusted_gid = 0;
static int iface_probe_config = 0;
struct dyn_addr {
    char device[32];
    char addr[16];
};
static struct dyn_addr dyn_addr[8];
static int n_dyn_addr;

void vrmr_set_exec_ops(const struct vrmr_exec_ops *ops)
{
    /* a partial set would leak real commands into a test run */
    assert(ops == NULL || (ops->pipe && ops->exec && ops->read));

    exec_ops = ops == NULL ? &real_ops : ops;
}

void vrmr_set_tmpdir(const char *tmpdir)
{
    tmpdir_override = tmpdir;
}

const char *vrmr_tmpdir(void)
{
    return tmpdir_override == NULL ? "/tmp" : tmpdir_override;
}

void vrmr_tmpfile(char *out, size_t size, const char *name)
{
    snprintf(out, size, "%s/%s-XXXXXX", vrmr_tmpdir(), name);
}

void vrmr_set_proc_prefix(const char *prefix)
{
    if (prefix == NULL) {
        proc_prefix[0] = '\0';
        return;
    }

    (void)strlcpy(proc_prefix, prefix, sizeof(proc_prefix));
}

void vrmr_set_trusted_owner(uid_t uid, gid_t gid)
{
    trusted_uid = uid;
    trusted_gid = gid;
}

int vrmr_trusted_owner_ok(uid_t uid, gid_t gid)
{
    return uid == trusted_uid && gid == trusted_gid;
}

int vrmr_shmid_owner_ok(uid_t uid, uid_t cuid, uid_t euid)
{
    return uid == euid && cuid == euid;
}

void vrmr_set_iface_probe_config(int use_config)
{
    iface_probe_config = use_config;
}

/* What a dynamic interface is said to have learned while the probe above is
 * answered from the fixture. A device that is not listed here answered nothing,
 * which is the case that leaves the interface down - both halves of the branch
 * have to be reachable from a fixture, or the corpus pins one shape only. */
void vrmr_set_dynamic_address(const char *device, const char *addr)
{
    int i;

    if (device == NULL)
        return;

    for (i = 0; i < n_dyn_addr; i++) {
        if (strcmp(dyn_addr[i].device, device) == 0) {
            (void)strlcpy(dyn_addr[i].addr, addr != NULL ? addr : "",
                    sizeof(dyn_addr[i].addr));
            return;
        }
    }

    if (n_dyn_addr >= (int)(sizeof(dyn_addr) / sizeof(dyn_addr[0])))
        return;

    (void)strlcpy(dyn_addr[n_dyn_addr].device, device,
            sizeof(dyn_addr[n_dyn_addr].device));
    (void)strlcpy(dyn_addr[n_dyn_addr].addr, addr != NULL ? addr : "",
            sizeof(dyn_addr[n_dyn_addr].addr));
    n_dyn_addr++;
}

const char *vrmr_dynamic_address(const char *device)
{
    int i;

    if (device == NULL)
        return NULL;

    for (i = 0; i < n_dyn_addr; i++) {
        if (strcmp(dyn_addr[i].device, device) == 0)
            return dyn_addr[i].addr[0] != '\0' ? dyn_addr[i].addr : NULL;
    }

    return NULL;
}

int vrmr_iface_probe_use_config(void)
{
    return iface_probe_config;
}

void vrmr_proc_resolve(const char *entry, char *out, size_t size)
{
    if (proc_prefix[0] != '\0' && strncmp(entry, "/proc", 5) == 0)
        snprintf(out, size, "%s%s", proc_prefix, entry + 5);
    else
        (void)strlcpy(out, entry, size);
}

/*  vuurmuur_fopen

    A wrapper around fopen which can be used to open files. This
    function performs additionals checks on the file, appropriate for
    files with sensitive info (such as checking the owner, the
    permissions, etc.)

    This wrapper only works on a regular file, so no dirs, fifos, etc.

    The path and mode parameters are identical to the fopen(3) libc function.
*/
FILE *vuurmuur_fopen(
        const struct vrmr_config *cnf, const char *path, const char *mode)
{
    int flags = 0;

    /* Stat the file */
    if (!vrmr_stat_ok(cnf, path, VRMR_STATOK_WANT_FILE, VRMR_STATOK_VERBOSE,
                VRMR_STATOK_ALLOW_NOTFOUND))
        /* File not OK? Don't open it. vrmr_stat_ok will have printed an error
         * message already. */
        return NULL;

    if (strcmp(mode, "r") == 0)
        flags = O_RDONLY;
    else if (strcmp(mode, "w") == 0)
        flags = O_WRONLY | O_CREAT | O_TRUNC;
    else if (strcmp(mode, "a") == 0)
        flags = O_WRONLY | O_CREAT | O_APPEND;
    else if (strcmp(mode, "r+") == 0)
        flags = O_RDWR;
    else if (strcmp(mode, "w+") == 0)
        flags = O_RDWR | O_CREAT | O_TRUNC;
    else if (strcmp(mode, "a+") == 0)
        flags = O_RDWR | O_CREAT | O_APPEND;
    else {
        vrmr_error(-1, "Error", "unsupported fopen mode '%s'", mode);
        return NULL;
    }

    /* Re-check atomically: vrmr_stat_ok() lstat()s the path, so a symlink
     * swapped in before this open must not be followed. New files are
     * owner-only instead of inheriting the process umask. */
    int fd = open(path, flags | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        vrmr_error(
                -1, "Error", "opening '%s' failed: %s", path, strerror(errno));
        return NULL;
    }

    FILE *fp = fdopen(fd, mode);
    if (fp == NULL) {
        int saved_errno = errno;
        (void)close(fd);
        vrmr_error(-1, "Error", "opening '%s' failed: %s", path,
                strerror(saved_errno));
        return NULL;
    }

    return (fp);
}

/* open dir if it exist, don't print errors if it doesn't */
DIR *vuurmuur_tryopendir(const struct vrmr_config *cnf, const char *name)
{
    if (!(vrmr_stat_ok(cnf, name, VRMR_STATOK_WANT_DIR, VRMR_STATOK_VERBOSE,
                VRMR_STATOK_ALLOW_NOTFOUND)))
        return (NULL);

    DIR *dir_p = opendir(name);
    return (dir_p);
}

DIR *vuurmuur_opendir(const struct vrmr_config *cnf, const char *name)
{
    DIR *dir_p = NULL;

    if (!(vrmr_stat_ok(cnf, name, VRMR_STATOK_WANT_DIR, VRMR_STATOK_VERBOSE,
                VRMR_STATOK_MUST_EXIST)))
        return (NULL);

    /* finally try to open */
    if (!(dir_p = opendir(name))) {
        vrmr_error(
                -1, "Error", "opening '%s' failed: %s.", name, strerror(errno));
        return NULL;
    }

    return (dir_p);
}

/*  vrmr_stat_ok

    A function to see if we want to open a file or directory.

    parameters for 'type' are:
        VRMR_STATOK_WANT_BOTH
        VRMR_STATOK_WANT_FILE
        VRMR_STATOK_WANT_DIR

    parameters for 'output' are:
        VRMR_STATOK_VERBOSE
        VRMR_STATOK_QUIET

    parameters for 'must_exist' are:
        VRMR_STATOK_MUST_EXIST
        VRMR_STATOK_ALLOW_NOTFOUND

    Returncodes:
        1: file ok
        0: file not ok
*/
int vrmr_stat_ok(const struct vrmr_config *cnf, const char *file_loc, char type,
        char output, char must_exist)
{
    struct stat stat_buf;
    mode_t max, perm;

    assert(file_loc);

    /* coverity[toctou : FALSE] */
    if (lstat(file_loc, &stat_buf) == -1) {
        if (errno == ENOENT) {
            if (must_exist == VRMR_STATOK_ALLOW_NOTFOUND) {
                /* Allow the file to be non-existing. */
                return (1);
            } else {
                vrmr_error(-1, "Error", "File not found: '%s'.", file_loc);
                return (0);
            }
        } else {
            vrmr_error(-1, "Error", "checking failed for '%s': %s.", file_loc,
                    strerror(errno));
            return (0);
        }
    }

    /* we wont open symbolic links */
    if (S_ISLNK(stat_buf.st_mode) == 1) {
        if (output == VRMR_STATOK_VERBOSE)
            vrmr_error(-1, "Error",
                    "opening '%s': For security reasons Vuurmuur will not "
                    "allow following symbolic-links.",
                    file_loc);

        return (0);
    } else if (type == VRMR_STATOK_WANT_FILE &&
               S_ISREG(stat_buf.st_mode) != 1) {
        if (output == VRMR_STATOK_VERBOSE)
            vrmr_error(
                    -1, "Error", "opening '%s' failed: not a file.", file_loc);

        return (0);
    } else if (type == VRMR_STATOK_WANT_DIR && S_ISDIR(stat_buf.st_mode) != 1) {
        if (output == VRMR_STATOK_VERBOSE)
            vrmr_error(-1, "Error", "opening '%s' failed: not a directory.",
                    file_loc);

        return (0);
    } else if (type == VRMR_STATOK_WANT_BOTH &&
               S_ISREG(stat_buf.st_mode) != 1 &&
               S_ISDIR(stat_buf.st_mode) != 1) {
        if (output == VRMR_STATOK_VERBOSE)
            vrmr_error(-1, "Error",
                    "opening '%s' failed: not a file or a directory.",
                    file_loc);

        return (0);
    }

    /* we demand that all files are owned by the trusted user, root unless
     * the harness says otherwise */
    if (!vrmr_trusted_owner_ok(stat_buf.st_uid, stat_buf.st_gid)) {
        if (output == VRMR_STATOK_VERBOSE)
            vrmr_error(-1, "Error",
                    "opening '%s': For security reasons Vuurmuur will not open "
                    "files or directories that are not owned by %u:%u.",
                    file_loc, (unsigned int)trusted_uid,
                    (unsigned int)trusted_gid);

        return (0);
    }

    if (cnf->max_permission != VRMR_ANY_PERMISSION) {
        /* Extract the permission bits from the mode */
        perm = stat_buf.st_mode & (S_IRWXU | S_IRWXG | S_IRWXO);
        /* Maximum permissions. Remove +x for files */
        max = cnf->max_permission;
        if (S_ISREG(stat_buf.st_mode) == 1)
            max &= ~(S_IXUSR | S_IXGRP | S_IXOTH);

        /* See if the file mode has more bits set than the maximum allowed */
        if (perm & ~max) {
            vrmr_info("Info",
                    "'%s' has mode %o, which is more than maximum allowed mode "
                    "%o. Resetting to %o.",
                    file_loc, perm, max, max);

            /* coverity[toctou : FALSE] */
            if (chmod(file_loc, max) == -1) {
                vrmr_error(-1, "Error",
                        "failed to repair permissions for '%s': %s.", file_loc,
                        strerror(errno));
                return (0);
            }
        }
    }

    return (1);
}

/**
 * \brief Check PID file for running process
 *
 * Check for existence of PID file; if it exists, check the PID therein
 * and check if the PID is indeed running. If neither is the case, return 0.
 *
 */
int vrmr_check_pidfile(char *pidfile_location, pid_t *thepid)
{
    FILE *fp;
    pid_t pid;
    char pid_char[32];
    char *p = NULL, *end = NULL;
    long value = 0;

    if (!pidfile_location || !thepid)
        return (-1);

    fp = fopen(pidfile_location, "r");
    if (fp == NULL)
        return (0);

    if (fgets(pid_char, (int)sizeof(pid_char), fp) == NULL) {
        fclose(fp);
        goto invalid;
    }
    fclose(fp);

    /* accept plain decimal digits with surrounding whitespace only: a pid of
       0 or -1 would make the -K callers signal the whole process group or
       every signalable process. */
    p = pid_char;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        p++;

    if (!isdigit((unsigned char)*p))
        goto invalid;

    errno = 0;
    value = strtol(p, &end, 10);
    if (errno == ERANGE || end == p || value <= 1 || value > INT_MAX)
        goto invalid;

    while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')
        end++;
    if (*end != '\0')
        goto invalid;

    pid = (pid_t)value;

    /* We found a valid PID in a pidfile. Let's check if it's non stale */
    if (kill(pid, 0) != 0) {
        if (errno == ESRCH) /* process didn't exist */
        {
            if (unlink(pidfile_location) != 0) {
                fprintf(stderr, "Cannot unlink stale PID file %s: %s\n",
                        pidfile_location, strerror(errno));
                return (-1);
            }
            return 0;
        }
        /* EPERM (and other probe errors) mean we cannot say the process is
           gone: treat the validated pid as alive. */
    }

    *thepid = pid;
    return (-1);

invalid:
    vrmr_warning("Warning",
            "invalid pid in pidfile '%s', removing it.", pidfile_location);
    if (unlink(pidfile_location) != 0) {
        fprintf(stderr, "Cannot unlink invalid PID file %s: %s\n",
                pidfile_location, strerror(errno));
    }
    return (0);
}

int vrmr_create_pidfile(char *pidfile_location, int shm_id)
{
    FILE *fp;
    pid_t pid;

    if (!pidfile_location)
        return (-1);

    /*
        first check if the pidfile already exists
    */
    if (vrmr_check_pidfile(pidfile_location, &pid) == -1)
        return (-1);

    pid = getpid();

    fp = fopen(pidfile_location, "w+");
    if (!fp) {
        vrmr_error(-1, "Error", "opening pid-file '%s' for writing failed: %s.",
                pidfile_location, strerror(errno));
        return (-1);
    }
    if (fprintf(fp, "%ld %d\n", (long)pid, shm_id) < 0) {
        vrmr_error(-1, "Error", "writing pid-file '%s' failed: %s.",
                pidfile_location, strerror(errno));
        fclose(fp);
        return (-1);
    }
    if (fclose(fp) < 0) {
        vrmr_error(-1, "Error", "closing pid-file '%s' failed: %s.",
                pidfile_location, strerror(errno));
        return (-1);
    }

    return (0);
}

int vrmr_remove_pidfile(char *pidfile_location)
{
    if (!pidfile_location)
        return (-1);

    if (remove(pidfile_location) != 0) {
        vrmr_error(-1, "Error", "removing pid-file '%s' failed: %s.",
                pidfile_location, strerror(errno));
        return (-1);
    }

    return (0);
}

/*  This opens the rulesfile, but first checks for the lock,
    and if the file is opened sets the lock.

    Returns the pointer to the file, or NULL if failed.
*/
FILE *vrmr_rules_file_open(const struct vrmr_config *cnf, const char *path,
        const char *mode, int caller)
{
    char *lock_path = NULL;

    assert(path && mode);

    size_t lockpath_len = strlen(path) + 6;
    if (lockpath_len == 0)
        return (NULL);

    if (!(lock_path = malloc(lockpath_len))) {
        vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
        return (NULL);
    }

    if (strlcpy(lock_path, path, lockpath_len) >= lockpath_len) {
        vrmr_error(-1, "Error", "string overflow");
        free(lock_path);
        return (NULL);
    }
    if (strlcat(lock_path, ".LOCK", lockpath_len) >= lockpath_len) {
        vrmr_error(-1, "Error", "string overflow");
        free(lock_path);
        return (NULL);
    }

    /* acquire the lock atomically so two creators cannot both win */
    int lock_fd = -1;
    int waited = 0;
    int warned = 0;

    for (;;) {
        lock_fd = open(lock_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (lock_fd >= 0)
            break;
        if (errno != EEXIST) {
            vrmr_error(-1, "Error", "creating lockfile '%s' failed: %s.",
                    lock_path, strerror(errno));
            free(lock_path);
            return (NULL);
        }
        if (!warned) {
            vrmr_warning(
                    "Warning", "rulesfile is locked, will try for 60 seconds.");
            warned = 1;
        }
        if (vrmr_stop_requested) {
            free(lock_path);
            return (NULL);
        }
        if (waited >= 60) {
            vrmr_error(-1, "Error",
                    "opening rulesfile timed out, check if there was a "
                    "crash.");
            free(lock_path);
            return (NULL);
        }
        sleep(1);
        waited++;
    }

    FILE *lock_fp = fdopen(lock_fd, "w");
    if (!lock_fp) {
        vrmr_error(-1, "Error", "creating lockfile '%s' failed: %s.",
                lock_path, strerror(errno));
        (void)close(lock_fd);
        (void)remove(lock_path);
        free(lock_path);
        return (NULL);
    }

    int lock_write_failed = fprintf(lock_fp, "%d\n", caller) < 0;
    if (fclose(lock_fp) != 0)
        lock_write_failed = 1;
    if (lock_write_failed) {
        vrmr_error(-1, "Error", "writing lockfile '%s' failed: %s.",
                lock_path, strerror(errno));
        (void)remove(lock_path);
        free(lock_path);
        return (NULL);
    }

    FILE *fp = vuurmuur_fopen(cnf, path, mode);
    if (fp == NULL) {
        /* this call owns the lock it created, so do not leave it behind */
        (void)remove(lock_path);
    }
    free(lock_path);
    return (fp);
}

/*  vrmr_rules_file_close
 */
int vrmr_rules_file_close(FILE *file, const char *path)
{
    int retval = 0;
    char *lock_path = NULL;

    assert(file && path);

    size_t lockpath_len = strlen(path) + 6;
    if (!(lock_path = malloc(lockpath_len))) {
        vrmr_error(-1, "Error", "malloc failed: %s.", strerror(errno));
        return (-1);
    }

    if (strlcpy(lock_path, path, lockpath_len) >= lockpath_len) {
        vrmr_error(-1, "Error", "string overflow");
        free(lock_path);
        return (-1);
    }
    if (strlcat(lock_path, ".LOCK", lockpath_len) >= lockpath_len) {
        vrmr_error(-1, "Error", "string overflow");
        free(lock_path);
        return (-1);
    }

    /* try to open the lockfile */
    FILE *lock_fp = fopen(lock_path, "r");
    if (lock_fp != NULL) {
        if (fclose(lock_fp) < 0)
            retval = -1;

        /* good, the file exists */
        if (remove(lock_path) < 0) {
            vrmr_error(-1, "Error", "removing lockfile failed: %s.",
                    strerror(errno));
            retval = -1;
        }
    } else {
        vrmr_warning("Warning", "lockfile was already removed.");
    }

    /* close the file */
    if (fclose(file) < 0) {
        vrmr_error(-1, "Error", "closing file failed: %s", strerror(errno));
        retval = -1;
    }

    /* free our path mem */
    free(lock_path);

    return (retval);
}

static void vrmr_reset_child_signals(void)
{
    struct sigaction action;

    memset(&action, 0, sizeof(action));
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);

    (void)sigaction(SIGINT, &action, NULL);
    (void)sigaction(SIGTERM, &action, NULL);
    (void)sigaction(SIGHUP, &action, NULL);
    (void)sigaction(SIGPIPE, &action, NULL);
}

static void vrmr_stop_child(pid_t pid, int *status)
{
    int i;

    (void)kill(-pid, SIGTERM);
    (void)kill(pid, SIGTERM);
    for (i = 0; i < 10; i++) {
        pid_t r = waitpid(pid, status, WNOHANG);
        if (r == pid || r == -1)
            return;
        (void)usleep(5000);
    }

    (void)kill(-pid, SIGKILL);
    (void)kill(pid, SIGKILL);
    for (i = 0; i < 10; i++) {
        pid_t r = waitpid(pid, status, WNOHANG);
        if (r == pid || r == -1)
            return;
        (void)usleep(5000);
    }
}

/* Wait for a child while remaining responsive to a stop request. WNOHANG
 * polling avoids the race where a signal arrives between the stop precheck
 * and a blocking waitpid(): such a signal is already delivered and would not
 * interrupt the wait. */
static int vrmr_wait_child(pid_t pid, int *status)
{
    unsigned int delay_us = 100;

    for (;;) {
        pid_t r;

        if (vrmr_stop_requested) {
            vrmr_stop_child(pid, status);
            return (-1);
        }

        r = waitpid(pid, status, WNOHANG);
        if (r == pid) {
            if (vrmr_stop_requested)
                return (-1);
            return (0);
        }
        if (r == -1) {
            if (errno == EINTR)
                continue;
            return (-1);
        }

        if (vrmr_stop_requested)
            continue;
        (void)usleep(delay_us);
        if (delay_us < 10000)
            delay_us *= 2;
    }
}

/*  vrmr_pipe_command

    This function takes the 'command' and pipes it to the shell.

    Returncodes:
         0: ok
        -1: error
 */
int vrmr_pipe_command(struct vrmr_config *cnf, char *command, char ignore_error)
{
    assert(cnf && command);

    return exec_ops->pipe(cnf, command, ignore_error);
}

static int vrmr_real_pipe(
        struct vrmr_config *cnf, const char *command, char ignore_error)
{
    int retval = 0;
    int pfd[2];
    pid_t pid;
    int status = 0;

    vrmr_debug(MEDIUM, "command: %s", command);
    vrmr_debug(MEDIUM, "strlen(command) = %d, max = %d", (int)strlen(command),
            VRMR_MAX_PIPE_COMMAND);

    if (vrmr_stop_requested)
        return (-1);

    if (strlen(command) > VRMR_MAX_PIPE_COMMAND) {
        vrmr_error(-1, "Internal Error",
                "Command to pipe too "
                "long! (%d, while max is: %d).",
                (int)strlen(command), VRMR_MAX_PIPE_COMMAND);
        return (-1);
    }

    /* if in bash output mode we don't pipe, but just print to stdout */
    if (cnf->bash_out == 1) {
        fprintf(stdout, "%s\n", command);
        return (0);
    }

    if (pipe(pfd) != 0) {
        vrmr_error(-1, "Error", "opening pipe to '%s' failed: %s", command,
                strerror(errno));
        return (-1);
    }

    pid = fork();
    if (pid == 0) {
        (void)setpgid(0, 0);
        vrmr_reset_child_signals();
        (void)close(pfd[0]);
        if (pfd[1] != STDOUT_FILENO) {
            if (dup2(pfd[1], STDOUT_FILENO) == -1)
                _exit(127);
            (void)close(pfd[1]);
        }
        execl("/bin/sh", "sh", "-c", command, (char *)NULL);
        _exit(127);
    }

    (void)close(pfd[1]);
    (void)close(pfd[0]);
    if (pid == -1) {
        vrmr_error(-1, "Error", "opening pipe to '%s' failed: %s", command,
                strerror(errno));
        return (-1);
    }
    (void)setpgid(pid, pid);
    vrmr_debug(MEDIUM, "pipe opened succesfully.");

    int r = vrmr_wait_child(pid, &status);
    if (r < 0) {
        retval = -1;
    } else {
        int decoded = vrmr_status_decode(status);
        if (decoded != 0) {
            if (!ignore_error && !vrmr_stop_requested) {
                vrmr_error(-1, "Error", "command '%s' failed.", command);
            }
            retval = -1;
        } else {
            vrmr_debug(MEDIUM, "pipe closed!");
        }
    }

    return (retval);
}

/** \brief Execute a system command.
 *
 *  This functions blocks.
 *
 *  \param argv array of strings with a NULL as final member
 *  \param output array of strings with a NULL as final member
 *
 *  \retval: -1 if the command failed to start (ie not found)
 *              128+signal if it was killed by a signal (shell convention),
 *              otherwise the return code of the command.
 */
int libvuurmuur_exec_command(struct vrmr_config *cnf, const char *path,
        const char *argv[], char *output[])
{
    return exec_ops->exec(cnf, path, argv, output);
}

/* a wait status from waitpid/pclose decoded for callers that only test != 0: a
 * signal death is not success, and 'nothing to wait for' is not either */
static int vrmr_status_decode(int raw)
{
    if (raw == -1)
        return (-1);

    if (WIFSIGNALED(raw))
        return 128 + WTERMSIG(raw);

    if (WIFEXITED(raw))
        return WEXITSTATUS(raw);

    return (-1);
}
static int vrmr_real_exec(struct vrmr_config *cnf ATTR_UNUSED, const char *path,
        const char *argv[], char *output[])
{
    int retval = 0;
    char dev_null[] = "/dev/null";
    char *output_path = NULL;

    vrmr_debug(MEDIUM, "starting, path %s", path);

    if (vrmr_stop_requested)
        return (-1);

    pid_t pid = fork();
    if (pid == 0) {
        (void)setpgid(0, 0);
        vrmr_reset_child_signals();
        vrmr_debug(MEDIUM, "(child) started");

        /* close stdout so we don't see the output of the
         * command we execute */
        FILE *stdin_fp = freopen("/dev/null", "rb", stdin);
        if (stdin_fp == NULL) {
            vrmr_error(127, "Internal Error",
                    "freopen stdin to /dev/null failed: %s", strerror(errno));
            exit(127);
        }

        if (output == NULL)
            output_path = dev_null;
        else
            output_path = output[0];

        FILE *stdout_fp = freopen(output_path, "wb", stdout);
        if (stdout_fp == NULL) {
            vrmr_error(127, "Internal Error", "freopen stdout to %s failed: %s",
                    output_path, strerror(errno));
            exit(127);
        }

        if (output == NULL)
            output_path = dev_null;
        else
            output_path = output[1];

        FILE *stderr_fp = freopen(output_path, "wb", stderr);
        if (stderr_fp == NULL) {
            vrmr_error(127, "Internal Error", "freopen stdin to %s failed: %s",
                    output_path, strerror(errno));
            exit(127);
        }

        /* actually exec the command */
        execv(path, (char **)argv);

        fclose(stdin_fp);
        fclose(stdout_fp);
        fclose(stderr_fp);

        /* if we get here, the command didn't exec
         * so kill the child */
        exit(127);
    }
    vrmr_debug(MEDIUM, "child pid is %u", pid);

    if (pid == -1) {
        vrmr_error(-1, "Error", "fork failed: %s", strerror(errno));
        return -1;
    }
    (void)setpgid(pid, pid);

    int status = 0;
    if (vrmr_wait_child(pid, &status) < 0) {
        retval = -1;
    } else {
        retval = vrmr_status_decode(status);
    }

    vrmr_debug(MEDIUM, "(%s) retval %d", path, retval);
    return retval;
}

static int vrmr_real_read(
        struct vrmr_config *cnf, const char *command, char *buf, size_t size)
{
    FILE *p = NULL;
    size_t len = 0;

    assert(cnf && command && buf && size > 0);

    if (!(p = popen(command, "r"))) {
        vrmr_error(-1, "Error", "opening pipe to '%s' failed.", command);
        return (-1);
    }

    len = fread(buf, 1, size - 1, p);
    buf[len] = '\0';

    if (vrmr_status_decode(pclose(p)) != 0) {
        vrmr_error(-1, "Error", "running '%s' failed.", command);
        return (-1);
    }

    return (int)len;
}

/*  vrmr_cmdout_open

    Returncodes:
        -1: the command could not be started
         0: ok - vrmr_cmdout_close() then says whether it ran
*/
int vrmr_cmdout_open(
        struct vrmr_cmdout *co, struct vrmr_config *cnf, const char *command)
{
    int len = 0;

    assert(co && command);

    memset(co, 0, sizeof(*co));
    co->fd = -1;
    co->pid = -1;

    if (exec_ops == &real_ops) {
        int pfd[2];
        pid_t pid;

        if (vrmr_stop_requested)
            return -1;
        if (pipe(pfd) != 0) {
            vrmr_error(-1, "Error", "opening pipe to '%s' failed: %s",
                    command, strerror(errno));
            return -1;
        }

        pid = fork();
        if (pid == 0) {
            (void)setpgid(0, 0);
            vrmr_reset_child_signals();
            (void)close(pfd[0]);
            if (pfd[1] != STDOUT_FILENO) {
                if (dup2(pfd[1], STDOUT_FILENO) == -1)
                    _exit(127);
                (void)close(pfd[1]);
            }
            execl("/bin/sh", "sh", "-c", command, (char *)NULL);
            _exit(127);
        }

        (void)close(pfd[1]);
        if (pid == -1) {
            (void)close(pfd[0]);
            vrmr_error(-1, "Error", "opening pipe to '%s' failed: %s",
                    command, strerror(errno));
            return -1;
        }
        (void)setpgid(pid, pid);

        co->fd = pfd[0];
        co->pid = pid;
        return 0;
    }

    /* capture mode: the answer comes from the case fixtures */
    co->buf = malloc(VRMR_CMDOUT_SIZE);
    if (co->buf == NULL) {
        vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
        return (-1);
    }
    co->len = VRMR_CMDOUT_SIZE;

    len = exec_ops->read(cnf, command, co->buf, co->len);
    if (len < 0) {
        free(co->buf);
        co->buf = NULL;
        return (-1);
    }
    co->len = (size_t)len;

    return 0;
}

char *vrmr_cmdout_nextline(struct vrmr_cmdout *co, char *line, size_t size)
{
    size_t n = 0;

    assert(co && line && size > 0);

    if (co->fd >= 0) {
        if (vrmr_stop_requested)
            return NULL;

        while (n + 1 < size) {
            char c;

            if (co->rpos < co->rlen) {
                c = co->rbuf[co->rpos++];
                line[n++] = c;
                if (c == '\n')
                    break;
                continue;
            }

            struct pollfd pfd = {.fd = co->fd, .events = POLLIN};
            int pr;
            do {
                pr = poll(&pfd, 1, 100);
            } while (pr == -1 && errno == EINTR && !vrmr_stop_requested);

            if (vrmr_stop_requested)
                return NULL;
            if (pr < 0) {
                if (errno == EINTR)
                    continue;
                return NULL;
            }
            if (pr == 0)
                continue;

            ssize_t r = read(co->fd, co->rbuf, sizeof(co->rbuf));
            if (r < 0) {
                if (errno == EINTR)
                    continue;
                return NULL;
            }
            if (r == 0) {
                if (n == 0)
                    return NULL;
                break;
            }
            co->rlen = (size_t)r;
            co->rpos = 0;
        }

        line[n] = '\0';
        return n > 0 ? line : NULL;
    }

    if (co->buf == NULL || co->pos >= co->len)
        return NULL;

    while (n < size - 1 && co->pos < co->len) {
        line[n] = co->buf[co->pos];
        n++;
        co->pos++;

        if (line[n - 1] == '\n')
            break;
    }
    line[n] = '\0';

    return line;
}

/*  vrmr_cmdout_close

    The answer of a command that was killed or failed is not an answer, so the
    wait status is reported here rather than thrown away.

    In capture mode the fixtures answer and no child runs: 0 there means the
    canned text was served, which vrmr_cmdout_open() already decided.

    Returncodes:
        -1: error
     128+n: killed by signal n
        else: the exit code, 0 for success
*/
int vrmr_cmdout_close(struct vrmr_cmdout *co)
{
    int status = 0;

    if (co == NULL)
        return (-1);

    if (co->fd >= 0) {
        int raw_status = 0;

        (void)close(co->fd);
        co->fd = -1;
        if (vrmr_wait_child(co->pid, &raw_status) < 0)
            status = -1;
        else
            status = vrmr_status_decode(raw_status);
        co->pid = -1;
    }

    free(co->buf);
    co->buf = NULL;

    return status;
}

void vrmr_shm_update_progress(int semid, int *shm_progress, int set_percent)
{
    if (vrmr_lock(semid)) {
        *shm_progress = set_percent;

        vrmr_unlock(semid);
    }

    vrmr_debug(HIGH, "set_percent %d.", set_percent);
}

// coverity[ +tainted_string_sanitize_content : arg-0 ]
static bool sanitize_pid_string(char *s)
{
    size_t len = strlen(s);
    for (size_t i = 0; i < len; i++) {
        if (!(s[i] >= '0' && s[i] <= '9')) {
            return false;
        }
    }
    return true;
}

/* Validate the shmid from a pidfile before a caller may shmat() it. The
 * segment has to exist, belong to the invoking user and be large enough for
 * the shared table; a pidfile in a redirected rundir must not let a
 * privileged process write into an arbitrary segment. */
static int validate_shmid(
        const char *shm_c, pid_t pid, const char *pidfile, int *shmid)
{
    char *endptr = NULL;
    long value = 0;
    struct shmid_ds ds;

    errno = 0;
    value = strtol(shm_c, &endptr, 10);
    if (errno == ERANGE || endptr == shm_c || endptr == NULL ||
            *endptr != '\0' || value < 0 || value > INT_MAX) {
        vrmr_error(-1, "Error", "shmid string '%s' in '%s'", shm_c, pidfile);
        return (-1);
    }
    if (shmctl((int)value, IPC_STAT, &ds) != 0) {
        vrmr_error(-1, "Error", "cannot access shmid %ld in '%s': %s", value,
                pidfile, strerror(errno));
        return (-1);
    }
    if (!vrmr_shmid_owner_ok(ds.shm_perm.uid, ds.shm_perm.cuid, geteuid())) {
        vrmr_error(-1, "Error",
                "shmid %ld in '%s' is owned by uid %u (creator %u), expected "
                "%u",
                value, pidfile, (unsigned int)ds.shm_perm.uid,
                (unsigned int)ds.shm_perm.cuid, (unsigned int)geteuid());
        return (-1);
    }
    if (ds.shm_cpid != pid) {
        vrmr_error(-1, "Error",
                "shmid %ld in '%s' was created by pid %ld, expected %ld",
                value, pidfile, (long)ds.shm_cpid, (long)pid);
        return (-1);
    }
    if (ds.shm_segsz < sizeof(struct vrmr_shm_table)) {
        vrmr_error(-1, "Error",
                "shmid %ld in '%s' is too small (%zu bytes)", value, pidfile,
                (size_t)ds.shm_segsz);
        return (-1);
    }
    *shmid = (int)value;
    return 0;
}

/*  get_vuurmuur_pid

    Gets the pid and shm_id from vuurmuur.

    Returncodes:
        -1: error
            otherwise the pid of vuurmuur
*/
pid_t get_vuurmuur_pid(char *vuurmuur_pidfile_location, int *shmid)
{
    FILE *fp = NULL;
    pid_t pid = -1;
    char line[32] = "", pid_c[16] = "", shm_c[16] = "";
    char resolved[PATH_MAX] = "";
    const char *pidfile = vuurmuur_pidfile_location;
    const char *rundir = getenv("VUURMUUR_RUNDIR");
    int parsed_shmid = -1;

    if (shmid != NULL)
        *shmid = -1;

    if (rundir != NULL && rundir[0] != '\0' &&
            strncmp(vuurmuur_pidfile_location, "/var/run/", 9) == 0) {
        int n = snprintf(resolved, sizeof(resolved), "%s/%s", rundir,
                vuurmuur_pidfile_location + 9);
        if (n > 0 && (size_t)n < sizeof(resolved))
            pidfile = resolved;
    }

    /* open the pidfile */
    if (!(fp = fopen(pidfile, "r")))
        return (-1);

    /* read the first line */
    if (fgets(line, (int)sizeof(line), fp) != NULL) {
        if (sscanf(line, "%15s %15s", pid_c, shm_c) != 2) {
            vrmr_error(-1, "Error", "malformed pid file: '%s'", pidfile);
            (void)fclose(fp);
            return (-1);
        }

        if (!sanitize_pid_string(pid_c)) {
            vrmr_error(-1, "Error", "invalid pid string '%s' in '%s'", pid_c,
                    pidfile);
            (void)fclose(fp);
            return (-1);
        }

        char *endptr = NULL;
        errno = 0;
        int64_t r = strtoll(pid_c, &endptr, 10);
        if (errno == ERANGE || endptr == NULL || endptr == pid_c ||
                *endptr != '\0' || r <= 0 || r > INT_MAX) {
            vrmr_error(-1, "Error", "pid string '%s' in '%s'", pid_c,
                    pidfile);
            (void)fclose(fp);
            return (-1);
        }
        pid = (pid_t)r;

        if (validate_shmid(shm_c, pid, pidfile, &parsed_shmid) < 0) {
            (void)fclose(fp);
            return (-1);
        }
    } else {
        /* no need to return, because pid isn't touched, so still -1 */
        vrmr_error(-1, "Error", "empty or corrupted pid file: '%s'",
                pidfile);
    }

    /* close the file again */
    if (fclose(fp) < 0)
        return (-1);

    if (shmid != NULL)
        *shmid = parsed_shmid;
    return (pid);
}

/*
    returns the filedescriptor, or -1 on error

    NOTE: pathname is changed!

    vuurmuur-XXXXXX becomes something like: vuurmuur-uTXhQZ
*/
int vrmr_create_tempfile(char *pathname)
{
    assert(pathname);

    /* we cannot be sure errno is set in case of error */
    errno = 0;

    /* call mkstemp: 0177 gives the 0600 we want (0600 as a mask would
     * subtract the owner bits and leave the file unreadable) */
    mode_t prev = umask(0177);
    int fd = mkstemp(pathname);
    umask(prev);
    if (fd == -1) {
        if (errno == 0)
            vrmr_error(-1, "Error", "could not create tempfile");
        else
            vrmr_error(-1, "Error", "could not create tempfile: %s",
                    strerror(errno));
    }

    return (fd);
}

void vrmr_sanitize_path(char *path, size_t size)
{
    if (path == NULL)
        return;

    for (size_t i = 0; i < size && path[i] != '\0'; i++) {
        /* we don't want ; chars */
        if (path[i] == ';')
            path[i] = 'x';

        /* no directory traversal */
        if (i + 1 < size && i + 2 < size) {
            if (path[i] == '.' && path[i + 1] == '.' && path[i + 2] == '/') {
                path[i] = 'x';
                path[i + 1] = 'x';
            }
        }
    }
}

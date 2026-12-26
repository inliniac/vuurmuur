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

#include "config.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "pty.h"

int tui_pty_spawn(struct tui_pty *pty, const char *path, char *const argv[],
        int rows, int cols)
{
    int master = -1;
    char *slave_name = NULL;
    struct winsize ws;
    pid_t pid;

    if (pty == NULL || path == NULL || argv == NULL)
        return -1;

    memset(pty, 0, sizeof(*pty));
    pty->master = -1;
    pty->pid = -1;

    master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0)
        return -1;
    if (grantpt(master) != 0 || unlockpt(master) != 0) {
        close(master);
        return -1;
    }
    slave_name = ptsname(master);
    if (slave_name == NULL) {
        close(master);
        return -1;
    }

    memset(&ws, 0, sizeof(ws));
    ws.ws_row = (unsigned short)rows;
    ws.ws_col = (unsigned short)cols;
    if (ioctl(master, TIOCSWINSZ, &ws) != 0) {
        close(master);
        return -1;
    }

    pid = fork();
    if (pid < 0) {
        close(master);
        return -1;
    }
    if (pid == 0) {
        int slave = -1;

        (void)setsid();
        slave = open(slave_name, O_RDWR);
        if (slave < 0)
            _exit(127);
#ifdef TIOCSCTTY
        (void)ioctl(slave, TIOCSCTTY, 0);
#endif
        if (dup2(slave, STDIN_FILENO) < 0 ||
                dup2(slave, STDOUT_FILENO) < 0 ||
                dup2(slave, STDERR_FILENO) < 0)
            _exit(127);
        if (slave > STDERR_FILENO)
            close(slave);
        close(master);
        execv(path, argv);
        _exit(127);
    }

    {
        int flags = fcntl(master, F_GETFL, 0);
        if (flags >= 0)
            (void)fcntl(master, F_SETFL, flags | O_NONBLOCK);
    }
    pty->master = master;
    pty->pid = pid;
    return 0;
}

int tui_pty_send(struct tui_pty *pty, const char *data, size_t len)
{
    size_t sent = 0;

    if (pty == NULL || pty->master < 0 || data == NULL)
        return -1;

    while (sent < len) {
        ssize_t n = write(pty->master, data + sent, len - sent);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd;
            pfd.fd = pty->master;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            if (poll(&pfd, 1, 1000) <= 0)
                return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

int tui_pty_resize(struct tui_pty *pty, int rows, int cols)
{
    struct winsize ws;

    if (pty == NULL || pty->master < 0 || rows <= 0 || cols <= 0 ||
            rows > 65535 || cols > 65535)
        return -1;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = (unsigned short)rows;
    ws.ws_col = (unsigned short)cols;
    if (ioctl(pty->master, TIOCSWINSZ, &ws) != 0)
        return -1;
    return 0;
}

ssize_t tui_pty_read(
        struct tui_pty *pty, char *buf, size_t size, int timeout_ms)
{
    struct pollfd pfd;
    int r = 0;

    if (pty == NULL || pty->master < 0 || buf == NULL || size == 0)
        return -1;

    pfd.fd = pty->master;
    pfd.events = POLLIN;
    pfd.revents = 0;
    do {
        r = poll(&pfd, 1, timeout_ms);
    } while (r < 0 && errno == EINTR);
    if (r == 0)
        return 0;
    if (r < 0)
        return -1;

    for (;;) {
        ssize_t n = read(pty->master, buf, size);
        if (n > 0)
            return n;
        if (n == 0)
            return -1;
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;
        if (errno == EIO)
            return -1;
        return -1;
    }
}

int tui_pty_reap(struct tui_pty *pty)
{
    int status = 0;
    pid_t r;

    if (pty == NULL)
        return 0;
    if (pty->reaped)
        return 1;
    if (pty->pid <= 0)
        return 0;

    r = waitpid(pty->pid, &status, WNOHANG);
    if (r == pty->pid) {
        pty->status = status;
        pty->reaped = 1;
        return 1;
    }
    if (r < 0 && errno != EINTR)
        pty->reaped = 1;
    return 0;
}

int tui_pty_exit_code(const struct tui_pty *pty)
{
    if (pty == NULL || !pty->reaped)
        return -1;
    if (WIFEXITED(pty->status))
        return WEXITSTATUS(pty->status);
    return -1;
}

static long pty_now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (long)ts.tv_sec * 1000L + (long)(ts.tv_nsec / 1000000L);
}

/* Try to back out of the current screen with F10 until the application
 * exits on its own. A clean exit matters for coverage builds: the profile
 * runtime only flushes its counters during normal exit, while SIGTERM kills
 * the process without writing them. */
static void pty_graceful_quit(struct tui_pty *pty)
{
    static const char quit_key[] = "\x1b[21~";

    for (int attempt = 0; attempt < 20 && !pty->reaped; attempt++) {
        long deadline = pty_now_ms() + 250;
        char drain[4096];

        if (tui_pty_send(pty, quit_key, sizeof(quit_key) - 1) < 0)
            break;
        while (!pty->reaped && pty_now_ms() < deadline) {
            ssize_t n = tui_pty_read(pty, drain, sizeof(drain), 10);

            if (n < 0) {
                (void)tui_pty_reap(pty);
                break;
            }
            (void)tui_pty_reap(pty);
        }
    }
}

void tui_pty_close(struct tui_pty *pty)
{
    int waited = 0;

    if (pty == NULL)
        return;

    if (pty->pid > 0 && !pty->reaped) {
        (void)tui_pty_reap(pty);
        if (!pty->reaped)
            pty_graceful_quit(pty);
    }

    if (pty->pid > 0 && !pty->reaped) {
        (void)kill(pty->pid, SIGTERM);
        while (!pty->reaped && waited < 50) {
            (void)tui_pty_reap(pty);
            if (!pty->reaped) {
                usleep(10000);
                waited++;
            }
        }
        if (!pty->reaped) {
            (void)kill(pty->pid, SIGKILL);
            while (waitpid(pty->pid, &pty->status, 0) < 0 && errno == EINTR)
                ;
            pty->reaped = 1;
        }
    }
    if (pty->master >= 0) {
        close(pty->master);
        pty->master = -1;
    }
}

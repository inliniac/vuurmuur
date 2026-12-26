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

#ifndef __VRMR_TUI_PTY_H__
#define __VRMR_TUI_PTY_H__

#include <sys/types.h>
#include <stddef.h>

struct tui_pty {
    int master;
    pid_t pid;
    int reaped;
    int status;
};

/* Spawn path with argv on a pty sized rows x cols. Returns 0 or -1. */
int tui_pty_spawn(struct tui_pty *pty, const char *path, char *const argv[],
        int rows, int cols);

/* Write all bytes to the child's terminal. Returns 0 or -1. */
int tui_pty_send(struct tui_pty *pty, const char *data, size_t len);

/* Change the pty window size (TIOCSWINSZ). The kernel delivers SIGWINCH to
 * the controlling terminal's foreground process group. Returns 0 or -1. */
int tui_pty_resize(struct tui_pty *pty, int rows, int cols);

/* Read available output. Returns >0 bytes, 0 on timeout, -1 on EOF/error. */
ssize_t tui_pty_read(
        struct tui_pty *pty, char *buf, size_t size, int timeout_ms);

/* Check for child exit without blocking. Returns 1 reaped, 0 running. */
int tui_pty_reap(struct tui_pty *pty);

/* Exit code if WIFEXITED, or -1 if signalled/not exited. */
int tui_pty_exit_code(const struct tui_pty *pty);

/* Kill if still running, reap and close the master fd. */
void tui_pty_close(struct tui_pty *pty);

#endif

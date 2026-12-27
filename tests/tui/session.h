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

#ifndef __VRMR_TUI_SESSION_H__
#define __VRMR_TUI_SESSION_H__

#include "fixture.h"
#include "pty.h"
#include "screen.h"

/* xterm application-mode key sequences (ncurses keypad(TRUE) sets smkx) */
#define TUI_UP "\x1bOA"
#define TUI_DOWN "\x1bOB"
#define TUI_RIGHT "\x1bOC"
#define TUI_LEFT "\x1bOD"
#define TUI_HOME "\x1bOH"
#define TUI_END "\x1bOF"
#define TUI_INS "\x1b[2~"
#define TUI_DEL "\x1b[3~"
#define TUI_PGUP "\x1b[5~"
#define TUI_PGDN "\x1b[6~"
#define TUI_F5 "\x1b[15~"
#define TUI_F6 "\x1b[17~"
#define TUI_F7 "\x1b[18~"
#define TUI_F8 "\x1b[19~"
#define TUI_F9 "\x1b[20~"
#define TUI_F10 "\x1b[21~"
#define TUI_F11 "\x1b[23~"
#define TUI_F12 "\x1b[24~"
#define TUI_ENTER "\r"
#define TUI_ESC "\x1b"

struct tui_session {
    struct tui_fixture fx;
    struct tui_pty pty;
    struct tui_screen scr;
    int cols;
    int rows;
    char name[64];
    char prefix[96];
    unsigned char *raw;
    size_t raw_len;
    size_t raw_cap;
};

typedef int (*tui_session_setup_fn)(const char *root);
int tui_session_start(struct tui_session *s, const char *tests_dir,
        const char *bin, int cols, int rows, const char *prefix);
int tui_session_start_setup(struct tui_session *s, const char *tests_dir,
        const char *bin, int cols, int rows, const char *prefix,
        tui_session_setup_fn setup);
void tui_session_close(struct tui_session *s);
int tui_session_resize(struct tui_session *s, int rows, int cols);

int tui_session_wait(struct tui_session *s, const char *needle,
        int timeout_ms);
void tui_session_quiet(struct tui_session *s);
int tui_session_contains(struct tui_session *s, const char *needle);
int tui_session_raw_contains(
        struct tui_session *s, const char *needle, const char *what);
int tui_session_wait_absent(
        struct tui_session *s, const char *needle, int timeout_ms);
void tui_session_send(struct tui_session *s, const char *str);

/* Wait for needle then emit one TAP assertion with the session prefix. */
int tui_session_expect(struct tui_session *s, const char *needle,
        const char *what);
int tui_session_expect_absent(struct tui_session *s, const char *needle,
        int timeout_ms, const char *what);
int tui_session_expect_occurrences(struct tui_session *s, const char *needle,
        int want, const char *what);
int tui_session_absolutely_not_contains(
        struct tui_session *s, const char *needle, const char *what);
int tui_session_expect_snapshot(struct tui_session *s, const char *tests_dir,
        const char *name, int update);
int tui_session_file_contains(struct tui_session *s, const char *relpath,
        const char *needle, const char *what);
int tui_session_file_missing(
        struct tui_session *s, const char *relpath, const char *what);
int tui_session_file_not_contains(struct tui_session *s, const char *relpath,
        const char *needle, const char *what);
int tui_session_file_count(struct tui_session *s, const char *relpath,
        const char *needle, int want, const char *what);
int tui_session_wait_exit(struct tui_session *s, int timeout_ms);

/* Navigate the main menu from Home to item index (0=Rules) and Enter. */
void tui_session_main_item(struct tui_session *s, int index);

#endif

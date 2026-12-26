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

#ifndef __VRMR_TUI_SCREEN_H__
#define __VRMR_TUI_SCREEN_H__

#include <stddef.h>

struct tui_screen {
    int rows;
    int cols;
    char **cells;
    int y;
    int x;
    int saved_y;
    int saved_x;
    int scroll_top;
    int scroll_bot;
    int autowrap;
    int insert_mode;
    int acs;
    char last_ch;
    int has_last;
    int state;
    char csi[128];
    size_t csi_len;
};

int tui_screen_init(struct tui_screen *s, int rows, int cols);
int tui_screen_resize(struct tui_screen *s, int rows, int cols);
void tui_screen_free(struct tui_screen *s);
void tui_screen_feed(struct tui_screen *s, const char *data, size_t len);
int tui_screen_contains(const struct tui_screen *s, const char *needle);

/* Canonical text grid: trailing spaces trimmed per row, trailing blank rows
 * removed, leading positions preserved. Caller frees. */
char *tui_screen_snapshot(const struct tui_screen *s);
void tui_screen_dump(const struct tui_screen *s, const char *label);

#endif

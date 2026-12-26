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

#ifndef __VRMR_UI_RECT_H__
#define __VRMR_UI_RECT_H__

/* Pure rectangle helpers for the TUI layout, independent of curses. */
struct ui_rect {
    int y;
    int x;
    int h;
    int w;
};

static inline struct ui_rect ui_rect_make(int y, int x, int h, int w)
{
    struct ui_rect r;

    r.y = y;
    r.x = x;
    r.h = h;
    r.w = w;
    return r;
}

static inline int ui_rect_fits(struct ui_rect area, int h, int w)
{
    return h > 0 && w > 0 && h <= area.h && w <= area.w;
}

static inline struct ui_rect ui_rect_inset(struct ui_rect r, int dy, int dx)
{
    struct ui_rect out = r;

    out.y += dy;
    out.x += dx;
    out.h -= 2 * dy;
    out.w -= 2 * dx;
    if (out.h < 0)
        out.h = 0;
    if (out.w < 0)
        out.w = 0;
    return out;
}

/* Center an h x w box inside area, clamping its size to the area and its
 * origin to non-negative coordinates. */
static inline struct ui_rect ui_rect_center(struct ui_rect area, int h, int w)
{
    int y = 0, x = 0;

    if (h < 0)
        h = 0;
    if (w < 0)
        w = 0;
    if (h > area.h)
        h = area.h;
    if (w > area.w)
        w = area.w;
    if (area.h > h)
        y = area.y + (area.h - h) / 2;
    else
        y = area.y;
    if (area.w > w)
        x = area.x + (area.w - w) / 2;
    else
        x = area.x;
    if (y < 0)
        y = 0;
    if (x < 0)
        x = 0;
    return ui_rect_make(y, x, h, w);
}

#endif /* __VRMR_UI_RECT_H__ */

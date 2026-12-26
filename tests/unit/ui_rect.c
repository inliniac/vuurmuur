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

#include <stdlib.h>

#include "../lib/tap.h"
#include "../../vuurmuur_conf/ui_rect.h"

int main(void)
{
    struct ui_rect area = ui_rect_make(3, 2, 24, 80);
    struct ui_rect r;

    r = ui_rect_center(area, 7, 25);
    (void)tap_int_eq("ui_rect: center y", r.y, 3 + (24 - 7) / 2);
    (void)tap_int_eq("ui_rect: center x", r.x, 2 + (80 - 25) / 2);
    (void)tap_int_eq("ui_rect: center h", r.h, 7);
    (void)tap_int_eq("ui_rect: center w", r.w, 25);

    r = ui_rect_center(area, 100, 200);
    (void)tap_int_eq("ui_rect: oversized center clamped y", r.y, 3);
    (void)tap_int_eq("ui_rect: oversized center clamped x", r.x, 2);
    (void)tap_int_eq("ui_rect: oversized center clamped h", r.h, 24);
    (void)tap_int_eq("ui_rect: oversized center clamped w", r.w, 80);

    r = ui_rect_inset(area, 1, 2);
    (void)tap_int_eq("ui_rect: inset y", r.y, 4);
    (void)tap_int_eq("ui_rect: inset x", r.x, 4);
    (void)tap_int_eq("ui_rect: inset h", r.h, 22);
    (void)tap_int_eq("ui_rect: inset w", r.w, 76);

    r = ui_rect_inset(area, 20, 50);
    (void)tap_int_eq("ui_rect: oversized inset h", r.h, 0);
    (void)tap_int_eq("ui_rect: oversized inset w", r.w, 0);

    (void)tap_int_eq("ui_rect: fits",
            ui_rect_fits(area, 24, 80) && !ui_rect_fits(area, 25, 80) &&
                    !ui_rect_fits(area, 24, 81),
            1);
    return tap_finish();
}

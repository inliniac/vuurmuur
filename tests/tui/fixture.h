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

#ifndef __VRMR_TUI_FIXTURE_H__
#define __VRMR_TUI_FIXTURE_H__

#include <limits.h>

struct tui_fixture {
    char root[PATH_MAX];
};

/* Build a sandbox from tests/cases/common/etc plus the TUI overlay in
 * tests/tui/cases/common/etc, add a fake datadir with help/vuurmuur.hlp,
 * and set the child environment (VUURMUUR_SYSCONFDIR/DATADIR/TRUSTED_UID,
 * LC_ALL=C, TERM=xterm). tests_dir is abs_srcdir. */
int tui_fixture_create(struct tui_fixture *fx, const char *tests_dir);
void tui_fixture_destroy(struct tui_fixture *fx);

#endif

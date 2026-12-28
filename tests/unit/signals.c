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

/* Tier 0: the daemon signal helpers. SIGHUP is consumed before a reload so
 * one arriving during the reload stays pending for the next iteration, and
 * SIGTERM/SIGINT set the shared shutdown flag for blocking helpers. */

#include "config.h"
#include "vuurmuur.h"
#include "main.h"

#include <signal.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    vrmr_signal_setup();

    (void)tap_int_eq("signals: no pending SIGHUP initially",
            vrmr_sighup_take(), 0);
    (void)tap_int_eq("signals: no shutdown initially",
            vrmr_shutdown_requested(), 0);

    (void)raise(SIGHUP);
    (void)tap_int_eq("signals: SIGHUP is pending once", vrmr_sighup_take(), 1);
    (void)tap_int_eq("signals: consuming SIGHUP clears it",
            vrmr_sighup_take(), 0);

    /* a SIGHUP arriving after the reload starts is not cleared by it */
    (void)tap_int_eq("signals: consume before reload", vrmr_sighup_take(), 0);
    (void)raise(SIGHUP);
    (void)tap_int_eq("signals: SIGHUP during reload stays pending",
            vrmr_sighup_take(), 1);

    /* SIGHUP is not a shutdown request */
    vrmr_signal_setup();
    (void)raise(SIGHUP);
    (void)tap_int_eq("signals: SIGHUP does not request shutdown",
            vrmr_shutdown_requested(), 0);
    (void)tap_int_eq("signals: SIGHUP does not set the shared stop flag",
            vrmr_stop_requested ? 1 : 0, 0);
    (void)tap_int_eq("signals: pending SIGHUP still readable",
            vrmr_sighup_take(), 1);

    (void)raise(SIGTERM);
    (void)tap_int_eq("signals: SIGTERM requests shutdown",
            vrmr_shutdown_requested(), 1);
    (void)tap_int_eq("signals: SIGTERM sets the shared stop flag",
            vrmr_stop_requested ? 1 : 0, 1);

    vrmr_signal_setup();
    (void)raise(SIGINT);
    (void)tap_int_eq("signals: SIGINT requests shutdown",
            vrmr_shutdown_requested(), 1);
    (void)tap_int_eq("signals: SIGINT sets the shared stop flag",
            vrmr_stop_requested ? 1 : 0, 1);

    vrmr_signal_setup();
    vrmr_test_teardown();

    return tap_finish();
}

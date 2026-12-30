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

/* Tier 0: the address gates. An address that reaches one of these is later put
 * into an ip6tables or iptables command line, so "looks like an address" is the
 * whole question, and the IPv6 side had no answer at all. */

#include "config.h"
#include "vuurmuur.h"

#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static int mac_matches(const char *value)
{
    regex_t re;
    int matched = 0;

    if (regcomp(&re, VRMR_MAC_REGEX, REG_EXTENDED) != 0)
        return (-1);
    matched = regexec(&re, value, 0, NULL, 0) == 0;
    regfree(&re);
    return (matched);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    /* the address on its own */
    (void)tap_int_eq("ipv6: an address is valid",
            vrmr_check_ipv6address(NULL, NULL, "2001:db8::1", 1), 1);
    (void)tap_int_eq("ipv6: loopback is valid",
            vrmr_check_ipv6address(NULL, NULL, "::1", 1), 1);
    (void)tap_int_eq("ipv6: all zeroes is valid",
            vrmr_check_ipv6address(NULL, NULL, "::", 1), 1);
    (void)tap_int_eq("ipv6: garbage is not valid",
            vrmr_check_ipv6address(NULL, NULL, "wobble", 1), -1);
    (void)tap_int_eq("ipv6: an empty address is not valid",
            vrmr_check_ipv6address(NULL, NULL, "", 1), -1);
    (void)tap_int_eq("ipv6: a dotted quad is not an ipv6 address",
            vrmr_check_ipv6address(NULL, NULL, "10.1.2.3", 1), -1);
    (void)tap_int_eq("ipv6: a prefix on the address is not an address",
            vrmr_check_ipv6address(NULL, NULL, "2001:db8::/64", 1), -1);

    /* what a shell would make of it */
    (void)tap_int_eq("ipv6: a command separator is not an address",
            vrmr_check_ipv6address(NULL, NULL, "2001:db8::1; rm -rf /", 1), -1);
    (void)tap_int_eq("ipv6: a netmask argument is not an address",
            vrmr_check_ipv6address(NULL, NULL, "::/0", 1), -1);

    /* belonging to a network */
    (void)tap_int_eq("ipv6: an address in the network",
            vrmr_check_ipv6address("2001:db8::", "64", "2001:db8::1", 1), 1);
    (void)tap_int_eq("ipv6: an address out of the network",
            vrmr_check_ipv6address("2001:db8::", "64", "2001:db8:1::1", 1), 0);
    (void)tap_int_eq("ipv6: a /0 network holds everything",
            vrmr_check_ipv6address("::", "0", "fe80::2", 1), 1);
    (void)tap_int_eq("ipv6: a /127 network on the right side",
            vrmr_check_ipv6address("2001:db8::", "127", "2001:db8::1", 1), 1);
    (void)tap_int_eq("ipv6: a /127 network next door",
            vrmr_check_ipv6address("2001:db8::", "127", "2001:db8::2", 1), 0);
    (void)tap_int_eq("ipv6: a network that is not an address",
            vrmr_check_ipv6address("nonsense", "64", "2001:db8::1", 1), -1);
    (void)tap_int_eq("ipv6: a cidr over 128",
            vrmr_check_ipv6address("2001:db8::", "129", "2001:db8::1", 1), -1);
    (void)tap_int_eq("ipv6: a cidr that is not a number",
            vrmr_check_ipv6address(
                    "2001:db8::", "sixty-four", "2001:db8::1", 1),
            -1);

    /* the cidr on its own, as the form writes it */
    (void)tap_int_eq("cidr: 64", vrmr_check_ipv6cidr("64"), 1);
    (void)tap_int_eq("cidr: 128 is the widest", vrmr_check_ipv6cidr("128"), 1);
    (void)tap_int_eq(
            "cidr: 0 is the whole internet", vrmr_check_ipv6cidr("0"), 1);
    (void)tap_int_eq("cidr: 129", vrmr_check_ipv6cidr("129"), -1);
    (void)tap_int_eq("cidr: negative", vrmr_check_ipv6cidr("-1"), -1);
    (void)tap_int_eq("cidr: not a number", vrmr_check_ipv6cidr("64x"), -1);
    (void)tap_int_eq("cidr: empty", vrmr_check_ipv6cidr(""), -1);

    /* the IPv4 gate, so a change here cannot quietly move it */
    (void)tap_int_eq("ipv4: an address is valid",
            vrmr_check_ipv4address(NULL, NULL, "10.1.2.3", 1), 1);
    (void)tap_int_eq("ipv4: a command separator is not an address",
            vrmr_check_ipv4address(NULL, NULL, "10.1.2.3; rm -rf /", 1), -1);
    /* inet_aton() accepted octal, hex and abbreviated forms that iptables
     * would interpret as a different address */
    (void)tap_int_eq("ipv4: octal octets are not canonical",
            vrmr_check_ipv4address(NULL, NULL, "010.0.0.1", 1), -1);
    (void)tap_int_eq("ipv4: a hex address is not canonical",
            vrmr_check_ipv4address(NULL, NULL, "0x7f000001", 1), -1);
    (void)tap_int_eq("ipv4: a three part address is not canonical",
            vrmr_check_ipv4address(NULL, NULL, "1.2.3", 1), -1);
    (void)tap_int_eq("ipv4: octal 0177 is not canonical",
            vrmr_check_ipv4address(NULL, NULL, "0177.0.0.1", 1), -1);
    (void)tap_int_eq("ipv4: an address in the network",
            vrmr_check_ipv4address("10.1.2.0", "255.255.255.0", "10.1.2.5", 1),
            1);
    (void)tap_int_eq("ipv4: an address out of the network",
            vrmr_check_ipv4address("10.1.2.0", "255.255.255.0", "10.1.3.5", 1),
            0);
    (void)tap_int_eq("ipv4: the network address of a /24",
            vrmr_check_ipv4address("10.1.2.0", "255.255.255.0", "10.1.2.0", 1),
            0);
    (void)tap_int_eq("ipv4: the broadcast address of a /24",
            vrmr_check_ipv4address("10.1.2.0", "255.255.255.0", "10.1.2.255", 1),
            0);
    (void)tap_int_eq("ipv4: the first host of a /30",
            vrmr_check_ipv4address("192.168.1.0", "255.255.255.252", "192.168.1.1", 1),
            1);
    (void)tap_int_eq("ipv4: the last host of a /30",
            vrmr_check_ipv4address("192.168.1.0", "255.255.255.252", "192.168.1.2", 1),
            1);
    (void)tap_int_eq("ipv4: the network address of a /30",
            vrmr_check_ipv4address("192.168.1.0", "255.255.255.252", "192.168.1.0", 1),
            0);
    (void)tap_int_eq("ipv4: the broadcast address of a /30",
            vrmr_check_ipv4address("192.168.1.0", "255.255.255.252", "192.168.1.3", 1),
            0);
    (void)tap_int_eq("ipv4: the network address of a /31",
            vrmr_check_ipv4address("10.0.0.0", "255.255.255.254", "10.0.0.0", 1),
            1);
    (void)tap_int_eq("ipv4: the host address of a /31",
            vrmr_check_ipv4address("10.0.0.0", "255.255.255.254", "10.0.0.1", 1),
            1);
    (void)tap_int_eq("ipv4: an address out of a /31",
            vrmr_check_ipv4address("10.0.0.0", "255.255.255.254", "10.0.0.2", 1),
            0);
    (void)tap_int_eq("ipv4: the single host of a /32",
            vrmr_check_ipv4address("10.0.0.7", "255.255.255.255", "10.0.0.7", 1),
            1);
    (void)tap_int_eq("ipv4: an address out of a /32",
            vrmr_check_ipv4address("10.0.0.7", "255.255.255.255", "10.0.0.8", 1),
            0);
    (void)tap_int_eq("ipv4: a prefix on the address is not an address",
            vrmr_check_ipv4address("10.1.2.0", "255.255.255.0", "10.1.2.5/24", 1),
            -1);
    (void)tap_int_eq("ipv4: a network that is not an address",
            vrmr_check_ipv4address("nonsense", "255.255.255.0", "10.1.2.5", 1),
            -1);
    (void)tap_int_eq("ipv4: a netmask that is not an address",
            vrmr_check_ipv4address("10.1.2.0", "nonsense", "10.1.2.5", 1),
            -1);
    /* a missing network or netmask means the membership check is skipped */
    (void)tap_int_eq("ipv4: null network checks only the address",
            vrmr_check_ipv4address(NULL, "255.255.255.0", "10.1.2.5", 1), 1);
    (void)tap_int_eq("ipv4: null netmask checks only the address",
            vrmr_check_ipv4address("10.1.2.0", NULL, "10.1.2.5", 1), 1);
    (void)tap_int_eq("ipv4: null network still rejects an invalid address",
            vrmr_check_ipv4address(NULL, "255.255.255.0", "not-an-ip", 1),
            -1);

    /* the MAC gate: only six colon separated hex octets are a MAC */
    (void)tap_int_eq("mac: lowercase hex octets are valid",
            mac_matches("aa:bb:cc:dd:ee:ff"), 1);
    (void)tap_int_eq("mac: uppercase hex octets are valid",
            mac_matches("AA:BB:CC:DD:EE:FF"), 1);
    (void)tap_int_eq("mac: mixed hex octets are valid",
            mac_matches("12:34:56:78:9a:BC"), 1);
    (void)tap_int_eq("mac: non-hex letters are not valid",
            mac_matches("zz:zz:zz:zz:zz:zz"), 0);
    (void)tap_int_eq("mac: letters beyond f are not valid",
            mac_matches("gg:hh:ii:jj:kk:ll"), 0);
    (void)tap_int_eq("mac: a short address is not valid",
            mac_matches("aa:bb:cc:dd:ee"), 0);
    (void)tap_int_eq("mac: a hyphen separator is not valid",
            mac_matches("aa-bb-cc-dd-ee-ff"), 0);
    (void)tap_int_eq("mac: trailing junk is not valid",
            mac_matches("aa:bb:cc:dd:ee:ff; rm -rf /"), 0);

    vrmr_test_teardown();

    return tap_finish();
}

AC_INIT([vuurmuur],[0.8.2])
m4_ifndef([AM_SILENT_RULES], [m4_define([AM_SILENT_RULES],[])])AM_SILENT_RULES([yes])
AC_CONFIG_SRCDIR([vuurmuur/vuurmuur.c])
AM_INIT_AUTOMAKE

AM_CONFIG_HEADER(config.h)
AC_CONFIG_MACRO_DIR([m4])

AC_USE_SYSTEM_EXTENSIONS

AC_LANG([C])
AC_PROG_CC
AC_PROG_CC_C99
LT_INIT

# ./configure --enable-werror. Only the choice is recorded here; the flags go in
# just before the output files. A dependency probe must not be compiled with
# -Werror: a compiler notice during a probe reads as a missing library.
AC_ARG_ENABLE([werror],
        [AS_HELP_STRING([--enable-werror],[treat compiler warnings as errors])],
        [vrmr_werror=$enableval],
        [vrmr_werror=no])

# sanitizer build: ./configure --with-sanitizers. Only the choice is recorded
# here; the flags go in next to --enable-werror, after every dependency probe.
AC_ARG_WITH([sanitizers],
        [AS_HELP_STRING([--with-sanitizers],[link with AddressSanitizer and UndefinedBehaviorSanitizer])],
        [vrmr_sanitizers=$withval],
        [vrmr_sanitizers=no])

AM_GNU_GETTEXT([external])
AM_GNU_GETTEXT_VERSION([0.23])

ac_build_ipv6=yes
AC_ARG_ENABLE([ipv6],
        [AS_HELP_STRING([--disable-ipv6],[disable IPv6 support])],
        [ if test "x$enableval" = "xno"; then
            ac_build_ipv6=$enableval
          fi
        ], [
            ac_build_ipv6=yes
        ] )

if test "x${ac_build_ipv6}" = "xyes"; then
    AC_DEFINE(IPV6_ENABLED, 1, [build with IPv6 support])
fi

# The standard --localedir drives both the catalog install path and the
# compiled-in lookup path, so the two cannot diverge. The define is named
# VRMR_LOCALEDIR because LOCALEDIR conflicts with intl/ in make distcheck.
CPPFLAGS="${CPPFLAGS} -DVRMR_LOCALEDIR=\"${localedir}\""

# shared dir option for rpm building; the install directories and the
# compiled-in DATADIR both come from this value so they cannot diverge
AC_ARG_WITH(shareddir,
       [  --with-shareddir=DIR  vuurmuur shared dir (default $datadir/vuurmuur)],
       [shareddir="$withval"],[shareddir="no"])

if test "$shareddir" = "no" || test "x$shareddir" = "x"; then
   shareddir='${datadir}/vuurmuur'
fi
AC_SUBST(shareddir)
CPPFLAGS="${CPPFLAGS} -DDATADIR=\"${shareddir}\""

# mnl lib
AC_ARG_WITH(libmnl_includes,
        [  --with-libmnl-includes=DIR  libmnl include directory],
        [with_libmnl_includes="$withval"],[with_libmnl_includes=no])
AC_ARG_WITH(libmnl_libraries,
        [  --with-libmnl-libraries=DIR    libmnl library directory],
        [with_libmnl_libraries="$withval"],[with_libmnl_libraries="no"])

if test "$with_libmnl_includes" != "no"; then
CPPFLAGS="${CPPFLAGS} -I${with_libmnl_includes}"
fi
AC_CHECK_HEADER(libmnl/libmnl.h,,[AC_MSG_ERROR([libmnl headers not found])])

if test "$with_libmnl_libraries" != "no"; then
LDFLAGS="${LDFLAGS}  -L${with_libmnl_libraries}"
fi

# required: include/vuurmuur.h includes libmnl/libmnl.h, so every TU needs it
AC_CHECK_LIB(mnl, mnl_socket_open, [LIBMNL_LIBS="-lmnl"], [AC_MSG_ERROR([libmnl was not found])])

# netfilter_conntrack lib
AC_ARG_WITH(libnetfilter_conntrack_includes,
        [  --with-libnetfilter_conntrack-includes=DIR  libnetfilter_conntrack include directory],
        [with_libnetfilter_conntrack_includes="$withval"],[with_libnetfilter_conntrack_includes=no])
AC_ARG_WITH(libnetfilter_conntrack_libraries,
        [  --with-libnetfilter_conntrack-libraries=DIR    libnetfilter_conntrack library directory],
        [with_libnetfilter_conntrack_libraries="$withval"],[with_libnetfilter_conntrack_libraries="no"])

if test "$with_libnetfilter_conntrack_includes" != "no"; then
CPPFLAGS="${CPPFLAGS} -I${with_libnetfilter_conntrack_includes}"
fi
AC_CHECK_HEADER(libnetfilter_conntrack/libnetfilter_conntrack.h,,[AC_MSG_ERROR([libnetfilter_conntrack headers not found])])

if test "$with_libnetfilter_conntrack_libraries" != "no"; then
LDFLAGS="${LDFLAGS}  -L${with_libnetfilter_conntrack_libraries}"
fi

AC_CHECK_LIB(netfilter_conntrack, nfct_nlmsg_parse, [LIBNETFILTER_CONNTRACK_LIBS="-lnetfilter_conntrack"], NFCONNTRACK="no")
if test "$NFCONNTRACK" = "no"; then
    echo "ERROR libnetfilter_conntrack was not found"
    exit 1
fi

# netfilter_log lib
AC_ARG_WITH(libnetfilter_log_includes,
        [  --with-libnetfilter_log-includes=DIR  libnetfilter_log include directory],
        [with_libnetfilter_log_includes="$withval"],[with_libnetfilter_log_includes=no])
AC_ARG_WITH(libnetfilter_log_libraries,
        [  --with-libnetfilter_log-libraries=DIR    libnetfilter_log library directory],
        [with_libnetfilter_log_libraries="$withval"],[with_libnetfilter_log_libraries="no"])

if test "$with_libnetfilter_log_includes" != "no"; then
CPPFLAGS="${CPPFLAGS} -I${with_libnetfilter_log_includes}"
fi
AC_CHECK_HEADER(libnetfilter_log/libnetfilter_log.h,,[AC_MSG_ERROR([libnetfilter_log headers not found])])

if test "$with_libnetfilter_log_libraries" != "no"; then
LDFLAGS="${LDFLAGS}  -L${with_libnetfilter_log_libraries}"
fi

AC_CHECK_LIB(netfilter_log, nflog_open, [LIBNETFILTER_LOG_LIBS="-lnetfilter_log"], NFLOG="no")
if test "$NFLOG" = "no"; then
    echo "ERROR libnetfilter_log was not found"
    exit 1
fi

AC_ARG_WITH(libncurses_includes,
	[  --with-libncurses-includes=DIR  libncurses includes directory],
	[with_libncurses_includes="$withval"],[with_libncurses_includes=no])

AC_ARG_WITH(libncurses_libraries,
	[  --with-libncurses-libraries=DIR  libncurses library directory],
	[with_libncurses_libraries="$withval"],[with_libncurses_libraries=no])

if test "$with_libncurses_includes" != "no"; then
	CPPFLAGS="${CPPFLAGS} -I${with_libncurses_includes}"
fi

if test "$with_libncurses_libraries" != "no"; then
	LDFLAGS="${LDFLAGS}  -L${with_libncurses_libraries}"
fi

AC_ARG_WITH(widec,
	[  --with-widec=yes|no|auto(default)  compile with widecharacter support (ncursesw)],
	[widec="$withval"],[widec=auto])

if test "$widec" = "auto"; then
	LCURS=""
	WCURS=""
	AC_CHECK_HEADERS(ncurses.h,, LCURS="no")
	AC_CHECK_HEADERS(ncursesw/ncurses.h,, WCURS="no")
	if test "$LCURS" = "no" && test "$WCURS" = "no"; then
		echo
		echo "   ERROR!  ncurses.h header not found!"
		echo "   Please install the development package of Ncurses."
		exit 1
	fi
	if test "$WCURS" != "no"; then
		CPPFLAGS="${CPPFLAGS} -DHAVE_NC_WIDE_HEADERS"
	fi

	LCURS=""
	WCURS=""
	AC_CHECK_HEADERS(panel.h,, LCURS="no")
	AC_CHECK_HEADERS(ncursesw/panel.h,, WCURS="no")
	if test "$LCURS" = "no" && test "$WCURS" = "no"; then
		echo
		echo "   ERROR!  panel.h header not found!"
		echo "   Please install the development package of Ncurses."
		exit 1
	fi

	LCURS=""
	WCURS=""
	AC_CHECK_HEADERS(menu.h,, LCURS="no")
	AC_CHECK_HEADERS(ncursesw/menu.h,, WCURS="no")
	if test "$LCURS" = "no" && test "$WCURS" = "no"; then
		echo
		echo "   ERROR!  menu.h header not found!"
		echo "   Please install the development package of Ncurses."
		exit 1
	fi

	NCURS=""
	NCURSW=""
	AC_CHECK_LIB(ncursesw,initscr,[NCURSES_LIBS="$NCURSES_LIBS -lncursesw"], NCURSW="no")
	if test "$NCURSW" = "no"; then
		AC_CHECK_LIB(ncurses,initscr,[NCURSES_LIBS="$NCURSES_LIBS -lncurses"], NCURS="no")
		if test "$NCURS" = "no" && test "$NCURSW" = "no"; then
			echo
			echo "   ERROR!  Ncurses library not found!"
			exit 1
		fi
	else
		CPPFLAGS="${CPPFLAGS} -DUSE_WIDEC"
	fi

	NCURS=""
	NCURSW=""
	AC_CHECK_LIB(menuw,new_menu,[NCURSES_LIBS="$NCURSES_LIBS -lmenuw"], NCURSW="no")
	if test "$NCURSW" = "no"; then
		AC_CHECK_LIB(menu,new_menu,, NCURS="no")
		if test "$NCURS" = "no"; then
			echo
			echo "   ERROR!  Ncurses/menu library not found!"
			exit 1
		fi
	fi

	NCURS=""
	NCURSW=""
	AC_CHECK_LIB(formw,new_form,[NCURSES_LIBS="$NCURSES_LIBS -lformw"], NCURSW="no")
	if test "$NCURSW" = "no"; then
		AC_CHECK_LIB(form,new_form,, NCURS="no")
		if test "$NCURS" = "no"; then
			echo
			echo "   ERROR!  Ncurses/form library not found!"
			exit 1
		fi
	fi

	NCURS=""
	NCURSW=""
	AC_CHECK_LIB(panelw,new_panel,[NCURSES_LIBS="$NCURSES_LIBS -lpanelw"], NCURSW="no")
	if test "$NCURSW" = "no"; then
		AC_CHECK_LIB(panel,new_panel,, NCURS="no")
		if test "$NCURS" = "no"; then
			echo
			echo "   ERROR!  Ncurses/panel library not found!"
			exit 1
		fi
	fi
elif test "$widec" = "yes"; then
	# check for normal ncurses headers as well, because some
	# distros seem to have placed the wide headers in
	# the path of the normal ones (suse 9.3)
	
	CPPFLAGS="${CPPFLAGS} -DUSE_WIDEC"

	LCURS=""
	WCURS=""
	AC_CHECK_HEADERS(ncurses.h,, LCURS="no")
	AC_CHECK_HEADERS(ncursesw/ncurses.h,, WCURS="no")
	if test "$LCURS" = "no" && test "$WCURS" = "no"; then
		echo
		echo "   ERROR!  ncurses.h header not found!"
		echo "   Please install the development package of Ncurses."
		exit 1
	fi
	if test "$WCURS" != "no"; then
		CPPFLAGS="${CPPFLAGS} -DHAVE_NC_WIDE_HEADERS"
	fi

	LCURS=""
	WCURS=""
	AC_CHECK_HEADERS(panel.h,, LCURS="no")
	AC_CHECK_HEADERS(ncursesw/panel.h,, WCURS="no")
	if test "$LCURS" = "no" && test "$WCURS" = "no"; then
		echo
		echo "   ERROR!  panel.h header not found!"
		echo "   Please install the development package of Ncurses."
		exit 1
	fi

	LCURS=""
	WCURS=""
	AC_CHECK_HEADERS(menu.h,, LCURS="no")
	AC_CHECK_HEADERS(ncursesw/menu.h,, WCURS="no")
	if test "$LCURS" = "no" && test "$WCURS" = "no"; then
		echo
		echo "   ERROR!  menu.h header not found!"
		echo "   Please install the development package of Ncurses."
		exit 1
	fi

	NCURSW=""
	AC_CHECK_LIB(ncursesw,initscr,[NCURSES_LIBS="$NCURSES_LIBS -lncursesw"], NCURSW="no")
	if test "$NCURSW" = "no"; then
		echo
		echo "   ERROR!  Ncursesw library not found!"
		exit 1
	fi

	NCURSW=""
	AC_CHECK_LIB(menuw,new_menu,[NCURSES_LIBS="$NCURSES_LIBS -lmenuw"], NCURSW="no")
	if test "$NCURSW" = "no"; then
		echo
		echo "   ERROR!  Ncursesw/menuw library not found!"
		exit 1
	fi

	NCURSW=""
	AC_CHECK_LIB(formw,new_form,[NCURSES_LIBS="$NCURSES_LIBS -lformw"], NCURSW="no")
	if test "$NCURSW" = "no"; then
		echo
		echo "   ERROR!  Ncursesw/formw library not found!"
		exit 1
	fi

	NCURSW=""
	AC_CHECK_LIB(panelw,new_panel,[NCURSES_LIBS="$NCURSES_LIBS -lpanelw"], NCURSW="no")
	if test "$NCURSW" = "no"; then
		echo
		echo "   ERROR!  Ncursesw/panelw library not found!"
		exit 1
	fi
else
	# No ncursesw. Just check for normal ncurses
	#
	#
	
	LCURS=""
	AC_CHECK_HEADERS(ncurses.h,, LCURS="no")
	if test "$LCURS" = "no"; then
		echo
		echo "   ERROR!  ncurses.h header not found!"
		echo "   Please install the development package of Ncurses."
		exit 1
	fi

	LCURS=""
	AC_CHECK_HEADERS(panel.h,, LCURS="no")
	if test "$LCURS" = "no"; then
		echo
		echo "   ERROR!  panel.h header not found!"
		echo "   Please install the development package of Ncurses."
		exit 1
	fi

	LCURS=""
	AC_CHECK_HEADERS(menu.h,, LCURS="no")
	if test "$LCURS" = "no"; then
		echo
		echo "   ERROR!  menu.h header not found!"
		echo "   Please install the development package of Ncurses."
		exit 1
	fi

	NCURS=""
	AC_CHECK_LIB(ncurses,initscr,[NCURSES_LIBS="$NCURSES_LIBS -lncurses"], NCURS="no")
	if test "$NCURS" = "no"; then
		echo
		echo "   ERROR!  Ncurses library not found!"
		exit 1
	fi

	NCURS=""
	AC_CHECK_LIB(menu,new_menu,[NCURSES_LIBS="$NCURSES_LIBS -lmenu"], NCURS="no")
	if test "$NCURS" = "no"; then
		echo
		echo "   ERROR!  Ncurses/menu library not found!"
		exit 1
	fi

	NCURS=""
	AC_CHECK_LIB(form,new_form, [NCURSES_LIBS="$NCURSES_LIBS -lform"], NCURS="no")
	if test "$NCURS" = "no"; then
		echo
		echo "   ERROR!  Ncurses/form library not found!"
		exit 1
	fi

	NCURS=""
	AC_CHECK_LIB(panel,new_panel, [NCURSES_LIBS="$NCURSES_LIBS -lpanel"], NCURS="no")
	if test "$NCURS" = "no"; then
		echo
		echo "   ERROR!  Ncurses/panel library not found!"
		exit 1
	fi
fi

LIBVUURMUUR_LDADD="../lib/libvuurmuur.la"
AC_SUBST(LIBVUURMUUR_LDADD)
# make sure vuurmuur.h is added to the includes
CPPFLAGS="-I\${top_srcdir}/include/ ${CPPFLAGS}"
AC_SUBST(LIBMNL_LIBS)
AC_SUBST(LIBNETFILTER_CONNTRACK_LIBS)
AC_SUBST(LIBNETFILTER_LOG_LIBS)
AC_SUBST(NCURSES_LIBS)

if test "x$vrmr_werror" != "xno"; then
    CFLAGS="${CFLAGS} -Wall -Wextra -Werror -Wno-unused-parameter -Wno-unused-function"
    # clang turns a toolchain notice into a hard error under -Werror on hosts
    # holding several gcc installs. Demote it, but only where the compiler
    # accepts the demotion while -Werror is in force, so an unknown option
    # cannot quietly reappear as an error on every translation unit.
    vrmr_save_CFLAGS="$CFLAGS"
    CFLAGS="$CFLAGS -Wno-error=gcc-install-dir-libstdcxx"
    AC_MSG_CHECKING([whether the compiler takes -Wno-error=gcc-install-dir-libstdcxx])
    AC_COMPILE_IFELSE([AC_LANG_SOURCE([int main(void) { return 0; }])],
            [AC_MSG_RESULT([yes])],
            [AC_MSG_RESULT([no])
             CFLAGS="$vrmr_save_CFLAGS"])
fi

# Appended, never a CFLAGS replacement, so the optimisation defaults survive.
# The probe sees only the sanitizer flags: a compiler that cannot link them must
# fail here rather than through whatever --enable-werror added to CFLAGS, and
# the dependency probes above must not be compiled or linked with sanitizers on,
# for the same reason they must not be compiled with -Werror.
if test "x$vrmr_sanitizers" != "xno" && test "x$vrmr_sanitizers" != "x"; then
    vrmr_san_flags="-fsanitize=address,undefined -fno-omit-frame-pointer"
    vrmr_san_keep_CFLAGS="$CFLAGS"
    vrmr_san_keep_LDFLAGS="$LDFLAGS"
    CFLAGS="$vrmr_san_flags"
    LDFLAGS="$vrmr_san_flags"
    AC_LINK_IFELSE([AC_LANG_PROGRAM], [],
            [AC_MSG_ERROR([the compiler cannot link with the sanitizers])])
    CFLAGS="$vrmr_san_keep_CFLAGS $vrmr_san_flags"
    LDFLAGS="$vrmr_san_keep_LDFLAGS $vrmr_san_flags"
fi

AC_CONFIG_FILES([Makefile include/Makefile lib/Makefile lib/textdir/Makefile
        vuurmuur/Makefile vuurmuur_log/Makefile vuurmuur_conf/Makefile
        po/Makefile.in
        vuurmuur_script/Makefile scripts/Makefile services/Makefile
        config/Makefile man/Makefile man/en/Makefile man/ru/Makefile
        debian/Makefile help/Makefile doc/Makefile tests/Makefile])
AC_OUTPUT


METASOURCES = AUTO
# The conntrack record decoder: no main() here, so a test can link it.
noinst_LTLIBRARIES = libvuurmuur_log_conv.la
libvuurmuur_log_conv_la_SOURCES = conntrack.c conntrack.h
libvuurmuur_log_conv_la_LIBADD = $(LIBVUURMUUR_LDADD) $(LIBMNL_LIBS) $(LIBNETFILTER_CONNTRACK_LIBS)

bin_PROGRAMS = vuurmuur_log

vuurmuur_log_SOURCES = \
logfile.c logfile.h \
nflog.c nflog.h \
stats.c stats.h \
vuurmuur_ipc.c vuurmuur_ipc.h \
vuurmuur_log.c vuurmuur_log.h

vuurmuur_log_LDADD = libvuurmuur_log_conv.la $(LIBVUURMUUR_LDADD) $(NFNETLINK_LIBS) $(LIBNETFILTER_LOG_LIBS) $(LIBMNL_LIBS) $(LIBNETFILTER_CONNTRACK_LIBS)
noinst_HEADERS = vuurmuur_log.h conntrack.h logfile.h stats.h nflog.h vuurmuur_ipc.h


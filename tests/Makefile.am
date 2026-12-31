# subdir-objects: the programs here take sources from unit/, gen/ and lib/, and
# without it automake puts every .o in tests/, where the first repeated basename
# would collide
AUTOMAKE_OPTIONS = foreign 1.4 subdir-objects

AM_CFLAGS = -I$(top_srcdir)/include -I$(top_srcdir)/lib -I$(top_srcdir)/vuurmuur \
	-I$(srcdir)/lib

check_PROGRAMS = unit/rules-parse unit/rules-options unit/lineread gen/ruleset

unit_rules_parse_SOURCES = lib/tap.c lib/tap.h lib/vrmr_test.c lib/vrmr_test.h \
	unit/rules_parse.c
unit_rules_parse_LDADD = $(LIBVUURMUUR_LDADD)

unit_rules_options_SOURCES = lib/tap.c lib/tap.h lib/vrmr_test.c lib/vrmr_test.h \
	unit/rules_options.c
unit_rules_options_LDADD = $(LIBVUURMUUR_LDADD)

# only literal firewall/firewall(any) are the pseudo-zone; a host named
# firewall2.home.lan validates, resolves and checks ACTIVE normally
unit_firewall_name_SOURCES = unit/firewall_name.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_firewall_name_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/firewall-name

unit_ifstats_SOURCES = unit/ifstats.c lib/tap.c lib/tap.h lib/vrmr_test.c \
	lib/vrmr_test.h lib/sandbox.c lib/sandbox.h
unit_ifstats_LDADD = $(top_builddir)/vuurmuur/libvuurmuur_engine.la \
	$(LIBVUURMUUR_LDADD) $(top_builddir)/lib/libvuurmuur.la

check_PROGRAMS += unit/ifstats

unit_traffic_SOURCES = unit/traffic.c lib/tap.c lib/tap.h lib/vrmr_test.c \
	lib/vrmr_test.h
unit_traffic_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/traffic

unit_markers_SOURCES = unit/markers.c lib/tap.c lib/tap.h lib/vrmr_test.c \
	lib/vrmr_test.h lib/sandbox.c lib/sandbox.h
unit_markers_LDADD = $(top_builddir)/vuurmuur/libvuurmuur_engine.la \
	$(LIBVUURMUUR_LDADD) $(top_builddir)/lib/libvuurmuur.la

check_PROGRAMS += unit/markers

unit_lineread_SOURCES = unit/lineread.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_lineread_LDADD = $(LIBVUURMUUR_LDADD)

# the log record decoder and formatter: no sandbox, but it reads the goldens
# for the prefixes the emitter actually writes
unit_logrecord_SOURCES = unit/logrecord.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_logrecord_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/logrecord

# the NFLOG packet decoder: crafted IPv4/IPv6 and hardware headers against
# the real createlogrule_callback(), with the nflog API stubbed out
unit_nflog_bounds_SOURCES = unit/nflog_bounds.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_nflog_bounds_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/nflog-bounds

# the NFLOG receive path: buffer size, truncation reporting and transient
# recv errors against the real readnflog(), with recv and the API stubbed out
unit_nflog_recv_SOURCES = unit/nflog_recv.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_nflog_recv_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/nflog-recv

# the vuurmuur_log per-record counter updates, compiled from the real stats.c
# because the program's sources are not in a library
unit_stats_SOURCES = unit/stats.c lib/tap.c lib/tap.h
unit_stats_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/stats
unit_lognames_SOURCES = unit/lognames.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_lognames_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/lognames

unit_linkedlist_SOURCES = unit/linkedlist.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_linkedlist_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/linkedlist

unit_conntrack_SOURCES = unit/conntrack.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_conntrack_LDADD = $(top_builddir)/vuurmuur_log/libvuurmuur_log_conv.la \
	$(LIBVUURMUUR_LDADD) $(top_builddir)/lib/libvuurmuur.la

check_PROGRAMS += unit/conntrack

unit_conn_rates_SOURCES = unit/conn_rates.c lib/tap.c lib/tap.h
unit_conn_rates_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/conn-rates

unit_mark2str_SOURCES = unit/mark2str.c lib/tap.c lib/tap.h
unit_mark2str_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/mark2str

# runtime properties of rule generation: staged/validated load_ruleset(),
# legacy bash chain preservation and the connmark capability fallback
unit_rules_runtime_SOURCES = unit/rules_runtime.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h lib/sandbox.c lib/sandbox.h
unit_rules_runtime_LDADD = \
	$(top_builddir)/vuurmuur/libvuurmuur_engine.la \
	$(top_builddir)/lib/libvuurmuur.la \
	$(LIBINTL)

check_PROGRAMS += unit/rules-runtime

# tier 1: drives the split-out engine over a fixture tree
gen_ruleset_SOURCES = lib/tap.c lib/tap.h lib/vrmr_test.c lib/vrmr_test.h \
	lib/sandbox.c lib/sandbox.h gen/ruleset.c
gen_ruleset_LDADD = \
	$(top_builddir)/vuurmuur/libvuurmuur_engine.la \
	$(top_builddir)/lib/libvuurmuur.la \
	$(LIBINTL)

unit_rule_errors_SOURCES = unit/rule_errors.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h lib/sandbox.c lib/sandbox.h
unit_rule_errors_LDADD = $(top_builddir)/vuurmuur/libvuurmuur_engine.la \
	$(LIBVUURMUUR_LDADD) $(top_builddir)/lib/libvuurmuur.la

check_PROGRAMS += unit/rule-errors

unit_exec_status_SOURCES = unit/exec_status.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_exec_status_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/exec-status

unit_configfile_SOURCES = unit/configfile.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_configfile_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/configfile

unit_env_SOURCES = unit/env.c lib/tap.c lib/tap.h
unit_env_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/env

# tier TUI smoke: real vuurmuur_conf on a fixture pty, 80x24 and 135x40
tui_conf_smoke_SOURCES = tui/conf_smoke.c tui/pty.c tui/pty.h \
	tui/screen.c tui/screen.h tui/fixture.c tui/fixture.h \
	lib/tap.c lib/tap.h
tui_conf_smoke_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += tui/conf-smoke

tui_conf_windows_SOURCES = tui/conf_windows.c tui/session.c tui/session.h \
	tui/pty.c tui/pty.h tui/screen.c tui/screen.h tui/fixture.c \
	tui/fixture.h lib/tap.c lib/tap.h
tui_conf_windows_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += tui/conf-windows

tui_pty_resize_SOURCES = tui/pty_resize.c tui/pty.c tui/pty.h \
	tui/screen.c tui/screen.h lib/tap.c lib/tap.h
tui_pty_resize_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += tui/pty-resize

tui_conf_modals_SOURCES = tui/conf_modals.c tui/session.c tui/session.h \
	tui/pty.c tui/pty.h tui/screen.c tui/screen.h tui/fixture.c \
	tui/fixture.h lib/tap.c lib/tap.h
tui_conf_modals_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += tui/conf-modals

tui_conf_resize_SOURCES = tui/conf_resize.c tui/session.c tui/session.h \
	tui/pty.c tui/pty.h tui/screen.c tui/screen.h tui/fixture.c \
	tui/fixture.h lib/tap.c lib/tap.h
tui_conf_resize_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += tui/conf-resize

unit_ui_rect_SOURCES = unit/ui_rect.c lib/tap.c lib/tap.h
unit_ui_rect_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/ui-rect

# tier 2 CLI: real vuurmuur_script against the common sandbox fixture
script_script_cli_SOURCES = script/script.c tui/fixture.c tui/fixture.h \
	lib/tap.c lib/tap.h
script_script_cli_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += script/script-cli

unit_max_permission_SOURCES = unit/max_permission.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_max_permission_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/max-permission

# config validation: fatal errors survive unrelated warnings, broken LOGDIR is
# fatal, CHECK_IPV6 defaults on/parses, and load_plugin rejects empty names
unit_config_init_SOURCES = unit/config_init.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_config_init_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/config-init

# the vuurmuur.conf / vuurmuur_conf.conf writers: write failures, symlinks and
# new-file permissions are handled atomically
unit_config_write_SOURCES = unit/config_write.c \
	$(top_srcdir)/vuurmuur_conf/config.c \
	lib/tap.c lib/tap.h lib/vrmr_test.c lib/vrmr_test.h
unit_config_write_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/config-write

unit_port_range_SOURCES = unit/portrange.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_port_range_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/port-range

unit_devicename_SOURCES = unit/devicename.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_devicename_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/devicename

unit_ipaddr_SOURCES = unit/ipaddr.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_ipaddr_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/ipaddr

unit_range_strcpy_SOURCES = unit/range_strcpy.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_range_strcpy_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/range-strcpy

unit_textdir_group_list_SOURCES = unit/textdir_group_list.c lib/tap.c \
	lib/tap.h lib/vrmr_test.c lib/vrmr_test.h
unit_textdir_group_list_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/textdir-group-list

# a backend that stops answering, so the short read cannot pass as end of file
unit_blocklist_read_SOURCES = unit/blocklist_read.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_blocklist_read_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/blocklist-read

# the pidfile check: malformed contents must never look like a live process
unit_pidfile_SOURCES = unit/pidfile.c lib/tap.c lib/tap.h lib/vrmr_test.c \
	lib/vrmr_test.h
unit_pidfile_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/pidfile

# script_apply(): a daemon still below 100% must not fail the reload
unit_script_apply_SOURCES = unit/script_apply.c \
	$(top_srcdir)/vuurmuur_script/script_apply.c lib/tap.c lib/tap.h
unit_script_apply_LDADD = $(LIBVUURMUUR_LDADD)
unit_script_apply_LDFLAGS = -Wl,--wrap=vrmr_shm_lock

check_PROGRAMS += unit/script-apply

# script_list_devices(): socket/ioctl failures must fail, and per-interface
# buffers must not leak between entries
unit_script_devices_SOURCES = unit/script_devices.c \
	$(top_srcdir)/vuurmuur_script/script_dev.c lib/tap.c lib/tap.h
unit_script_devices_LDADD = $(LIBVUURMUUR_LDADD)
unit_script_devices_LDFLAGS = -Wl,--wrap=socket -Wl,--wrap=ioctl \
	-Wl,--wrap=__ioctl_time64

check_PROGRAMS += unit/script-devices

# the IPC semaphore: SEM_UNDO survives a killed holder, EINTR does not spin
unit_shm_lock_SOURCES = unit/shm_lock.c lib/tap.c lib/tap.h
unit_shm_lock_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/shm-lock

# vuurmuur_log's ACK wait has to stop when shutdown is requested
unit_ipc_sync_SOURCES = unit/ipc_sync.c \
	$(top_srcdir)/vuurmuur_log/vuurmuur_ipc.c \
	lib/tap.c lib/tap.h lib/vrmr_test.c lib/vrmr_test.h
unit_ipc_sync_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/ipc-sync

# vuurmuur_log ipc_setup: id 0 is a valid SysV segment and must not be retried
unit_ipc_shmid_SOURCES = unit/ipc_shmid.c \
	$(top_srcdir)/vuurmuur_log/vuurmuur_ipc.c \
	lib/tap.c lib/tap.h lib/vrmr_test.c lib/vrmr_test.h
unit_ipc_shmid_LDADD = $(LIBVUURMUUR_LDADD)
unit_ipc_shmid_LDFLAGS = -Wl,--wrap=shmget -Wl,--wrap=shmat -Wl,--wrap=shmctl \
	-Wl,--wrap=__shmctl64 -Wl,--wrap=shmdt -Wl,--wrap=semget

check_PROGRAMS += unit/ipc-shmid

# iptables capability probing: exec path vs argv[0], /proc precedence,
# the assume-yes fallback and missing-raw diagnostics
unit_iptcap_SOURCES = unit/iptcap.c lib/tap.c lib/tap.h lib/vrmr_test.c \
	lib/vrmr_test.h
unit_iptcap_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/iptcap

unit_network_lookup_SOURCES = unit/network_lookup.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_network_lookup_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/network-lookup

unit_interface_rule_SOURCES = unit/interface_rule.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_interface_rule_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/interface-rule

unit_interface_check_SOURCES = unit/interface_check.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_interface_check_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/interface-check

unit_rules_chains_SOURCES = unit/rules_chains.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_rules_chains_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/rules-chains

unit_textdir_rename_SOURCES = unit/textdir_rename.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_textdir_rename_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/textdir-rename

# conntrack_read() drains a bounded batch instead of one datagram per pass
unit_conntrack_drain_SOURCES = unit/conntrack_drain.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_conntrack_drain_LDADD = $(LIBVUURMUUR_LDADD) \
	$(LIBNETFILTER_CONNTRACK_LIBS)

check_PROGRAMS += unit/conntrack-drain

# daemon signal helpers: SIGHUP is consumed before reload work so a later
# SIGHUP stays pending; SIGTERM/SIGINT set the shared stop flag
unit_signals_SOURCES = unit/signals.c lib/tap.c lib/tap.h lib/vrmr_test.c \
	lib/vrmr_test.h
unit_signals_LDADD = $(top_builddir)/vuurmuur/libvuurmuur_engine.la \
	$(LIBVUURMUUR_LDADD) $(top_builddir)/lib/libvuurmuur.la

check_PROGRAMS += unit/signals

# tier 1 reload semantics over the sandbox corpus: deleted objects, validation
# deactivation, protect rule changes, failed backend reload and empty rules
unit_reload_SOURCES = unit/reload.c lib/tap.c lib/tap.h lib/vrmr_test.c \
	lib/vrmr_test.h lib/sandbox.c lib/sandbox.h
unit_reload_LDADD = $(top_builddir)/vuurmuur/libvuurmuur_engine.la \
	$(LIBVUURMUUR_LDADD) $(top_builddir)/lib/libvuurmuur.la

check_PROGRAMS += unit/reload

# vuurmuur_log reload uses the checked loaders so dynamic addresses resolve
unit_log_reload_SOURCES = unit/log_reload.c \
	$(top_srcdir)/vuurmuur_log/state.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h lib/sandbox.c lib/sandbox.h
unit_log_reload_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/log-reload

# startup handling: -c applies before the first load; a failed blocklist load
# is fatal and leaves no partial list
unit_startup_SOURCES = unit/startup.c lib/tap.c lib/tap.h lib/vrmr_test.c \
	lib/vrmr_test.h lib/sandbox.c lib/sandbox.h
unit_startup_LDADD = $(top_builddir)/vuurmuur/libvuurmuur_engine.la \
	$(LIBVUURMUUR_LDADD) $(top_builddir)/lib/libvuurmuur.la

check_PROGRAMS += unit/startup

# a rules read that fails part way is not a short ruleset
unit_rules_read_stopped_SOURCES = unit/rules_read_stopped.c lib/tap.c \
	lib/tap.h lib/vrmr_test.c lib/vrmr_test.h
unit_rules_read_stopped_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/rules-read-stopped

# the textdir writer: a failed write leaves the object intact and reports -1
unit_textdir_tell_SOURCES = unit/textdir_tell.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_textdir_tell_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/textdir-tell

# an abandoned multi ask must not leave the next object reading the old file
unit_textdir_ask_SOURCES = unit/textdir_ask.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_textdir_ask_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/textdir-ask

# a failed textdir open must leave the backend closed and no regex behind
unit_textdir_open_SOURCES = unit/textdir_open.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_textdir_open_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/textdir-open

# a failed add must remove its file and the directories the call created
unit_textdir_add_SOURCES = unit/textdir_add.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_textdir_add_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/textdir-add

# service/interface names: 31 characters fit the 32-byte buffers, 32 do not
unit_textdir_names_SOURCES = unit/textdir_names.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_textdir_names_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/textdir-names

# tell and ask serialize on the textdir root lock instead of racing
unit_textdir_lock_SOURCES = unit/textdir_lock.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_textdir_lock_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/textdir-lock

# hash printing is bounded by the row count and services hash errors are < 0
# hash.c and linkedlist.c are compiled from source so --wrap=malloc applies to
# the allocations the services hash makes, not just to the test's own
unit_hash_SOURCES = unit/hash.c $(top_srcdir)/lib/hash.c \
	$(top_srcdir)/lib/linkedlist.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_hash_LDADD = $(LIBVUURMUUR_LDADD)
unit_hash_LDFLAGS = -Wl,--wrap=malloc

check_PROGRAMS += unit/hash

# failed regex setup leaves a state deinit can release; failed init survives.
# libvuurmuur.c is compiled from source so --wrap=regcomp reaches vrmr_regex_setup
unit_regex_init_SOURCES = unit/regex_init.c \
	lib/tap.c lib/tap.h
unit_regex_init_LDADD = $(LIBVUURMUUR_LDADD) -ldl
unit_regex_init_LDFLAGS = -Wl,--export-dynamic

check_PROGRAMS += unit/regex-init

unit_proc_SOURCES = unit/proc.c lib/tap.c lib/tap.h lib/vrmr_test.c \
	lib/vrmr_test.h
unit_proc_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/proc

unit_logfile_perms_SOURCES = unit/logfile_perms.c \
	$(top_srcdir)/vuurmuur_log/logfile.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_logfile_perms_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/logfile-perms

# membership mutators keep the live list and refcounts unchanged on save failure
unit_zones_membership_SOURCES = unit/zones_membership.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_zones_membership_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/zones-membership

# VIA= effective interface resolution (direct + transitive, dedup, cycles)
unit_via_interfaces_SOURCES = unit/via_interfaces.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_via_interfaces_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/via-interfaces

# network RULE parser/analyzer: only protect and accept are supported
unit_network_rule_SOURCES = unit/network_rule.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h
unit_network_rule_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/network-rule

# exported vrmr_load() propagates interface load failures and cleans up
unit_vrmr_load_SOURCES = unit/vrmr_load.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h lib/sandbox.c lib/sandbox.h
unit_vrmr_load_LDADD = $(top_builddir)/vuurmuur/libvuurmuur_engine.la \
	$(LIBVUURMUUR_LDADD) $(top_builddir)/lib/libvuurmuur.la

check_PROGRAMS += unit/vrmr-load

# malformed backend values degrade one object instead of aborting the load
unit_config_robustness_SOURCES = unit/config_robustness.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h lib/sandbox.c lib/sandbox.h
unit_config_robustness_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/config-robustness

# vrmr_rules_file_open() removes its lock when the rules file open fails
unit_rules_lock_SOURCES = unit/rules_lock.c lib/tap.c lib/tap.h \
	lib/vrmr_test.c lib/vrmr_test.h lib/sandbox.c lib/sandbox.h
unit_rules_lock_LDADD = $(LIBVUURMUUR_LDADD)

check_PROGRAMS += unit/rules-lock

# automake does not export srcdir to test programs, and the binaries live under
# the libtool wrapper: the .sh finds the fixtures and execs the program
AM_TESTS_ENVIRONMENT = abs_srcdir="$(abs_srcdir)"; export abs_srcdir; \
	abs_top_builddir="$(abs_top_builddir)"; export abs_top_builddir; \
	VUURMUUR_BIN="$(abs_top_builddir)/vuurmuur/vuurmuur"; export VUURMUUR_BIN; \
	VUURMUUR_LOG_BIN="$(abs_top_builddir)/vuurmuur_log/vuurmuur_log"; export VUURMUUR_LOG_BIN; \
	VUURMUUR_CONF_BIN="$(abs_top_builddir)/vuurmuur_conf/vuurmuur_conf"; export VUURMUUR_CONF_BIN; \
	VUURMUUR_SCRIPT_BIN="$(abs_top_builddir)/vuurmuur_script/vuurmuur_script"; export VUURMUUR_SCRIPT_BIN; \
	VUURMUUR_BIN="$(abs_top_builddir)/vuurmuur/vuurmuur"; export VUURMUUR_BIN; \
	VUURMUUR_LOG_BIN="$(abs_top_builddir)/vuurmuur_log/vuurmuur_log"; export VUURMUUR_LOG_BIN; \
	UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"; export UBSAN_OPTIONS;

TESTS = unit/rules-parse unit/rules-options unit/firewall-name unit/lineread \
	unit/rule-errors \
	unit/ifstats unit/traffic unit/markers unit/exec-status unit/configfile unit/env \
	unit/max-permission unit/port-range unit/devicename unit/ipaddr \
	unit/range-strcpy unit/textdir-group-list unit/blocklist-read \
	unit/textdir-tell unit/proc unit/nflog-bounds unit/nflog-recv unit/logrecord \
	unit/lognames unit/linkedlist unit/conntrack unit/conn-rates unit/ui-rect \
	unit/mark2str unit/logfile-perms unit/textdir-ask unit/stats \
	unit/textdir-open unit/textdir-add unit/textdir-names unit/textdir-lock \
	unit/hash unit/regex-init \
	unit/rules-read-stopped unit/zones-membership unit/pidfile unit/shm-lock \
	unit/via-interfaces \
	unit/script-apply unit/script-devices unit/ipc-sync unit/signals unit/reload unit/log-reload \
	unit/startup unit/rules-runtime \
	unit/config-init unit/config-write unit/ipc-shmid unit/network-rule \
	unit/vrmr-load unit/config-robustness unit/rules-lock \
	unit/iptcap unit/conntrack-drain unit/network-lookup unit/interface-rule \
	unit/interface-check unit/rules-chains unit/textdir-rename \
	tui/conf-smoke tui/conf-windows tui/conf-modals tui/conf-resize \
	tui/pty-resize script/script-cli gen/ruleset.sh gen/help-coverage.sh \
	gen/docs-consistency.sh gen/build-manifest.sh gen/installer-cli.sh \
	gen/help-encoding.sh gen/list-devices-failure.sh \
	gen/ruleset-harness.sh gen/po-formats.sh \
	gen/searchlog.sh gen/config-setup.sh gen/wizard.sh gen/init-scripts.sh \
	gen/man-encoding.sh gen/package-rpm.sh gen/cli-options.sh \
	script/vuurmuur-log-cli.sh script/vuurmuur-bash-cli.sh

EXTRA_DIST = DESIGN.md unit/README tui/README script/README gen/ruleset.sh gen/help-coverage.sh \
	gen/docs-consistency.sh gen/build-manifest.sh gen/installer-cli.sh \
	gen/help-encoding.sh gen/list-devices-failure.sh \
	gen/ruleset-harness.sh gen/po-formats.sh \
	gen/searchlog.sh gen/config-setup.sh gen/wizard.sh gen/init-scripts.sh \
	gen/man-encoding.sh gen/package-rpm.sh gen/cli-options.sh \
	script/vuurmuur-log-cli.sh script/vuurmuur-bash-cli.sh \
	cases/common/etc/state/interfaces/dmz.conf \
	cases/common/etc/state/interfaces/lan.conf \
	cases/common/etc/state/services/http \
	cases/common/etc/state/zones/dmz/networks/dmznet/network.config \
	cases/common/etc/state/zones/dmz/zone.config \
	cases/common/etc/state/zones/lan/networks/home/network.config \
	cases/common/etc/state/zones/lan/zone.config \
	cases/common/etc/vuurmuur/config.conf \
	cases/common/etc/vuurmuur/plugins/textdir.conf \
	cases/empty/etc/state/rules/rules.conf \
	cases/empty/etc/state/services/icmp3 \
	cases/empty/etc/state/services/icmp3code0 \
	cases/counters/etc/state/rules/rules.conf \
	cases/customchain/etc/state/rules/rules.conf \
	cases/portproto/etc/state/rules/rules.conf \
	cases/portproto/etc/state/services/sctp80 \
	cases/dynamic/etc/state/interfaces/lan.conf \
	cases/dynamic/etc/state/rules/rules.conf \
	cases/dynamic-case/etc/state/interfaces/lan.conf \
	cases/dynamic-case/etc/state/rules/rules.conf \
	cases/dyndown/etc/state/interfaces/lan.conf \
	cases/dyndown/etc/state/rules/rules.conf \
	cases/icmp6ds/etc/state/interfaces/dmz.conf \
	cases/icmp6ds/etc/state/interfaces/lan.conf \
	cases/icmp6ds/etc/state/rules/rules.conf \
	cases/icmp6ds/etc/state/services/icmp6echo \
	cases/icmp6ds/etc/state/zones/dmz/networks/dmznet/network.config \
	cases/icmp6ds/etc/state/zones/lan/networks/home/network.config \
	cases/ipv6v4only/etc/state/interfaces/lan.conf \
	cases/ipv6v4only/etc/state/interfaces/dmz.conf \
	cases/ipv6v4only/etc/state/rules/rules.conf \
	cases/ipv6v4only/etc/state/zones/dmz/networks/dmznet/network.config \
	cases/ipv6v4only/etc/state/zones/lan/networks/home/hosts/h4.host \
	cases/ipv6v4only/etc/state/zones/lan/networks/home/hosts/h6.host \
	cases/ipv6v4only/etc/state/zones/lan/networks/home/groups/g4.group \
	cases/ipv6nocidr/etc/state/interfaces/lan.conf \
	cases/ipv6nocidr/etc/state/interfaces/dmz.conf \
	cases/ipv6nocidr/etc/state/rules/rules.conf \
	cases/ipv6nocidr/etc/state/zones/lan/networks/home/network.config \
	cases/ipv6nocidr/etc/state/zones/dmz/networks/dmznet/network.config \
	cases/ipv6badaddr/etc/state/interfaces/lan.conf \
	cases/ipv6badaddr/etc/state/interfaces/dmz.conf \
	cases/ipv6badaddr/etc/state/rules/rules.conf \
	cases/ipv6dyn/etc/state/interfaces/lan.conf \
	cases/ipv6dyn/etc/state/interfaces/dmz.conf \
	cases/ipv6dyn/etc/state/rules/rules.conf \
	cases/ipv6badaddr/etc/state/zones/lan/networks/home/network.config \
	cases/ipv6badaddr/etc/state/zones/lan/networks/home/hosts/bad.host \
	cases/ipv6badaddr/etc/state/zones/lan/networks/home/hosts/outside.host \
	cases/ipv6badaddr/etc/state/zones/lan/networks/home/hosts/good.host \
	cases/ipv6badaddr/etc/state/zones/dmz/networks/dmznet/network.config \
	cases/ipv6badnet/etc/state/interfaces/lan.conf \
	cases/ipv6badnet/etc/state/interfaces/dmz.conf \
	cases/ipv6badnet/etc/state/rules/rules.conf \
	cases/ipv6badnet/etc/state/zones/lan/networks/home/network.config \
	cases/ipv6badnet/etc/state/zones/dmz/networks/dmznet/network.config \
	$(wildcard $(srcdir)/cases/*/net/*.txt) \
	$(wildcard $(srcdir)/cases/common/iptables/*.txt) \
	$(wildcard $(srcdir)/cases/*/iptables/*.txt) \
	$(wildcard $(srcdir)/unit/fixtures/*/iptables/*.txt) \
	cases/options/etc/state/rules/rules.conf \
	cases/protect/etc/state/interfaces/lan.conf \
	cases/protect/etc/state/rules/rules.conf \
	cases/shaping/etc/state/interfaces/lan.conf \
	cases/shaping/etc/state/rules/rules.conf \
	cases/shaping-nodev/etc/state/interfaces/lan.conf \
	cases/shaping-nodev/etc/state/rules/rules.conf \
	cases/shaping-helper/etc/state/interfaces/lan.conf \
	cases/shaping-helper/etc/state/services/ftp \
	cases/shaping-helper/etc/state/rules/rules.conf \
	cases/shaping-oneway/etc/state/interfaces/lan.conf \
	cases/shaping-oneway/etc/state/interfaces/dmz.conf \
	cases/shaping-oneway/etc/state/rules/rules.conf \
	cases/bw_unit/etc/state/interfaces/lan.conf \
	cases/bw_unit/etc/state/interfaces/dmz.conf \
	cases/bw_unit/etc/state/rules/rules.conf \
	cases/nat_ports/etc/state/services/rtcp \
	cases/nat_ports/etc/state/rules/rules.conf \
	cases/nat_ports/etc/state/zones/lan/networks/home/hosts/h10.host \
	cases/bad_mac/etc/state/rules/rules.conf \
	cases/bad_mac/etc/state/zones/lan/networks/home/hosts/hbad.host \
	cases/bad_mac/etc/state/zones/lan/networks/home/hosts/hgood.host \
	cases/protect_invalid/etc/state/interfaces/lan.conf \
	cases/protect_invalid/etc/state/rules/rules.conf \
	cases/protect_invalid/etc/state/zones/lan/networks/home/network.config \
	cases/baddevice/etc/state/interfaces/lan.conf \
	cases/baddevice/etc/state/rules/rules.conf \
	cases/badaddress/etc/state/interfaces/lan.conf \
	cases/badaddress/etc/state/interfaces/dmz.conf \
	cases/simple/etc/state/rules/rules.conf \
	cases/nflogaction/etc/state/rules/rules.conf \
	cases/nflog_prefix/etc/state/rules/rules.conf \
	cases/chain_wrong_action/etc/state/rules/rules.conf \
	cases/dupdev/etc/state/interfaces/lan.conf \
	cases/dupdev/etc/state/interfaces/dmz.conf \
	cases/dupdev/etc/state/rules/rules.conf \
	cases/blocklist6/etc/state/rules/blocklist.conf \
	cases/blocklist6/etc/state/rules/rules.conf \
	cases/portfw_any/etc/state/rules/rules.conf \
	cases/portfw_any/etc/state/services/dccp80 \
	cases/portfw_any/etc/state/services/icmp8 \
	cases/portfw_any/etc/state/services/sctp80 \
	cases/portfw_any/etc/state/zones/lan/networks/home/hosts/h10.host \
	cases/virtspoof/etc/state/interfaces/lan0.conf \
	cases/virtspoof/etc/state/interfaces/lan1.conf \
	cases/virtspoof/etc/state/rules/rules.conf \
	cases/virtspoof/etc/state/zones/lan/networks/dyn/network.config \
	cases/virtspoof/etc/state/zones/lan/networks/virt/network.config \
	cases/bcastservice/etc/state/services/bcast \
	cases/bcastservice/etc/state/rules/rules.conf \
	cases/bcastdst/etc/state/services/dns \
	cases/bcastdst/etc/state/rules/rules.conf \
	cases/ipv6any/etc/state/rules/rules.conf \
	cases/redirany/etc/state/rules/rules.conf \
	cases/virtdst/etc/state/interfaces/lan.conf \
	cases/virtdst/etc/state/interfaces/dmz.conf \
	cases/virtdst/etc/state/rules/rules.conf \
	cases/virtdst/etc/state/zones/lan/networks/home/network.config \
	cases/virtdst/etc/state/zones/dmz/networks/dmznet/network.config \
	cases/via-inactive-target/etc/state/interfaces/wan.conf \
	cases/via-inactive-target/etc/state/rules/rules.conf \
	cases/via-inactive-target/etc/state/zones/inet/zone.config \
	cases/via-inactive-target/etc/state/zones/inet/networks/transit/network.config \
	cases/via-inactive-target/etc/state/zones/lan/networks/child/network.config \
	cases/via-network/etc/state/interfaces/wan.conf \
	cases/via-network/etc/state/rules/rules.conf \
	cases/via-network/etc/state/zones/inet/zone.config \
	cases/via-network/etc/state/zones/inet/networks/modem/network.config \
	cases/via-network/etc/state/zones/inet/networks/world/network.config \
	cases/via-network/etc/state/zones/inet/networks/aa-child/network.config \
	cases/via-network/etc/state/zones/inet/networks/zz-transit/network.config \
	cases/bounce/etc/state/rules/rules.conf \
	cases/bounce/etc/state/zones/dmz/networks/dmznet/hosts/hweb.host \
	cases/bounce/etc/state/zones/lan/networks/home/hosts/hlocal.host \
	cases/helper-multiprotocol/etc/state/rules/rules.conf \
	cases/helper-multiprotocol/etc/state/services/ftpmix \
	cases/helper-multiprotocol/etc/state/services/tftpmix \
	cases/tcpreset/etc/state/rules/rules.conf \
	cases/protect-dhcp-inactive/etc/state/rules/rules.conf \
	cases/protect-dhcp-inactive/etc/state/interfaces/dmz.conf \
	cases/protect-dhcp-inactive/etc/state/zones/dmz/networks/dmznet/network.config \
	cases/protect-dhcp-active/etc/state/rules/rules.conf \
	cases/protect-dhcp-active/etc/state/interfaces/dmz.conf \
	cases/protect-dhcp-active/etc/state/zones/dmz/networks/dmznet/network.config \
	cases/shaping-zone/etc/state/rules/rules.conf \
	cases/shaping-zone/etc/state/interfaces/lan.conf \
	cases/shaping-zone/etc/state/interfaces/dmz.conf \
	cases/shaping-host-group/etc/state/rules/rules.conf \
	cases/shaping-host-group/etc/state/interfaces/lan.conf \
	cases/shaping-host-group/etc/state/interfaces/dmz.conf \
	cases/shaping-host-group/etc/state/zones/lan/networks/home/hosts/h10.host \
	cases/shaping-host-group/etc/state/zones/lan/networks/home/groups/grp.group \
	cases/fwoutint/etc/state/rules/rules.conf \
	cases/fwoutint/etc/state/zones/lan/networks/home/network.config \
	cases/fwoutint/etc/state/zones/lan/networks/home/hosts/h10.host \
	cases/hostin/etc/state/rules/rules.conf \
	cases/hostin/etc/state/zones/lan/networks/home/network.config \
	cases/hostin/etc/state/zones/lan/networks/home/hosts/h10.host \
	cases/hostin/etc/state/zones/lan/networks/home/groups/hgrp.group \
	cases/protect-dhcp-net/etc/state/rules/rules.conf \
	cases/protect-dhcp-net/etc/state/interfaces/dmz.conf \
	cases/protect-dhcp-net/etc/state/zones/dmz/networks/dmznet/network.config \
	cases/protect-dhcp-zone/etc/state/rules/rules.conf \
	cases/protect-dhcp-zone/etc/state/interfaces/dmz.conf \
	cases/protect-dhcp-zone/etc/state/zones/dmz/zone.config \
	cases/protect-dhcp-zone/etc/state/zones/dmz/networks/dmznet/network.config \
	cases/ipv6only-host/etc/state/interfaces/dmz.conf \
	cases/ipv6only-host/etc/state/interfaces/lan.conf \
	cases/ipv6only-host/etc/state/rules/rules.conf \
	cases/ipv6only-host/etc/state/zones/dmz/networks/dmznet/network.config \
	cases/ipv6only-host/etc/state/zones/lan/networks/home/network.config \
	cases/ipv6only-host/etc/state/zones/lan/networks/home/hosts/h6only.host \
	cases/ipv6only-net/etc/state/interfaces/dmz.conf \
	cases/ipv6only-net/etc/state/interfaces/lan.conf \
	cases/ipv6only-net/etc/state/rules/rules.conf \
	cases/ipv6only-net/etc/state/zones/dmz/networks/dmznet/network.config \
	cases/ipv6only-net/etc/state/zones/lan/networks/home/network.config \
	cases/ipv6only-net/etc/state/zones/v6/zone.config \
	cases/ipv6only-net/etc/state/zones/v6/networks/v6net/network.config \
	cases/shaping-drop/etc/state/interfaces/lan.conf \
	cases/shaping-drop/etc/state/rules/rules.conf \
	cases/shaping-zero/etc/state/interfaces/lan.conf \
	cases/shaping-zero/etc/state/rules/rules.conf \
	cases/shaping-zero-overcommit/etc/state/interfaces/lan.conf \
	cases/shaping-zero-overcommit/etc/state/rules/rules.conf \
	$(wildcard $(srcdir)/cases/*/README) \
	$(wildcard $(srcdir)/golden/*.txt) \
	tui/cases/common/etc/vuurmuur/config.conf \
	tui/cases/common/etc/vuurmuur/vuurmuur_conf.conf \
	tui/cases/common/etc/vuurmuur/plugins/textdir.conf \
	tui/cases/common/etc/state/interfaces/lan.conf \
	tui/cases/common/etc/state/interfaces/dmz.conf \
	tui/cases/common/etc/state/services/https \
	tui/cases/common/connections.fixture \
	$(wildcard $(srcdir)/tui/cases/common/etc/state/rules/*) \
	$(wildcard $(srcdir)/tui/cases/common/etc/state/zones/*/*.config) \
	$(wildcard $(srcdir)/tui/cases/common/etc/state/zones/*/networks/*/*.config) \
	$(wildcard $(srcdir)/tui/cases/common/etc/state/zones/*/networks/*/hosts/*) \
	$(wildcard $(srcdir)/tui/cases/common/etc/state/zones/*/networks/*/groups/*) \
	$(wildcard $(srcdir)/tui/cases/common/log/*) \
	$(wildcard $(srcdir)/tui/screens/*.screen)

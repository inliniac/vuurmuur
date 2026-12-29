scriptsdir = $(datadir)/vuurmuur/scripts
scripts_DATA = vuurmuur-config-setup.sh vuurmuur-initd.sh vuurmuur-initd.sh.suse vuurmuur-logrotate rc.vuurmuur

vcscriptsdir = $(scriptsdir)
vcscripts_DATA = vuurmuur-searchlog.sh vuurmuur-wizard.sh

# Automake's install-data installs DATA files as 0644, but these scripts are
# executed directly (the wizard by vuurmuur_conf) or run by the operator, so
# restore their executable bit after the standard install.
install-data-hook:
	chmod 755 "$(DESTDIR)$(scriptsdir)/vuurmuur-config-setup.sh" \
		"$(DESTDIR)$(scriptsdir)/vuurmuur-initd.sh" \
		"$(DESTDIR)$(scriptsdir)/vuurmuur-initd.sh.suse" \
		"$(DESTDIR)$(scriptsdir)/rc.vuurmuur" \
		"$(DESTDIR)$(vcscriptsdir)/vuurmuur-searchlog.sh" \
		"$(DESTDIR)$(vcscriptsdir)/vuurmuur-wizard.sh"

EXTRA_DIST = $(scripts_DATA) $(vcscripts_DATA)

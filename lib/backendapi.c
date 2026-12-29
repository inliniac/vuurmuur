/***************************************************************************
 *   Copyright (C) 2002-2019 by Victor Julien                              *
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
#include "vuurmuur.h"

#include "textdir/textdir.h"

/** \brief Plugin registration function
 *  To be called from plugin
 */
void vrmr_plugin_register(struct vrmr_plugin_data *plugin_data)
{
    struct vrmr_plugin *plugin = NULL;

    assert(plugin_data);

    if (!(plugin = malloc(sizeof(struct vrmr_plugin)))) {
        vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
        return;
    }
    memset(plugin, 0x00, sizeof(*plugin));

    plugin->f = plugin_data;
    plugin->ref_cnt = 0;

    /* store the name of the plugin */
    if (strlcpy(plugin->name, plugin_data->name, sizeof(plugin->name)) >=
            sizeof(plugin->name)) {
        vrmr_error(-1, "Internal Error", "pluginname overflow");
        free(plugin);
        return;
    }

    /* insert into the list */
    if (vrmr_list_append(&vrmr_plugin_list, plugin) == NULL) {
        vrmr_error(-1, "Internal Error", "vrmr_list_append() failed");
        free(plugin);
        return;
    }
    return;
}

/*  load_plugin

    returns the functions for 'plugin' <plugin_name>.

    Returncodes:
        0: ok
        -1: error
*/
static int load_plugin(struct vrmr_config *cfg ATTR_UNUSED,
        struct vrmr_list *plugin_list, char *plugin_name,
        struct vrmr_plugin_data **func_ptr)
{
    struct vrmr_plugin *plugin = NULL;
    struct vrmr_list_node *d_node = NULL;

    assert(plugin_list && plugin_name && func_ptr);

    if (plugin_name[0] == '\0') {
        vrmr_error(-1, "Error", "no backend plugin configured");
        return (-1);
    }

    vrmr_debug(HIGH, "plugin_nane: '%s', pluginlist size: '%u'.", plugin_name,
            plugin_list->len);

    for (d_node = plugin_list->top; d_node; d_node = d_node->next) {
        plugin = d_node->data;

        if (strcmp(plugin->name, plugin_name) == 0) {
            *func_ptr = plugin->f;
            plugin->ref_cnt++;
            return (0);
        }
    }
    return (-1);
}

/*  unload_plugin

    Unloads the plugin.

    Steps:
        Checks if the plugin is loaded:
            no:     should not happen - issue warning

            yes:    decrement ref_cnt
                    set func_ptr to NULL

                Check if ref_cnt is zero
                    no:     do nothing

                    yes:    unload plugin and set handle to NULL
                            remove from list
                            free memory

    Returncodes:
        0: ok
        -1: error
*/
static int unload_plugin(struct vrmr_list *plugin_list, char *plugin_name,
        struct vrmr_plugin_data **func_ptr)
{
    struct vrmr_plugin *plugin = NULL;
    struct vrmr_list_node *d_node = NULL;

    assert(plugin_list && plugin_name && func_ptr);

    /* first check if we have the plugin loaded */
    for (d_node = plugin_list->top; d_node; d_node = d_node->next) {
        if (!(plugin = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        /* if we match break, so 'plugin' points to the right plugin */
        if (strcmp(plugin->name, plugin_name) == 0)
            break;

        /* if we have a match above we will not get here */
        plugin = NULL;
    }

    /* if plugin == NULL its already gone - this should not happen */
    if (!plugin) {
        vrmr_warning("Warning",
                "it seems that the plugin '%s' is already unloaded, or was "
                "never loaded.",
                plugin_name);
        return (0);
    }

    /* else decrement ref_cnt, and unload if the cnt is 0. */

    /* decrement ref_cnt */
    plugin->ref_cnt--;

    /* set func_ptr to null */
    *func_ptr = NULL;

    /* if ref_cnt is zero, we unload the plugin */
    if (plugin->ref_cnt == 0) {
        /* remove the plugindata from the list */
        if (vrmr_list_remove_node(plugin_list, d_node) < 0) {
            vrmr_error(-1, "Internal Error", "removing plugin form list");
            return (-1);
        }
    }

    return (0);
}

/*  load_backends

    Loads the backends for: services
                            zones
                            interfaces

    For those three it takes the following steps:
    1. load the plugin
    2. setup the plugin (alloc backend struct)
    3. configure backend/plugin
    4. open the backend

    Returncodes:
        0: ok
        -1: error
*/
int vrmr_backends_load(struct vrmr_config *cfg, struct vrmr_ctx *vctx)
{
    /* start from a known state so a failure part way can be cleaned up even
       when the context came in uninitialised (fresh startup) */
    vctx->sf = NULL;
    vctx->serv_backend = NULL;
    vctx->zf = NULL;
    vctx->zone_backend = NULL;
    vctx->af = NULL;
    vctx->ifac_backend = NULL;
    vctx->rf = NULL;
    vctx->rule_backend = NULL;

    textdir_init();

    /* first the SERVICES */
    if (load_plugin(cfg, &vrmr_plugin_list, cfg->serv_backend_name, &vctx->sf) <
            0)
        goto fail;
    if (vctx->sf->setup(cfg, &vctx->serv_backend) < 0)
        goto fail;
    if (vctx->sf->conf(vctx->serv_backend) < 0)
        goto fail;
    if (vctx->sf->open(vctx->serv_backend, 0, VRMR_BT_SERVICES) < 0)
        goto fail;

    /*
        second ZONES
    */
    if (load_plugin(cfg, &vrmr_plugin_list, cfg->zone_backend_name, &vctx->zf) <
            0)
        goto fail;
    if (vctx->zf->setup(cfg, &vctx->zone_backend) < 0)
        goto fail;
    if (vctx->zf->conf(vctx->zone_backend) < 0)
        goto fail;
    if (vctx->zf->open(vctx->zone_backend, 0, VRMR_BT_ZONES) < 0)
        goto fail;

    /*
        third INTERFACES
    */
    if (load_plugin(cfg, &vrmr_plugin_list, cfg->ifac_backend_name, &vctx->af) <
            0)
        goto fail;
    if (vctx->af->setup(cfg, &vctx->ifac_backend) < 0)
        goto fail;
    if (vctx->af->conf(vctx->ifac_backend) < 0)
        goto fail;
    if (vctx->af->open(vctx->ifac_backend, 0, VRMR_BT_INTERFACES) < 0)
        goto fail;

    /*
        last RULES
    */
    if (load_plugin(cfg, &vrmr_plugin_list, cfg->rule_backend_name, &vctx->rf) <
            0)
        goto fail;
    if (vctx->rf->setup(cfg, &vctx->rule_backend) < 0)
        goto fail;
    if (vctx->rf->conf(vctx->rule_backend) < 0)
        goto fail;
    if (vctx->rf->open(vctx->rule_backend, 0, VRMR_BT_RULES) < 0)
        goto fail;
    return (0);

fail:
    (void)vrmr_backends_unload(cfg, vctx);
    return (-1);
}

/* Close and release one backend. A backend that was never opened (or whose
 * plugin never loaded) is skipped, so an unload always leaves the context in
 * a consistent, usable state instead of dereferencing NULL function pointers. */
static int unload_one_backend(struct vrmr_plugin_data **plugin_ptr,
        void **backend, enum vrmr_backend_types type, char *backend_name)
{
    int retval = 0;
    struct vrmr_plugin_data *plugin = *plugin_ptr;

    if (plugin != NULL) {
        if (*backend != NULL && plugin->close != NULL) {
            if (plugin->close(*backend, type) < 0)
                retval = -1;
        }
        if (unload_plugin(&vrmr_plugin_list, backend_name, plugin_ptr) < 0)
            retval = -1;
        *plugin_ptr = NULL;
    }

    free(*backend);
    *backend = NULL;

    return (retval);
}

/*  unload_backends

    Unloads the backends for:   services
                                zones
                                interfaces
                                rules

    Steps:
    1. free the backend memory
    2. set backend ptr to NULL
    3. unload plugin

    Returncodes:
        0: ok
        -1: error
*/
int vrmr_backends_unload(struct vrmr_config *cfg, struct vrmr_ctx *vctx)
{
    int retval = 0;

    /*
        SERVICES
    */
    if (unload_one_backend(&vctx->sf, &vctx->serv_backend,
                VRMR_BT_SERVICES, cfg->serv_backend_name) < 0)
        retval = -1;

    /*
        ZONES
    */
    if (unload_one_backend(&vctx->zf, &vctx->zone_backend, VRMR_BT_ZONES,
                cfg->zone_backend_name) < 0)
        retval = -1;

    /*
        INTERFACES
    */
    if (unload_one_backend(&vctx->af, &vctx->ifac_backend, VRMR_BT_INTERFACES,
                cfg->ifac_backend_name) < 0)
        retval = -1;

    /*
        RULES
    */
    if (unload_one_backend(&vctx->rf, &vctx->rule_backend, VRMR_BT_RULES,
                cfg->rule_backend_name) < 0)
        retval = -1;

    vrmr_list_cleanup(&vrmr_plugin_list);
    return (retval);
}

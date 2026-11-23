/*
    SPDX-FileCopyrightText: 2008 Novell, Inc.
    SPDX-FileCopyrightText: 2008-2015 Red Hat, Inc.
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: LGPL-2.1-or-later
*/

// Follows NetworkManager 1.52's src/libnm-core-impl/nm-vpn-editor-plugin.c.

#include "sonic-libnm-private.h"

#include <dlfcn.h>
#include <gmodule.h>
#include <string.h>
#include <sys/stat.h>

gboolean sonic_nm_utils_check_file(const char *filename, gint64 check_owner, struct stat *out_st, GError **error);

G_DEFINE_INTERFACE(NMVpnEditorPlugin, nm_vpn_editor_plugin, G_TYPE_OBJECT)

static void nm_vpn_editor_plugin_default_init(NMVpnEditorPluginInterface *iface)
{
    g_object_interface_install_property(iface, g_param_spec_string(NM_VPN_EDITOR_PLUGIN_NAME, "", "", NULL, G_PARAM_READABLE | G_PARAM_STATIC_STRINGS));
    g_object_interface_install_property(iface, g_param_spec_string(NM_VPN_EDITOR_PLUGIN_DESCRIPTION, "", "", NULL, G_PARAM_READABLE | G_PARAM_STATIC_STRINGS));
    g_object_interface_install_property(iface, g_param_spec_string(NM_VPN_EDITOR_PLUGIN_SERVICE, "", "", NULL, G_PARAM_READABLE | G_PARAM_STATIC_STRINGS));
}

NMVpnEditorPlugin *sonic_nm_vpn_editor_plugin_load_from_file(const char *plugin_name, const char *check_service, gint64 check_owner, GError **error)
{
    g_return_val_if_fail(plugin_name && *plugin_name, NULL);

    // A bare library name lives in NetworkManager's plugin directory.
    g_autofree char *builtPath = NULL;
    const char *filename = plugin_name;
    if (!strchr(plugin_name, '/') && !g_str_has_suffix(plugin_name, ".la")) {
        builtPath = g_module_build_path(SONIC_NM_VPN_PLUGIN_DIR, plugin_name);
        filename = builtPath;
    }

    void *module = dlopen(filename, RTLD_LAZY | RTLD_LOCAL | RTLD_NOLOAD);
    const gboolean loadedBefore = module != NULL;
    if (!module) {
        if (!g_path_is_absolute(filename)) {
            g_set_error(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_FAILED, _("path is not absolute (%s)"), filename);
            return NULL;
        }
        if (!sonic_nm_utils_check_file(filename, check_owner, NULL, error)) {
            return NULL;
        }
        module = dlopen(filename, RTLD_LAZY | RTLD_LOCAL);
    }
    if (!module) {
        const char *reason = dlerror();
        g_set_error(error,
                    NM_VPN_PLUGIN_ERROR,
                    NM_VPN_PLUGIN_ERROR_FAILED,
                    _("cannot load plugin \"%s\": %s"),
                    plugin_name,
                    reason ? reason : "unknown reason");
        return NULL;
    }

    NMVpnEditorPluginFactory factory = (NMVpnEditorPluginFactory)dlsym(module, "nm_vpn_editor_plugin_factory");
    if (!factory) {
        g_set_error(error,
                    NM_VPN_PLUGIN_ERROR,
                    NM_VPN_PLUGIN_ERROR_FAILED,
                    _("failed to load nm_vpn_editor_plugin_factory() from %s (%s)"),
                    plugin_name,
                    dlerror());
        dlclose(module);
        return NULL;
    }

    GError *factoryError = NULL;
    g_autoptr(GObject) plugin = (GObject *)factory(&factoryError);

    // The factory registers GTypes that can't be unregistered, so a fresh load stays loaded.
    if (loadedBefore) {
        dlclose(module);
    }

    if (!plugin) {
        if (factoryError) {
            g_propagate_error(error, factoryError);
        } else {
            g_set_error(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_FAILED, _("unknown error initializing plugin %s"), plugin_name);
        }
        return NULL;
    }
    g_clear_error(&factoryError);

    g_autofree char *name = NULL;
    g_autofree char *service = NULL;
    g_object_get(plugin, NM_VPN_EDITOR_PLUGIN_NAME, &name, NM_VPN_EDITOR_PLUGIN_SERVICE, &service, NULL);
    if (!name || !*name) {
        g_set_error(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_FAILED, _("cannot load VPN plugin in '%s': missing plugin name"), plugin_name);
        return NULL;
    }
    if (check_service && g_strcmp0(service, check_service) != 0) {
        g_set_error(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_FAILED, _("cannot load VPN plugin in '%s': invalid service name"), plugin_name);
        return NULL;
    }

    return NM_VPN_EDITOR_PLUGIN(g_steal_pointer(&plugin));
}

static GQuark plugin_info_quark(void)
{
    return g_quark_from_static_string("nm-vpn-editor-plugin-private");
}

static void plugin_info_slot_free(gpointer data)
{
    NMVpnPluginInfo **slot = data;
    if (*slot) {
        g_object_remove_weak_pointer(G_OBJECT(*slot), (gpointer *)slot);
    }
    g_free(slot);
}

void nm_vpn_editor_plugin_set_plugin_info(NMVpnEditorPlugin *plugin, NMVpnPluginInfo *plugin_info)
{
    g_return_if_fail(NM_IS_VPN_EDITOR_PLUGIN(plugin));

    NMVpnPluginInfo **slot = g_object_get_qdata(G_OBJECT(plugin), plugin_info_quark());
    if (!plugin_info && !slot) {
        return;
    }
    if (!slot) {
        slot = g_new0(NMVpnPluginInfo *, 1);
        g_object_set_qdata_full(G_OBJECT(plugin), plugin_info_quark(), slot, plugin_info_slot_free);
    }
    if (*slot == plugin_info) {
        return;
    }
    // A weak reference, because the plugin info also holds the plugin.
    if (*slot) {
        g_object_remove_weak_pointer(G_OBJECT(*slot), (gpointer *)slot);
    }
    *slot = plugin_info;
    if (plugin_info) {
        g_object_add_weak_pointer(G_OBJECT(plugin_info), (gpointer *)slot);
        NMVpnEditorPluginInterface *iface = NM_VPN_EDITOR_PLUGIN_GET_INTERFACE(plugin);
        if (iface->notify_plugin_info_set) {
            iface->notify_plugin_info_set(plugin, plugin_info);
        }
    }
}

NMVpnPluginInfo *nm_vpn_editor_plugin_get_plugin_info(NMVpnEditorPlugin *plugin)
{
    g_return_val_if_fail(NM_IS_VPN_EDITOR_PLUGIN(plugin), NULL);

    NMVpnPluginInfo **slot = g_object_get_qdata(G_OBJECT(plugin), plugin_info_quark());
    return slot ? *slot : NULL;
}

NMVpnEditorPluginCapability nm_vpn_editor_plugin_get_capabilities(NMVpnEditorPlugin *plugin)
{
    g_return_val_if_fail(NM_IS_VPN_EDITOR_PLUGIN(plugin), 0);

    return NM_VPN_EDITOR_PLUGIN_GET_INTERFACE(plugin)->get_capabilities(plugin);
}

NMConnection *nm_vpn_editor_plugin_import(NMVpnEditorPlugin *plugin, const char *path, GError **error)
{
    g_return_val_if_fail(NM_IS_VPN_EDITOR_PLUGIN(plugin), NULL);

    if (nm_vpn_editor_plugin_get_capabilities(plugin) & NM_VPN_EDITOR_PLUGIN_CAPABILITY_IMPORT) {
        g_autoptr(GError) localError = NULL;

        g_return_val_if_fail(NM_VPN_EDITOR_PLUGIN_GET_INTERFACE(plugin)->import_from_file != NULL, NULL);

        // Some plugins crash without an error argument; libnm always passes one.
        if (!error) {
            error = &localError;
        }
        return NM_VPN_EDITOR_PLUGIN_GET_INTERFACE(plugin)->import_from_file(plugin, path, error);
    }

    g_set_error_literal(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_FAILED, _("the plugin does not support import capability"));
    return NULL;
}

gboolean nm_vpn_editor_plugin_export(NMVpnEditorPlugin *plugin, const char *path, NMConnection *connection, GError **error)
{
    g_return_val_if_fail(NM_IS_VPN_EDITOR_PLUGIN(plugin), FALSE);

    if (nm_vpn_editor_plugin_get_capabilities(plugin) & NM_VPN_EDITOR_PLUGIN_CAPABILITY_EXPORT) {
        g_return_val_if_fail(NM_VPN_EDITOR_PLUGIN_GET_INTERFACE(plugin)->export_to_file != NULL, FALSE);
        return NM_VPN_EDITOR_PLUGIN_GET_INTERFACE(plugin)->export_to_file(plugin, path, connection, error);
    }

    g_set_error_literal(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_FAILED, _("the plugin does not support export capability"));
    return FALSE;
}

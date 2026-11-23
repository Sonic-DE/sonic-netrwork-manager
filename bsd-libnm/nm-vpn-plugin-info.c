/*
    SPDX-FileCopyrightText: 2015 Red Hat, Inc.
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: LGPL-2.1-or-later
*/

// Follows NetworkManager 1.52's src/libnm-core-impl/nm-vpn-plugin-info.c: the same
// directories, file checks, order and duplicate rules.

#include "sonic-libnm-private.h"

#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KF_GROUP_CONNECTION "VPN Connection"
#define KF_GROUP_LIBNM "libnm"
#define KF_GROUP_GNOME "GNOME"

NMVpnEditorPlugin *sonic_nm_vpn_editor_plugin_load_from_file(const char *plugin_name, const char *check_service, gint64 check_owner, GError **error);

struct _NMVpnPluginInfo {
    GObject parent;
    char *filename;
    char *name;
    char *service;
    char **aliases;
    GHashTable *keys; // "group\x1fkey" -> value
    gboolean editor_plugin_loaded;
    NMVpnEditorPlugin *editor_plugin;
};

struct _NMVpnPluginInfoClass {
    GObjectClass parent;
};

G_DEFINE_TYPE(NMVpnPluginInfo, nm_vpn_plugin_info, G_TYPE_OBJECT)

GQuark nm_vpn_plugin_error_quark(void)
{
    return g_quark_from_static_string("nm-vpn-plugin-error-quark");
}

static void nm_vpn_plugin_info_init(NMVpnPluginInfo *self)
{
    (void)self;
}

static void nm_vpn_plugin_info_dispose(GObject *object)
{
    NMVpnPluginInfo *self = NM_VPN_PLUGIN_INFO(object);

    g_clear_object(&self->editor_plugin);

    G_OBJECT_CLASS(nm_vpn_plugin_info_parent_class)->dispose(object);
}

static void nm_vpn_plugin_info_finalize(GObject *object)
{
    NMVpnPluginInfo *self = NM_VPN_PLUGIN_INFO(object);

    g_free(self->filename);
    g_free(self->name);
    g_free(self->service);
    g_strfreev(self->aliases);
    g_clear_pointer(&self->keys, g_hash_table_unref);

    G_OBJECT_CLASS(nm_vpn_plugin_info_parent_class)->finalize(object);
}

static void nm_vpn_plugin_info_class_init(NMVpnPluginInfoClass *klass)
{
    GObjectClass *objectClass = G_OBJECT_CLASS(klass);
    objectClass->dispose = nm_vpn_plugin_info_dispose;
    objectClass->finalize = nm_vpn_plugin_info_finalize;
}

static char *key_for(const char *group, const char *key)
{
    return g_strconcat(group, "\x1f", key, NULL);
}

static const char *lookup(NMVpnPluginInfo *self, const char *group, const char *key)
{
    g_autofree char *k = key_for(group, key);
    return g_hash_table_lookup(self->keys, k);
}

static NMVpnPluginInfo *new_from_file(const char *filename, GError **error)
{
    g_autoptr(GKeyFile) keyfile = g_key_file_new();
    if (!g_key_file_load_from_file(keyfile, filename, G_KEY_FILE_NONE, error)) {
        return NULL;
    }

    g_autofree char *name = g_key_file_get_string(keyfile, KF_GROUP_CONNECTION, "name", NULL);
    if (!name || !name[0]) {
        g_set_error_literal(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_BAD_ARGUMENTS, _("missing name for VPN plugin info"));
        return NULL;
    }

    g_autofree char *service = g_key_file_get_string(keyfile, KF_GROUP_CONNECTION, "service", NULL);
    if (!service || !service[0]) {
        g_set_error_literal(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_BAD_ARGUMENTS, _("missing service for VPN plugin info"));
        return NULL;
    }

    NMVpnPluginInfo *self = g_object_new(NM_TYPE_VPN_PLUGIN_INFO, NULL);
    self->filename = g_strdup(filename);
    self->name = g_steal_pointer(&name);
    self->service = g_steal_pointer(&service);
    self->aliases = g_key_file_get_string_list(keyfile, KF_GROUP_CONNECTION, "aliases", NULL, NULL);
    if (self->aliases && !self->aliases[0]) {
        g_clear_pointer(&self->aliases, g_strfreev);
    }

    self->keys = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    g_auto(GStrv) groups = g_key_file_get_groups(keyfile, NULL);
    for (guint i = 0; groups && groups[i]; i++) {
        g_auto(GStrv) keys = g_key_file_get_keys(keyfile, groups[i], NULL, NULL);
        for (guint j = 0; keys && keys[j]; j++) {
            char *value = g_key_file_get_string(keyfile, groups[i], keys[j], NULL);
            if (value) {
                g_hash_table_insert(self->keys, key_for(groups[i], keys[j]), value);
            }
        }
    }

    return self;
}

// NetworkManager's _nm_utils_check_file(): a regular file, owned by @check_owner or root,
// and not writable by group or others (when @check_owner is non-negative).
gboolean sonic_nm_utils_check_file(const char *filename, gint64 check_owner, struct stat *out_st, GError **error)
{
    struct stat st;

    if (stat(filename, &st) != 0) {
        int errsv = errno;
        g_set_error(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_FAILED, _("failed stat file %s: %s"), filename, g_strerror(errsv));
        return FALSE;
    }

    if (!S_ISREG(st.st_mode)) {
        g_set_error(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_FAILED, _("not a file (%s)"), filename);
        return FALSE;
    }

    if (check_owner >= 0) {
        if (st.st_uid != 0 && (gint64)st.st_uid != check_owner) {
            g_set_error(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_FAILED, _("invalid file owner %d for %s"), (int)st.st_uid, filename);
            return FALSE;
        }
        if (st.st_mode & (S_IWGRP | S_IWOTH | S_ISUID | S_ISGID)) {
            g_set_error(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_FAILED, _("file permissions for %s"), filename);
            return FALSE;
        }
    }

    if (out_st) {
        *out_st = st;
    }
    return TRUE;
}

static gboolean validate_filename(const char *filename)
{
    return filename && g_str_has_suffix(filename, ".name") && filename[0] != '.';
}

typedef struct {
    NMVpnPluginInfo *info;
    struct stat st;
} LoadDirInfo;

static gint sort_files(gconstpointer pa, gconstpointer pb)
{
    const LoadDirInfo *a = pa;
    const LoadDirInfo *b = pb;
    time_t ta = MAX(a->st.st_mtime, a->st.st_ctime);
    time_t tb = MAX(b->st.st_mtime, b->st.st_ctime);

    if (ta < tb) {
        return 1;
    }
    if (ta > tb) {
        return -1;
    }
    return g_strcmp0(a->info->filename, b->info->filename);
}

static GSList *load_dir(const char *dirname, gint64 check_owner)
{
    if (!dirname || !dirname[0]) {
        return NULL;
    }

    GDir *dir = g_dir_open(dirname, 0, NULL);
    if (!dir) {
        return NULL;
    }

    GArray *array = g_array_new(FALSE, FALSE, sizeof(LoadDirInfo));
    const char *fn;
    while ((fn = g_dir_read_name(dir))) {
        if (!validate_filename(fn)) {
            continue;
        }
        g_autofree char *filename = g_build_filename(dirname, fn, NULL);
        LoadDirInfo entry = {0};
        if (!sonic_nm_utils_check_file(filename, check_owner, &entry.st, NULL)) {
            continue;
        }
        entry.info = new_from_file(filename, NULL);
        if (entry.info) {
            g_array_append_val(array, entry);
        }
    }
    g_dir_close(dir);

    g_array_sort(array, sort_files);

    GSList *result = NULL;
    for (guint i = 0; i < array->len; i++) {
        result = g_slist_prepend(result, g_array_index(array, LoadDirInfo, i).info);
    }
    g_array_unref(array);
    return g_slist_reverse(result);
}

static gboolean check_no_conflict(NMVpnPluginInfo *a, NMVpnPluginInfo *b, GError **error)
{
    static const struct {
        const char *group;
        const char *key;
    } checks[] = {
        {KF_GROUP_CONNECTION, "service"},
        {KF_GROUP_LIBNM, "plugin"},
        {KF_GROUP_GNOME, "properties"},
    };

    for (guint i = 0; i < G_N_ELEMENTS(checks); i++) {
        const char *s1 = lookup(a, checks[i].group, checks[i].key);
        const char *s2 = lookup(b, checks[i].group, checks[i].key);
        if (s1 && s2 && strcmp(s1, s2) == 0) {
            g_set_error(error,
                        NM_VPN_PLUGIN_ERROR,
                        NM_VPN_PLUGIN_ERROR_FAILED,
                        _("there exists a conflicting plugin (%s) that has the same %s.%s value"),
                        b->name,
                        checks[i].group,
                        checks[i].key);
            return FALSE;
        }
    }
    return TRUE;
}

static gboolean list_add(GSList **list, NMVpnPluginInfo *info, GError **error)
{
    for (GSList *iter = *list; iter; iter = iter->next) {
        NMVpnPluginInfo *other = iter->data;
        if (other == info) {
            return TRUE;
        }
        if (strcmp(other->name, info->name) == 0) {
            g_set_error(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_FAILED, _("there exists a conflicting plugin with the same name (%s)"), info->name);
            return FALSE;
        }
        if (!check_no_conflict(info, other, error)) {
            return FALSE;
        }
    }
    *list = g_slist_append(*list, g_object_ref(info));
    return TRUE;
}

GSList *nm_vpn_plugin_info_list_load(void)
{
    const char *const dirs[] = {
        g_getenv("NM_VPN_PLUGIN_DIR"),
        SONIC_NM_VPN_DIR_LIB,
        SONIC_NM_VPN_DIR_ETC,
    };
    gint64 uid = getuid();
    GSList *list = NULL;

    for (guint i = 0; i < G_N_ELEMENTS(dirs); i++) {
        if (!dirs[i] || !dirs[i][0]) {
            continue;
        }
        gboolean seen = FALSE;
        for (guint j = 0; j < i; j++) {
            seen = seen || g_strcmp0(dirs[j], dirs[i]) == 0;
        }
        if (seen) {
            continue;
        }

        GSList *infos = load_dir(dirs[i], uid);
        for (GSList *info = infos; info; info = info->next) {
            list_add(&list, info->data, NULL);
        }
        g_slist_free_full(infos, g_object_unref);
    }
    return list;
}

NMVpnPluginInfo *nm_vpn_plugin_info_list_find_by_service(GSList *list, const char *service)
{
    g_return_val_if_fail(service, NULL);

    for (; list; list = list->next) {
        NMVpnPluginInfo *info = list->data;
        if (g_strcmp0(info->service, service) == 0 || (info->aliases && g_strv_contains((const char *const *)info->aliases, service))) {
            return info;
        }
    }
    return NULL;
}

NMVpnEditorPlugin *nm_vpn_plugin_info_load_editor_plugin(NMVpnPluginInfo *self, GError **error)
{
    g_return_val_if_fail(NM_IS_VPN_PLUGIN_INFO(self), NULL);

    if (self->editor_plugin) {
        return self->editor_plugin;
    }

    const char *plugin = lookup(self, KF_GROUP_LIBNM, "plugin");
    if (!plugin || !plugin[0]) {
        g_set_error_literal(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_FAILED, _("missing \"plugin\" setting"));
        return NULL;
    }

    // Like libnm, only try once.
    if (self->editor_plugin_loaded) {
        g_set_error(error, NM_VPN_PLUGIN_ERROR, NM_VPN_PLUGIN_ERROR_FAILED, _("%s: don't retry loading plugin which already failed previously"), self->name);
        return NULL;
    }

    self->editor_plugin_loaded = TRUE;
    self->editor_plugin = sonic_nm_vpn_editor_plugin_load_from_file(plugin, self->service, getuid(), error);
    if (self->editor_plugin) {
        nm_vpn_editor_plugin_set_plugin_info(self->editor_plugin, self);
    }
    return self->editor_plugin;
}

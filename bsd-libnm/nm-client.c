/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: LGPL-2.1-or-later
*/

#include "sonic-libnm-private.h"

// NMClient over the system bus. On FreeBSD the service behind
// org.freedesktop.NetworkManager is SonicDE's network daemon.

struct _NMClient {
    GObject parent;
    GDBusConnection *bus;
    GPtrArray *connections;
};

struct _NMClientClass {
    GObjectClass parent;
};

G_DEFINE_TYPE(NMClient, nm_client, G_TYPE_OBJECT)

GQuark sonic_nm_utils_error_quark(void)
{
    return g_quark_from_static_string("nm-utils-error-quark");
}

static void nm_client_init(NMClient *self)
{
    (void)self;
}

static void nm_client_dispose(GObject *object)
{
    NMClient *self = NM_CLIENT(object);

    g_clear_pointer(&self->connections, g_ptr_array_unref);
    g_clear_object(&self->bus);

    G_OBJECT_CLASS(nm_client_parent_class)->dispose(object);
}

static void nm_client_class_init(NMClientClass *klass)
{
    G_OBJECT_CLASS(klass)->dispose = nm_client_dispose;
}

NMClient *nm_client_new(GCancellable *cancellable, GError **error)
{
    GDBusConnection *bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, cancellable, error);
    if (!bus) {
        return NULL;
    }

    NMClient *self = g_object_new(NM_TYPE_CLIENT, NULL);
    self->bus = bus;
    return self;
}

static GPtrArray *load_connections(NMClient *self)
{
    GPtrArray *connections = g_ptr_array_new_with_free_func(g_object_unref);

    g_autoptr(GError) error = NULL;
    g_autoptr(GVariant) reply = g_dbus_connection_call_sync(self->bus,
                                                            SONIC_NM_DBUS_SERVICE,
                                                            SONIC_NM_DBUS_PATH_SETTINGS,
                                                            SONIC_NM_DBUS_INTERFACE_SETTINGS,
                                                            "ListConnections",
                                                            NULL,
                                                            G_VARIANT_TYPE("(ao)"),
                                                            G_DBUS_CALL_FLAGS_NONE,
                                                            -1,
                                                            NULL,
                                                            &error);
    if (!reply) {
        g_warning("Cannot list NetworkManager connections: %s", error->message);
        return connections;
    }

    g_autoptr(GVariantIter) paths = NULL;
    const char *path;
    g_variant_get(reply, "(ao)", &paths);
    while (g_variant_iter_next(paths, "&o", &path)) {
        g_autoptr(GError) settingsError = NULL;
        g_autoptr(GVariant) settings = g_dbus_connection_call_sync(self->bus,
                                                                   SONIC_NM_DBUS_SERVICE,
                                                                   path,
                                                                   SONIC_NM_DBUS_INTERFACE_SETTINGS_CONNECTION,
                                                                   "GetSettings",
                                                                   NULL,
                                                                   G_VARIANT_TYPE("(a{sa{sv}})"),
                                                                   G_DBUS_CALL_FLAGS_NONE,
                                                                   -1,
                                                                   NULL,
                                                                   &settingsError);
        if (!settings) {
            g_warning("Cannot read NetworkManager connection %s: %s", path, settingsError->message);
            continue;
        }
        g_ptr_array_add(connections, sonic_nm_simple_connection_new_from_dbus(g_variant_get_child_value(settings, 0)));
    }

    return connections;
}

const GPtrArray *nm_client_get_connections(NMClient *client)
{
    g_return_val_if_fail(NM_IS_CLIENT(client), NULL);

    if (!client->connections) {
        client->connections = load_connections(client);
    }
    return client->connections;
}

typedef struct {
    GVariant *settings;
} AddConnectionData;

static void add_connection_data_free(AddConnectionData *data)
{
    g_variant_unref(data->settings);
    g_free(data);
}

static void add_connection2_done(GObject *source, GAsyncResult *result, gpointer user_data)
{
    GTask *task = G_TASK(user_data);
    GError *error = NULL;

    GVariant *reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), result, &error);
    if (!reply) {
        g_dbus_error_strip_remote_error(error);
        g_task_return_error(task, error);
    } else {
        g_task_return_pointer(task, reply, (GDestroyNotify)g_variant_unref);
    }
    g_object_unref(task);
}

void nm_client_add_connection2(NMClient *client,
                               GVariant *settings,
                               NMSettingsAddConnection2Flags flags,
                               GVariant *args,
                               gboolean ignore_out_result,
                               GCancellable *cancellable,
                               GAsyncReadyCallback callback,
                               gpointer user_data)
{
    g_return_if_fail(NM_IS_CLIENT(client));
    g_return_if_fail(g_variant_is_of_type(settings, NM_VARIANT_TYPE_CONNECTION));
    g_return_if_fail(!args || g_variant_is_of_type(args, G_VARIANT_TYPE("a{sv}")));
    (void)ignore_out_result;

    GTask *task = g_task_new(client, cancellable, callback, user_data);
    g_task_set_source_tag(task, nm_client_add_connection2);

    AddConnectionData *data = g_new0(AddConnectionData, 1);
    data->settings = g_variant_ref_sink(settings);
    g_task_set_task_data(task, data, (GDestroyNotify)add_connection_data_free);

    if (!args) {
        args = g_variant_new_array(G_VARIANT_TYPE("{sv}"), NULL, 0);
    }

    g_dbus_connection_call(client->bus,
                           SONIC_NM_DBUS_SERVICE,
                           SONIC_NM_DBUS_PATH_SETTINGS,
                           SONIC_NM_DBUS_INTERFACE_SETTINGS,
                           "AddConnection2",
                           g_variant_new("(@a{sa{sv}}u@a{sv})", data->settings, (guint32)flags, args),
                           G_VARIANT_TYPE("(oa{sv})"),
                           G_DBUS_CALL_FLAGS_NONE,
                           -1,
                           cancellable,
                           add_connection2_done,
                           task);
}

NMRemoteConnection *nm_client_add_connection2_finish(NMClient *client, GAsyncResult *result, GVariant **out_result, GError **error)
{
    g_return_val_if_fail(NM_IS_CLIENT(client), NULL);
    g_return_val_if_fail(g_task_is_valid(result, client), NULL);

    if (out_result) {
        *out_result = NULL;
    }

    GTask *task = G_TASK(result);
    g_autoptr(GVariant) reply = g_task_propagate_pointer(task, error);
    if (!reply) {
        return NULL;
    }

    if (out_result) {
        g_variant_get(reply, "(o@a{sv})", NULL, out_result);
    }

    const AddConnectionData *data = g_task_get_task_data(task);
    return (NMRemoteConnection *)sonic_nm_simple_connection_new_from_dbus(g_variant_ref(data->settings));
}

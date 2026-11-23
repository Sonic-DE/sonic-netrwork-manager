/*
    SPDX-FileCopyrightText: 2026 SonicDE Contributors

    SPDX-License-Identifier: LGPL-2.1-or-later
*/

#include "sonic-libnm-private.h"

// NMConnection as an interface, as in libnm; NMSimpleConnection keeps the settings
// in their D-Bus form (a{sa{sv}}), which is all the callers on FreeBSD use.

G_DEFINE_INTERFACE(NMConnection, nm_connection, G_TYPE_OBJECT)

static void nm_connection_default_init(NMConnectionInterface *iface)
{
    (void)iface;
}

typedef struct {
    GObject parent;
    GVariant *settings;
    char *id;
} SonicNMSimpleConnection;

typedef struct {
    GObjectClass parent;
} SonicNMSimpleConnectionClass;

static void sonic_nm_simple_connection_iface_init(NMConnectionInterface *iface)
{
    (void)iface;
}

GType nm_simple_connection_get_type(void);

G_DEFINE_TYPE_WITH_CODE(SonicNMSimpleConnection,
                        nm_simple_connection,
                        G_TYPE_OBJECT,
                        G_IMPLEMENT_INTERFACE(NM_TYPE_CONNECTION, sonic_nm_simple_connection_iface_init))

#define SONIC_NM_SIMPLE_CONNECTION(obj) (G_TYPE_CHECK_INSTANCE_CAST((obj), nm_simple_connection_get_type(), SonicNMSimpleConnection))
#define SONIC_NM_IS_SIMPLE_CONNECTION(obj) (G_TYPE_CHECK_INSTANCE_TYPE((obj), nm_simple_connection_get_type()))

static void nm_simple_connection_init(SonicNMSimpleConnection *self)
{
    (void)self;
}

static void nm_simple_connection_finalize(GObject *object)
{
    SonicNMSimpleConnection *self = SONIC_NM_SIMPLE_CONNECTION(object);

    g_clear_pointer(&self->settings, g_variant_unref);
    g_free(self->id);

    G_OBJECT_CLASS(nm_simple_connection_parent_class)->finalize(object);
}

static void nm_simple_connection_class_init(SonicNMSimpleConnectionClass *klass)
{
    G_OBJECT_CLASS(klass)->finalize = nm_simple_connection_finalize;
}

NMConnection *sonic_nm_simple_connection_new_from_dbus(GVariant *settings)
{
    g_return_val_if_fail(settings, NULL);
    g_return_val_if_fail(g_variant_is_of_type(settings, NM_VARIANT_TYPE_CONNECTION), NULL);

    SonicNMSimpleConnection *self = g_object_new(nm_simple_connection_get_type(), NULL);
    self->settings = g_variant_take_ref(settings);

    g_autoptr(GVariant) connectionSetting = g_variant_lookup_value(settings, NM_SETTING_CONNECTION_SETTING_NAME, NM_VARIANT_TYPE_SETTING);
    if (connectionSetting) {
        g_autoptr(GVariant) id = g_variant_lookup_value(connectionSetting, NM_SETTING_CONNECTION_ID, G_VARIANT_TYPE_STRING);
        if (id) {
            self->id = g_variant_dup_string(id, NULL);
        }
    }

    return (NMConnection *)self;
}

const char *nm_connection_get_id(NMConnection *connection)
{
    g_return_val_if_fail(SONIC_NM_IS_SIMPLE_CONNECTION(connection), NULL);

    return SONIC_NM_SIMPLE_CONNECTION(connection)->id;
}

GVariant *nm_connection_to_dbus(NMConnection *connection, NMConnectionSerializationFlags flags)
{
    g_return_val_if_fail(SONIC_NM_IS_SIMPLE_CONNECTION(connection), NULL);
    // Secrets aren't told apart from other keys here; every caller asks for all of them.
    g_return_val_if_fail(flags == NM_CONNECTION_SERIALIZE_ALL, NULL);

    // libnm returns a new floating variant, which callers pass straight into a call that sinks it.
    GVariant *settings = SONIC_NM_SIMPLE_CONNECTION(connection)->settings;
    return g_variant_new_from_data(NM_VARIANT_TYPE_CONNECTION,
                                   g_variant_get_data(settings),
                                   g_variant_get_size(settings),
                                   TRUE,
                                   (GDestroyNotify)g_variant_unref,
                                   g_variant_ref(settings));
}
